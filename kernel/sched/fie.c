// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2024-2025 Sultan Alsawaf <sultan@kerneltoast.com>.
 */

#include <linux/cpu.h>
#include <linux/cpufreq.h>
#include <linux/fie.h>
#include <linux/perf_event.h>
#include <linux/reboot.h>
#include <linux/sched/topology.h>
#include <linux/units.h>
#include <asm/arch_timer.h>
#include <asm/cpufeature.h>
#include <asm/cputype.h>
#include <asm/perf_event.h>
#include <asm/sysreg.h>
#include "sched.h"

/*
 * The minimum sample time required to measure the performance counters. This
 * should take into account the resolution of the system timer. At Qualcomm's
 * timer rate of 19200000 Hz, a sample window of 3 us provides an error margin
 * of ~1.7%.
 */
static u64 cpu_min_sample_cntpct __read_mostly = 3 * NSEC_PER_USEC;

/*
 * The maximum amount of time allowed for a CPU frequency ramp up to latch
 * before reporting the entire CPU domain as throttled to the scheduler. This
 * helps recover performance lost due to the scheduler's lack of awareness of
 * varying transition latency, which can exceed 10 ms in some cases.
 */
static u64 cpu_ramp_up_lat_cntpct __read_mostly = 500 * NSEC_PER_USEC;

/*
 * Compare two CPU frequencies to see if they are sufficiently close, within ~5%
 * of each other by default. This mimics capacity_greater() in sched/fair.c,
 * with the intent being that if the real CPU frequency is close enough to the
 * target frequency then there's no need to inform the scheduler about it.
 */
#define cpu_freqs_similar(lower_freq, higher_freq) \
	((u64)(lower_freq) * 1078 >= (u64)(higher_freq) * 1024)

static u64 cpu_max_htd_age __read_mostly;
static u64 cntpct_rate __read_mostly;

static u64 measured_freq_khz(u64 cycles, u64 ticks)
{
	u64 hz;

	if (likely(!check_mul_overflow(cycles, cntpct_rate, &hz)))
		hz = div64_u64(hz, ticks);
	else
		hz = mul_u64_u64_div_u64(cycles, cntpct_rate, ticks);

	return div_u64(hz, HZ_PER_KHZ);
}

static u64 ns_to_cntpct(u64 ns)
{
	return DIV_ROUND_UP_ULL(ns * cntpct_rate, NSEC_PER_SEC);
}

static void calc_cntpct_arith(void)
{
	cntpct_rate = arch_timer_get_rate();
	cpu_max_htd_age = DIV_ROUND_UP_ULL(2 * cntpct_rate, HZ);
	cpu_min_sample_cntpct = ns_to_cntpct(cpu_min_sample_cntpct);
	cpu_ramp_up_lat_cntpct = ns_to_cntpct(cpu_ramp_up_lat_cntpct);
}

/* The PMU/AMU event stats. Order is assumed by the *pmu_read() functions. */
struct pmu_stat {
	u64 cntpct;
	u64 const_cyc;
	u64 cpu_cyc;
};

struct cpu_pmu {
	/*
	 * The cur_ptr array is passed as an argument to cmpxchg_double_local(),
	 * which is implemented with the CASP instruction on AAarch64.
	 *
	 * When FEAT_LSE2 isn't implemented, "The CASP instructions require
	 * alignment to the total size of the memory being accessed."
	 * - 'ARM DDI 0487K.a C3.2.12.4 ("Compare and Swap")'
	 *
	 * When FEAT_LSE2 is implemented, "If all the bytes of the memory access
	 * lie within a 16-byte quantity aligned to 16 bytes and are to Normal
	 * Inner Write-Back, Outer Write-Back Cacheable memory, an unaligned
	 * access is performed." Otherwise, an alignment fault may be generated.
	 * - 'ARM DDI 0487K.a B2.13.2.1.2 ("Load-Exclusive/ Store-Exclusive and
	 *    Atomic instructions")'
	 *
	 * Therefore, the 16-byte cur_ptr array must be aligned to 16 bytes,
	 * since it's a hard requirement for !FEAT_LSE2, and since it's needed
	 * for FEAT_LSE2 in order to avoid generating alignment faults which are
	 * fatal in illegal contexts such as the cpuidle callbacks.
	 */
	struct pmu_stat *cur_ptr[2] __aligned(16);
	struct pmu_stat cur[2];
	bool idle;
	bool baseline;
	u64 throttle_after;
	struct sfd_data {
		raw_spinlock_t lock;
		u64 cpu_cyc;
		u64 const_cyc;
		bool stale;
	} sfd; /* Scale Frequency Data */
	struct htd_data {
		u64 start;
		u64 end;
		u64 cpu_cyc;
		u64 const_cyc;
	} htd; /* Hardware Throttle Data */
};

static DEFINE_PER_CPU(struct cpu_pmu, cpu_pmu_evs) = {
	.sfd.lock = __RAW_SPIN_LOCK_UNLOCKED(cpu_pmu_evs.sfd.lock)
};

static DEFINE_PER_CPU_READ_MOSTLY(bool, cpu_has_amu);
static DEFINE_PER_CPU_READ_MOSTLY(bool, cpu_has_amu_const);
static DEFINE_PER_CPU_READ_MOSTLY(u32, cpu_max_freq);

enum cpu_throttle_src {
	CPU_CPUFREQ_THROTTLE,
	CPU_HW_THROTTLE,
	MAX_CPU_THROTTLE_SRCS
};

struct throt_data {
	raw_spinlock_t throt_lock;
	raw_spinlock_t idle_cpu_lock;
	raw_spinlock_t rate_lock;
	cpumask_t cpus;
	unsigned int cap[MAX_CPU_THROTTLE_SRCS];
	unsigned int idle_cpus;
	unsigned int nr_domain_cpus;
	u64 last_htd_cntpct;
	u64 last_htd_end;
	struct fie_rate_info rate;
	u64 ramp_start;
	unsigned int ramp_rate;
	unsigned int prev_ramp_rate;
	unsigned int min_rate[];
};

static DEFINE_PER_CPU_READ_MOSTLY(struct throt_data *, domain_throt_data);

static DEFINE_STATIC_KEY_FALSE(fie_ready);
static DEFINE_MUTEX(fie_init_lock);
static bool fie_initialized;
static bool cpufreq_ready = !IS_ENABLED(CONFIG_ARM_QCOM_CPUFREQ_HW);
static int cpuhp_state;

enum pmu_events {
	CPU_CYCLES,
	PMU_EVT_MAX
};

static const u32 pmu_evt_id[PMU_EVT_MAX] = {
	[CPU_CYCLES] = ARMV8_PMUV3_PERFCTR_CPU_CYCLES
};

struct cpu_pmu_evt {
	struct perf_event *pev[PMU_EVT_MAX];
};

static DEFINE_PER_CPU(struct cpu_pmu_evt, pevt_pcpu);

static __always_inline bool cpu_supports_amu_const(int cpu)
{
	return per_cpu(cpu_has_amu_const, cpu);
}

void fie_init_cpu_domain(const struct cpumask *cpus, unsigned int max_freq)
{
	struct throt_data *t = per_cpu(domain_throt_data, cpumask_first(cpus));
	int cpu;

	/*
	 * Qualcomm's clock domains are fixed by the device tree. Reuse the
	 * same throttle data if CPUFreq registers the hardware again.
	 */
	if (!t) {
		t = kzalloc(struct_size(t, min_rate, nr_cpu_ids),
			    GFP_KERNEL | __GFP_NOFAIL);
		memset32(t->cap, UINT_MAX, ARRAY_SIZE(t->cap));
		raw_spin_lock_init(&t->throt_lock);
		raw_spin_lock_init(&t->idle_cpu_lock);
		raw_spin_lock_init(&t->rate_lock);
		cpumask_copy(&t->cpus, cpus);
		t->nr_domain_cpus = cpumask_weight(cpus);
		t->idle_cpus = t->nr_domain_cpus;
	}

	for_each_cpu(cpu, cpus) {
		per_cpu(cpu_max_freq, cpu) = max_freq;
		per_cpu(domain_throt_data, cpu) = t;
	}
}
EXPORT_SYMBOL_GPL(fie_init_cpu_domain);

static struct perf_event *create_pev(struct perf_event_attr *attr, int cpu)
{
	return perf_event_create_kernel_counter(attr, cpu, NULL, NULL, NULL);
}

static void release_perf_events(int cpu)
{
	struct cpu_pmu_evt *cpev = &per_cpu(pevt_pcpu, cpu);
	int i;

	for (i = 0; i < PMU_EVT_MAX; i++) {
		if (IS_ERR(cpev->pev[i]))
			break;

		perf_event_release_kernel(cpev->pev[i]);
	}
}

static int create_perf_events(int cpu)
{
	struct cpu_pmu_evt *cpev = &per_cpu(pevt_pcpu, cpu);
	struct perf_event_attr attr = {
		.type = PERF_TYPE_RAW,
		.size = sizeof(attr),
		.pinned = 1,
		/*
		 * Request a long counter (i.e., 64-bit instead of 32-bit) by
		 * setting bit 0 in config1. See armv8pmu_event_is_64bit().
		 */
		.config1 = 0x1
	};
	int i;

	for (i = 0; i < PMU_EVT_MAX; i++) {
		attr.config = pmu_evt_id[i];
		cpev->pev[i] = create_pev(&attr, cpu);
		if (IS_ERR(cpev->pev[i]))
			goto release_pevs;
	}

	/*
	 * armv8pmu_get_event_idx() may use a programmable counter when
	 * index zero is busy. fie_pmu_read() reads PMCCNTR_EL0 directly.
	 */
	if (READ_ONCE(cpev->pev[CPU_CYCLES]->state) != PERF_EVENT_STATE_ACTIVE ||
	    READ_ONCE(cpev->pev[CPU_CYCLES]->hw.idx) != 0) {
		release_perf_events(cpu);
		return -EBUSY;
	}

	return 0;

release_pevs:
	release_perf_events(cpu);
	return PTR_ERR(cpev->pev[i]);
}

/*
 * These are the optimized functions for reading the PMU/AMU event counters for
 * each supported SoC.
 *
 * The generic timer counter (CNTPCT_EL0) is read directly for the lowest
 * possible latency incurred from reading the current time, as well as the
 * greatest precision since we can convert the number of ticks into nanoseconds
 * without sched_clock()'s approximation that aims to do the conversion as
 * quickly as possible at a loss of precision. The preceeding ISB prevents
 * speculative reads of the counter register, though is unnecessary when
 * CNTPCTSS_EL0 is available (which is indicated at runtime via ARM64_HAS_ECV).
 *
 * Next, the constant cycles counter is read. On CPUs which don't support the
 * AMU constant cycles event, the value from the generic timer counter is used
 * instead. The AMU constant cycles event is useful because it always stops
 * incrementing when the CPU is in WFE/WFI, which can be entered from a number
 * of places in the kernel besides cpuidle, such as __delay(). CPUs which don't
 * support AMU constant cycles only account for WFI from cpuidle; as a result,
 * the CPU frequency calculation for such CPUs may be lower than expected. This
 * is because of unaccounted WFE/WFI activity, since the generic timer counter
 * doesn't stop incrementing in WFE/WFI. This isn't typically a huge problem,
 * but it's worth noting.
 *
 * Then, the CPU cycles are read from AMU event counters on CPUs which support
 * AMU. On SoCs where this isn't the case, the value is read directly from the
 * PMU cycle count register (PMCCNTR_EL0) configured by the PMUv3 driver. This
 * is done directly in assembly rather than using the perf event API in order to
 * achieve the best possible accuracy, since any delays between the counter
 * reads injects inaccuracy into later calculations performed on these values.
 *
 * A succeeding ISB ensures all counter register reads are complete before the
 * CPU proceeds. Any instruction reordering within the ISBs is of negligible
 * consequence, so no barriers are used in between the counter reads.
 *
 * These functions must be noinline in order to force the compiler to align them
 * to an L1 cache line. The goal is to fit all of the MRS instructions in each
 * function into the same cache line, to avoid timing discrepancies between one
 * MRS and another. A stall due to a cache line fill to get the next MRS can
 * influence calculations using these readings; e.g., if the current time is
 * read first and then the current number of CPU cycles is read next after a
 * stall due to fetching the instruction from beyond L1, the resulting CPU
 * frequency calculation from these figures would produce a higher result than
 * expected.
 *
 * None of these functions have stack-allocated variables. Therefore, the
 * prologue of each function may consist of up to two instructions: BTI and
 * PACIASP, from CONFIG_ARM64_BTI_KERNEL and CONFIG_ARM64_PTR_AUTH_KERNEL,
 * respectively. This leaves room for six instructions to be guaranteed to fit
 * within the same cache line as the prologue, which is enough to cover all MRS
 * instruction sequences for every SoC, including ISBs.
 *
 * The resulting counter values are stored into a `struct pmu_stat` using a
 * compound literal to encourage the compiler to reorder or coalesce the stores
 * as it sees fit, without being constrained by any explicit store ordering
 * declared at compile time (e.g., `stat->foo = foo; stat->bar = bar; ...`).
 */
static noinline void __aligned(L1_CACHE_BYTES)
fie_amu_const_read(struct pmu_stat *stat)
{
	register u64 cntpct, const_cyc, cpu_cyc;

	asm volatile("isb\n\t"
		     "mrs %0, cntpct_el0\n\t"
		     __mrs_s("%1", SYS_AMEVCNTR0_CONST_EL0)
		     __mrs_s("%2", SYS_AMEVCNTR0_CORE_EL0)
		     "isb"
		     : "=r" (cntpct), "=r" (const_cyc), "=r" (cpu_cyc));

	*stat = (typeof(*stat)){ cntpct, const_cyc, cpu_cyc };
}

static noinline void __aligned(L1_CACHE_BYTES)
fie_amu_read(struct pmu_stat *stat)
{
	register u64 cntpct, cpu_cyc;

	asm volatile("isb\n\t"
		     "mrs %0, cntpct_el0\n\t"
		     __mrs_s("%1", SYS_AMEVCNTR0_CORE_EL0)
		     "isb"
		     : "=r" (cntpct), "=r" (cpu_cyc));

	*stat = (typeof(*stat)){ cntpct, cntpct, cpu_cyc };
}

static noinline void __aligned(L1_CACHE_BYTES)
fie_pmu_read(struct pmu_stat *stat)
{
	register u64 cntpct, cpu_cyc;

	asm volatile("isb\n\t"
		     "mrs %0, cntpct_el0\n\t"
		     "mrs %1, pmccntr_el0\n\t"
		     "isb"
		     : "=r" (cntpct), "=r" (cpu_cyc));

	*stat = (typeof(*stat)){ cntpct, cntpct, cpu_cyc };
}

static void pmu_get_stats(struct pmu_stat *stat)
{
	int cpu = raw_smp_processor_id();

	/* Read the stats using the matching assembly function */
	if (likely(per_cpu(cpu_has_amu, cpu))) {
		if (cpu_supports_amu_const(cpu))
			fie_amu_const_read(stat);
		else
			fie_amu_read(stat);
	} else {
		fie_pmu_read(stat);
	}
}

/*
 * ARM DDI 0487K.a B2.2.1 ("Requirements for single-copy atomicity"):
 * "Reads that are generated by a Load Pair instruction that loads two
 *  general-purpose registers and are aligned to the size of the load to each
 *  register are treated as two single-copy atomic reads, one for each register
 *  being loaded."
 *
 * So using LDP to read the old values for the cmpxchg_double() loop guarantees
 * that they are _individually_ read without data races. This is *not* the same
 * as one atomic 128-bit load, but rather two atomic 64-bit loads, so it is
 * possible to observe an impossible combination of the two 64-bit quantities.
 */
#define pmu_read_cur_ptrs(pmu, val1, val2) \
	asm volatile("ldp %[v1], %[v2], %[v]"				\
		     : [v1] "=r" (val1), [v2] "=r" (val2)		\
		     : [v] "Q" (*(__uint128_t *)pmu->cur_ptr))

/*
 * Helpers to locklessly grab a pmu_stat pointer and put it back, with or
 * without having updated it. This is implemented by keeping pointers saved for
 * two pmu_stat structs and moving them around with a 128-bit cmpxchg, since
 * there is only one producer (a specific CPU) and one consumer, so at most only
 * two pmu_stat copies are needed at any given moment.
 *
 * The goal is to always consume the newest pmu_stat data without blocking CPUs
 * from producing new pmu_stat data. Hence the lockless scheme using
 * cmpxchg_double_local(), which is just cmpxchg_double() without any explicit
 * memory ordering semantics.
 *
 * When a CPU updates the pmu_stat with fresh data, a pointer to the newest
 * pmu_stat is kept around to be read locklessly.
 *
 * pmu_get_cur_writer() gets the older pmu_stat (pmu->cur_ptr[1]), so that it
 * can be overwritten with new data. If pmu->cur_ptr[1] is NULL then that means
 * a reader is still busy reading the last pmu_stat and hasn't touched the
 * newest pmu_stat that was generated. When this happens, the newest pmu_stat is
 * returned so that it can be overwritten with even newer data.
 *
 * pmu_put_cur_writer() always puts the writer's pmu_stat back into the newest
 * pmu_stat slot, since it always has the newest data.
 */
#define __PMU_CMPXCHG_DBL_LOOP(new1_expr, new2_expr) \
	struct pmu_stat *old1, *old2, *new1, *new2;			\
	do {								\
		pmu_read_cur_ptrs(pmu, old1, old2);			\
		new1 = (new1_expr), new2 = (new2_expr);			\
	} while (!cmpxchg_double_local(&pmu->cur_ptr[0],		\
				       &pmu->cur_ptr[1],		\
				       old1, old2, new1, new2))
#define pmu_get_cur_writer(pmu) \
({									\
	__PMU_CMPXCHG_DBL_LOOP(old2 ? old1 : NULL, NULL);		\
	old2 ? old2 : old1;						\
})
#define pmu_put_cur_writer(pmu, cur) \
({									\
	__PMU_CMPXCHG_DBL_LOOP(cur, old1 ? old1 : old2);		\
})

static void pmu_update_stats(int cpu, struct cpu_pmu *pmu,
			     struct pmu_stat *cur, struct pmu_stat *prev)
{
	struct pmu_stat *cur_ptr;

	if (prev) {
		struct pmu_stat *ptr1, *ptr2;

		/*
		 * Since we only need to read the latest stats, and we are the
		 * only producer of new stats, no synchronization is needed. But
		 * the latest stat pointer may have been taken by a reader, in
		 * which case we can still find it knowing that it's not the
		 * pointer stored in ptr2.
		 */
		pmu_read_cur_ptrs(pmu, ptr1, ptr2);
		if (!ptr1)
			ptr1 = &pmu->cur[!(ptr2 - &pmu->cur[0])];
		*prev = *ptr1;
	}

	pmu_get_stats(cur);

	/* Publish the updated stats */
	cur_ptr = pmu_get_cur_writer(pmu);
	*cur_ptr = *cur;
	pmu_put_cur_writer(pmu, cur_ptr);
}

/* Must be called with t->throt_lock held */
static void update_thermal_pressure(struct throt_data *t,
				    enum cpu_throttle_src src, unsigned int cap)
{
	unsigned int limit = min(t->cap[CPU_CPUFREQ_THROTTLE], t->cap[CPU_HW_THROTTLE]);

	if (t->cap[src] == cap)
		return;

	WRITE_ONCE(t->cap[src], cap);
	cap = min(t->cap[CPU_CPUFREQ_THROTTLE], t->cap[CPU_HW_THROTTLE]);
	if (limit != cap)
		arch_update_hw_pressure(&t->cpus, cap);
}

void fie_cpufreq_pressure(int cpu, unsigned int cap)
{
	struct throt_data *t = per_cpu(domain_throt_data, cpu);
	unsigned long flags;

	if (!t)
		return;

	/* Update the throttle set via cpufreq policy (e.g., via LMh) */
	raw_spin_lock_irqsave(&t->throt_lock, flags);
	update_thermal_pressure(t, CPU_CPUFREQ_THROTTLE, cap);
	raw_spin_unlock_irqrestore(&t->throt_lock, flags);
}
EXPORT_SYMBOL_GPL(fie_cpufreq_pressure);

/* Called with rate_lock held. Only actual rate changes start a ramp. */
static void fie_update_rate(struct throt_data *t, unsigned int freq)
{
	u64 now = arch_counter_get_cntpct();
	int cpu;

	/*
	 * Keep the lowest requests in this ramp interval and the previous
	 * one. A tick may split a series of overlapping transitions.
	 */
	if (now - t->ramp_start >= cpu_ramp_up_lat_cntpct) {
		if (now - t->rate.last_change < cpu_ramp_up_lat_cntpct)
			t->prev_ramp_rate = t->ramp_rate;
		else
			t->prev_ramp_rate = t->rate.freq;
		t->ramp_start = now;
		t->ramp_rate = freq;
	} else {
		t->ramp_rate = min(t->ramp_rate, freq);
	}

	/* Each sibling closes its measurement window on its own tick. */
	if (freq < t->rate.freq) {
		for_each_cpu(cpu, &t->cpus)
			t->min_rate[cpu] = min(t->min_rate[cpu], freq);
	}
	t->rate.freq = freq;
	WRITE_ONCE(t->rate.last_change, now);
	/* Overlapping requests share the first unlatched deadline. */
	if (!freq)
		t->rate.set_time = 0;
	else if (!t->rate.set_time)
		t->rate.set_time = now;
}

void fie_rate_set(int cpu, unsigned int freq)
{
	struct throt_data *t = per_cpu(domain_throt_data, cpu);
	unsigned long flags;

	if (!t)
		return;

	raw_spin_lock_irqsave(&t->rate_lock, flags);
	if (freq != t->rate.freq)
		fie_update_rate(t, freq);
	raw_spin_unlock_irqrestore(&t->rate_lock, flags);

	if (!freq) {
		raw_spin_lock_irqsave(&t->throt_lock, flags);
		update_thermal_pressure(t, CPU_HW_THROTTLE, UINT_MAX);
		raw_spin_unlock_irqrestore(&t->throt_lock, flags);
	}
}
EXPORT_SYMBOL_GPL(fie_rate_set);

static unsigned int fie_rate_info(struct throt_data *t, struct fie_rate_info *r,
				  int cpu, const struct htd_data *htd)
{
	unsigned int floor;
	u64 ramp_end;

	raw_spin_lock(&t->rate_lock);
	*r = t->rate;
	ramp_end = r->last_change + cpu_ramp_up_lat_cntpct;
	floor = r->freq;
	if (htd->start < ramp_end)
		floor = min(floor, t->min_rate[cpu]);

	/* A request still in flight can contribute to the next tick. */
	t->min_rate[cpu] = htd->end < ramp_end ?
			   min(t->prev_ramp_rate, t->ramp_rate) : r->freq;
	raw_spin_unlock(&t->rate_lock);
	return floor;
}

static void fie_rate_latched(struct throt_data *t, const struct fie_rate_info *cookie)
{
	raw_spin_lock(&t->rate_lock);
	if (t->rate.set_time == cookie->set_time &&
	    t->rate.last_change == cookie->last_change &&
	    t->rate.freq == cookie->freq)
		t->rate.set_time = 0;
	raw_spin_unlock(&t->rate_lock);
}

static void reset_htd_data(struct htd_data *htd)
{
	htd->cpu_cyc = htd->const_cyc = htd->start = htd->end = 0;
}

static void add_htd_data(struct htd_data *htd, const struct pmu_stat *cur,
			 const struct pmu_stat *prev)
{
	/* Record the starting time of this sample window */
	if (!htd->start)
		htd->start = prev->cntpct;

	/* Accumulate data for calculating the CPU's frequency */
	htd->end = cur->cntpct;
	htd->cpu_cyc += cur->cpu_cyc - prev->cpu_cyc;
	htd->const_cyc += cur->const_cyc - prev->const_cyc;
}

static void update_cpu_hw_throttle(void)
{
	int cpu = raw_smp_processor_id();
	struct throt_data *t = per_cpu(domain_throt_data, cpu);
	struct cpu_pmu *pmu = &per_cpu(cpu_pmu_evs, cpu);
	struct htd_data *htd = &pmu->htd;
	struct fie_rate_info rate_info;
	u64 freq, max_freq, ramp_ticks = 0;
	unsigned int floor;

	if (!t || !cpu_active(cpu) || !pmu->cur_ptr[0] || pmu->idle)
		goto reset_stats;

	/*
	 * Check that enough time has passed to measure the CPU's frequency. If
	 * not, it means that the CPU spent so much time idle during this jiffy
	 * that checking for hardware throttling is pointless; as such, the
	 * stats should be reset so that stale data is not carried forward.
	 */
	if (htd->start && htd->start < pmu->throttle_after)
		ramp_ticks = pmu->throttle_after - htd->start;
	if (htd->const_cyc < cpu_min_sample_cntpct + ramp_ticks)
		goto no_sample;

	/* Calculate the measured frequency */
	max_freq = per_cpu(cpu_max_freq, cpu);
	/* Allow zero cycles during the overlap to bound the post-ramp rate. */
	freq = measured_freq_khz(htd->cpu_cyc, htd->const_cyc - ramp_ticks);
	freq = min(max_freq, freq);

	/*
	 * It may take a while for a CPU frequency change to latch, or the
	 * hardware may have other intentions and opaquely refuse to switch a
	 * CPU domain to the governor's desired target frequency due to hardware
	 * throttling. This is evident by observing the real CPU frequency
	 * measured via the cycle counter: sometimes it takes several
	 * milliseconds for a frequency switch to latch, while other times under
	 * heavy load the target frequency won't latch indefinitely due to
	 * hardware throttling.
	 *
	 * Therefore, when a CPU frequency switch to a higher frequency exceeds
	 * a specified latency threshold, tell the scheduler to assume that the
	 * respective CPU domain is throttled to the actual measured frequency.
	 * This helps mitigate misguided scheduling decisions from hurting
	 * performance, since the scheduler would be otherwise unaware that a
	 * CPU domain is throttled.
	 */
	floor = fie_rate_info(t, &rate_info, cpu, htd);
	if (!rate_info.freq || htd->end < rate_info.last_change)
		goto no_sample;

	/*
	 * Assume the raw measured frequency is the same as the set frequency
	 * if they are sufficiently close to each other.
	 */
	if (cpu_freqs_similar(freq, rate_info.freq))
		freq = rate_info.freq;

	if (freq < rate_info.freq) {
		/*
		 * If the measured frequency is below the target frequency, it
		 * can be due to two reasons: unknown hardware throttling or
		 * high transition latency to the requested frequency. In the
		 * case of high transition latency, give the transition at least
		 * cpu_ramp_up_lat_cntpct timer ticks to latch before telling
		 * the scheduler that this CPU domain is throttled.
		 */
		if (htd->start < rate_info.set_time + cpu_ramp_up_lat_cntpct &&
		    (floor == rate_info.freq || htd->start >= rate_info.set_time))
			goto no_sample;
		/* A mixed sample can only prove a deficit below every vote. */
		if (cpu_freqs_similar(freq, floor))
			goto no_sample;
	} else {
		/* Reject sample windows older than the last rate switch */
		if (ramp_ticks || htd->start < rate_info.last_change)
			goto no_sample;

		/*
		 * Notify that the requested rate is now "latched"; i.e., that
		 * the measured frequency is either at or above the target.
		 */
		if (rate_info.set_time)
			fie_rate_latched(t, &rate_info);

		/* Indicate there's no hardware throttle detected */
		freq = UINT_MAX;
	}

	/*
	 * Report the throttle detected by measuring the real frequency, unless
	 * there's a newer frequency measurement from another CPU in the domain.
	 */
	raw_spin_lock(&t->throt_lock);
	if (htd->start > t->last_htd_cntpct &&
	    READ_ONCE(t->rate.last_change) == rate_info.last_change) {
		t->last_htd_cntpct = htd->start;
		t->last_htd_end = htd->end;
		update_thermal_pressure(t, CPU_HW_THROTTLE, freq);
	}
	raw_spin_unlock(&t->throt_lock);
	goto reset_stats;

no_sample:
	/* Siblings may alternate short bursts without idling together. */
	if (READ_ONCE(t->cap[CPU_HW_THROTTLE]) != UINT_MAX) {
		raw_spin_lock(&t->throt_lock);
		if (arch_counter_get_cntpct() - t->last_htd_end >= cpu_max_htd_age)
			update_thermal_pressure(t, CPU_HW_THROTTLE, UINT_MAX);
		raw_spin_unlock(&t->throt_lock);
	}
reset_stats:
	reset_htd_data(htd);
}

static void set_cpu_hw_throttle_idle(int cpu, bool idle)
{
	struct throt_data *t = per_cpu(domain_throt_data, cpu);
	struct cpu_pmu *pmu = &per_cpu(cpu_pmu_evs, cpu);

	/* An idle exit may be the first callback seen at startup. */
	if (!t || pmu->idle == idle)
		return;

	pmu->idle = idle;
	raw_spin_lock(&t->idle_cpu_lock);
	if (idle) {
		/*
		 * Clear the measured hardware throttle for the CPU domain when
		 * all CPUs in the domain are idle.
		 */
		if (++t->idle_cpus == t->nr_domain_cpus) {
			raw_spin_lock(&t->throt_lock);
			update_thermal_pressure(t, CPU_HW_THROTTLE, UINT_MAX);
			raw_spin_unlock(&t->throt_lock);
		}
	} else {
		t->idle_cpus--;
		raw_spin_lock(&t->rate_lock);
		t->min_rate[cpu] = t->rate.freq;
		raw_spin_unlock(&t->rate_lock);
	}
	raw_spin_unlock(&t->idle_cpu_lock);
}

static void reset_sfd_data(struct sfd_data *sfd)
{
	sfd->cpu_cyc = sfd->const_cyc = sfd->stale = 0;
}

static bool fie_sample(int cpu, struct cpu_pmu *pmu, struct pmu_stat *cur,
		       struct pmu_stat *prev)
{
	struct sfd_data *sfd = &pmu->sfd;

	pmu_update_stats(cpu, pmu, cur, prev);
	if (unlikely(!pmu->baseline)) {
		pmu->baseline = true;
		pmu->throttle_after = cur->cntpct + cpu_ramp_up_lat_cntpct;
		return false;
	}
	if (likely(cur->cpu_cyc > prev->cpu_cyc &&
		   cur->const_cyc > prev->const_cyc))
		return true;

	/* Two reads can fall within the same timer tick. */
	if (cur->const_cyc == prev->const_cyc && cur->cpu_cyc >= prev->cpu_cyc &&
	    cur->cntpct - prev->cntpct <= 1)
		return true;

	/* Both AMU counters may have remained stopped throughout WFI. */
	if (pmu->idle && cur->cpu_cyc == prev->cpu_cyc &&
	    cur->const_cyc == prev->const_cyc)
		return false;

	reset_htd_data(&pmu->htd);
	raw_spin_lock(&sfd->lock);
	reset_sfd_data(sfd);
	raw_spin_unlock(&sfd->lock);
	return false;
}

static void add_sfd_data(struct sfd_data *sfd, const struct pmu_stat *cur,
			 const struct pmu_stat *prev)
{
	u64 delta_const_cyc = cur->const_cyc - prev->const_cyc;

	/*
	 * Check the delta since the last reading and ditch any stale readings
	 * if this sample window is sufficiently large.
	 */
	if (sfd->stale && delta_const_cyc >= cpu_min_sample_cntpct)
		reset_sfd_data(sfd);

	/* Accumulate data for calculating the CPU's frequency */
	sfd->cpu_cyc += cur->cpu_cyc - prev->cpu_cyc;
	sfd->const_cyc += delta_const_cyc;
}

static void update_freq_scale(int cpu, struct rq *rq, bool local_cpu)
{
	struct cpu_pmu *pmu = &per_cpu(cpu_pmu_evs, cpu);
	struct sfd_data *sfd = &pmu->sfd;
	struct htd_data *htd = &pmu->htd;
	struct pmu_stat cur, prev;

	if (!READ_ONCE(pmu->cur_ptr[0]))
		goto remote;

	/* Timer ticks include WFI even when an IRQ updates the runqueue. */
	if (local_cpu && pmu->idle && !cpu_supports_amu_const(cpu))
		local_cpu = false;

	if (local_cpu) {
		if (!fie_sample(cpu, pmu, &cur, &prev))
			goto remote;
		if (!pmu->idle && cur.cntpct > pmu->throttle_after)
			add_htd_data(htd, &cur, &prev);
	}

	/*
	 * Don't race with remote CPUs which may update the current CPU's
	 * runqueue clock and thus access sfd in parallel, and vice versa.
	 */
	raw_spin_lock(&sfd->lock);
	if (local_cpu)
		add_sfd_data(sfd, &cur, &prev);

	/*
	 * Set the CPU frequency scale measured via counters if enough data is
	 * present for the runqueue that's getting its clock updated (and thus
	 * about to use the frequency scale). This excludes idle time because
	 * although the cycle counter stops incrementing while the CPU idles,
	 * the system timer doesn't.
	 */
	if (rq->cpu == cpu) {
		if (sfd->const_cyc >= cpu_min_sample_cntpct) {
			u64 max_freq = per_cpu(cpu_max_freq, cpu);
			u64 freq;

			/* Report the measured frequency and reset the stats */
			freq = measured_freq_khz(sfd->cpu_cyc, sfd->const_cyc);
			freq = min(max_freq, freq);
			WRITE_ONCE(per_cpu(arch_freq_scale, cpu),
				   SCHED_CAPACITY_SCALE * freq / max_freq);
			reset_sfd_data(sfd);
		} else if (sfd->const_cyc) {
			/*
			 * Track that the sfd statistics now contain stale data,
			 * since the frequency measurement won't perfectly
			 * correlate to the runqueue clock update window
			 * anymore. Keeping stale data for a previous window
			 * technically perpetuates this inaccuracy, but it is
			 * better than being unable to update the CPU frequency
			 * scale due to not having accumulated enough data. The
			 * stale data won't be used if the next window is long
			 * enough to compute the CPU's frequency.
			 */
			sfd->stale = true;
		}
	}
	raw_spin_unlock(&sfd->lock);

remote:
	/*
	 * Update the frequency scale data for the remote CPU when the updated
	 * runqueue doesn't belong to this CPU. This recursion is bounded.
	 */
	if (rq->cpu != cpu)
		update_freq_scale(rq->cpu, rq, false);
}

/*
 * Called from update_rq_clock(), just before update_rq_clock_task(). This way,
 * the CPU's frequency scale info has a chance to get updated just before it is
 * used by update_rq_clock_pelt() for computing load.
 */
void fie_update_rq_clock(struct rq *rq)
{
	int cpu = raw_smp_processor_id();

	/* Don't race with reboot or probe, since this isn't a vendor hook */
	if (!static_branch_unlikely(&fie_ready))
		return;

	/* Don't race with CPU hotplug for this CPU or the runqueue's CPU */
	if (unlikely(!cpu_active(cpu) || !cpu_active(rq->cpu)))
		return;

	/*
	 * Update the local CPU's frequency scale info, even if the runqueue in
	 * question doesn't belong to the current CPU. This way, any runqueue
	 * clock updates for remote CPUs will have fresh counter data, for when
	 * the current CPU's runqueue is the one being updated remotely.
	 *
	 * This also handles updating the frequency scale info for the remote
	 * CPU if the runqueue is indeed remote.
	 *
	 * Although the measured CPU frequency is ignored by PELT for the idle
	 * task, measurements are still allowed inside the idle task so that IRQ
	 * load average can still be tracked accurately for interrupts which
	 * fire while the idle task runs. There is otherwise no point to
	 * measuring CPU frequency within the idle task. PELT only cares about
	 * precisely tracking non-idle tasks' runtime, which it does in terms of
	 * time a task consumed relative to CPU frequency, so that the scheduler
	 * can accurately calculate the load of each actual task.
	 */
	update_freq_scale(cpu, rq, true);
}

/*
 * Called from scheduler_tick() just before it updates the thermal load average.
 * Updates the measured hardware throttle of this CPU domain just before that
 * happens. update_cpu_hw_throttle() checks the starting time of the sample
 * window to ensure that only the latest measurements from a CPU in a CPU domain
 * are used.
 */
void fie_tick_entry(void)
{
	/* Don't race with reboot or probe, since this isn't a vendor hook */
	if (!static_branch_unlikely(&fie_ready))
		return;

	update_cpu_hw_throttle();
}

static void fie_cpu_idle(int cpu, bool idle)
{
	struct cpu_pmu *pmu = &per_cpu(cpu_pmu_evs, cpu);
	struct sfd_data *sfd = &pmu->sfd;
	struct htd_data *htd = &pmu->htd;
	struct pmu_stat cur, prev;

	/* Don't race with reboot */
	if (!static_branch_unlikely(&fie_ready))
		return;

	/* Don't race with CPU hotplug */
	if (unlikely(!cpu_active(cpu) || !pmu->cur_ptr[0]))
		return;

	if (idle) {
		set_cpu_hw_throttle_idle(cpu, true);

		/* Update the current counters one last time before idling */
		if (!fie_sample(cpu, pmu, &cur, &prev))
			return;

		/* Accumulate data for calculating the CPU's frequency */
		raw_spin_lock(&sfd->lock);
		add_sfd_data(sfd, &cur, &prev);
		raw_spin_unlock(&sfd->lock);
	} else {
		/*
		 * For CPUs which don't support AMU const cycles: update the
		 * counters upon exiting idle without accumulating frequency
		 * data, in order to disregard all statistics from the period
		 * when the CPU was idle. This is because the system timer keeps
		 * incrementing while the CPU is idle, while the cycle counter
		 * doesn't because the CPU clock is gated in idle. This isn't a
		 * problem for AMU const cycles because it *does* stop
		 * incrementing while the CPU is idle.
		 */
		if (!cpu_supports_amu_const(cpu)) {
			pmu_update_stats(cpu, pmu, &cur, NULL);
			pmu->baseline = true;
		} else if (fie_sample(cpu, pmu, &cur, &prev)) {
			/* Keep active AMU cycles, or rebase a reset counter. */
			raw_spin_lock(&sfd->lock);
			add_sfd_data(sfd, &cur, &prev);
			raw_spin_unlock(&sfd->lock);
		}
		set_cpu_hw_throttle_idle(cpu, false);
		pmu->throttle_after = cur.cntpct + cpu_ramp_up_lat_cntpct;

		/* Discard stale hardware throttle detection data */
		reset_htd_data(htd);
	}
}

void fie_idle_enter(void)
{
	fie_cpu_idle(raw_smp_processor_id(), true);
}

void fie_idle_exit(void)
{
	unsigned long flags;

	/*
	 * Qualcomm LPM can return with IRQs enabled. Keep the whole hook,
	 * including the fie_ready check, serialized with the scheduler tick
	 * and the synchronous IPI in fie_reboot().
	 */
	local_irq_save(flags);
	fie_cpu_idle(raw_smp_processor_id(), false);
	local_irq_restore(flags);
}

static void fie_tick(void)
{
}

static struct scale_freq_data fie_sfd = {
	.source = SCALE_FREQ_SOURCE_ARCH,
	.set_freq_scale = fie_tick
};

static int fie_cpuhp_up(unsigned int cpu)
{
	struct cpu_pmu *pmu = &per_cpu(cpu_pmu_evs, cpu);
	struct sfd_data *sfd = &pmu->sfd;
	struct htd_data *htd = &pmu->htd;
	bool has_amu;
	int ret;

	/* Do not take over scaling for a policy that failed to start. */
	if (!cpufreq_cpu_get_raw(cpu) || !per_cpu(cpu_max_freq, cpu))
		return 0;

	has_amu = cpu_has_amu_feat(cpu) && read_sysreg_s(SYS_AMEVCNTR0_CORE_EL0);
	per_cpu(cpu_has_amu, cpu) = has_amu;
	per_cpu(cpu_has_amu_const, cpu) =
		has_amu && read_sysreg_s(SYS_AMEVCNTR0_CONST_EL0);

	if (!has_amu) {
		ret = create_perf_events(cpu);
		if (ret)
			return 0;
	}

	pmu->baseline = false;

	/* Initialize the pointers to the saved CPU stats */
	pmu->cur_ptr[0] = &pmu->cur[0];
	pmu->cur_ptr[1] = &pmu->cur[1];

	/*
	 * Update and reset the statistics for this CPU as it comes online. No
	 * need to take any locks since `cpu_active(cpu) == false`, so no shared
	 * data can be accessed concurrently with the hotplug handler. Disabling
	 * IRQs when reading the PMU statistics is needed to prevent interrupts
	 * from firing during the measurement and thus skewing the data.
	 */
	local_irq_disable();
	pmu_get_stats(&pmu->cur[0]);
	local_irq_enable();
	reset_sfd_data(sfd);
	reset_htd_data(htd);

	topology_clear_scale_freq_source(SCALE_FREQ_SOURCE_ARCH, cpumask_of(cpu));
	topology_set_scale_freq_source(&fie_sfd, cpumask_of(cpu));

	/* Account this CPU as active exactly once. */
	pmu->idle = true;
	local_irq_disable();
	set_cpu_hw_throttle_idle(cpu, false);
	local_irq_enable();
	return 0;
}

static int fie_cpuhp_down(unsigned int cpu)
{
	struct cpu_pmu *pmu = &per_cpu(cpu_pmu_evs, cpu);

	if (!pmu->cur_ptr[0])
		return 0;

	pmu->cur_ptr[0] = NULL;
	topology_clear_scale_freq_source(SCALE_FREQ_SOURCE_ARCH,
					 cpumask_of(cpu));
	if (!per_cpu(cpu_has_amu, cpu))
		release_perf_events(cpu);

	/*
	 * Set the hardware throttle idle flag for this CPU, so this CPU is
	 * considered idle insofar as the hardware throttle detection is
	 * concerned. IRQs must be disabled around set_cpu_hw_throttle_idle()
	 * because this may be the last non-idle CPU in the domain, in which
	 * case t->throt_lock would be taken, requiring IRQs to be disabled.
	 */
	local_irq_disable();
	set_cpu_hw_throttle_idle(cpu, true);
	local_irq_enable();
	return 0;
}

static int fie_reboot(struct notifier_block *notifier, unsigned long val,
		      void *cmd)
{
	/*
	 * Disable all hooks and clear scale_freq source to prevent further PMU
	 * register access after this. PMU registers must not be accessed after
	 * kvm_reboot() finishes; attempting to do so will fault.
	 *
	 * This also needs to kick all CPUs to ensure that the scheduler and
	 * cpuidle hooks aren't running anymore. This works because the hooks
	 * themselves are always called from IRQs-disabled context, so when the
	 * IPI kick goes through it means that all in-flight IRQs-disabled
	 * contexts are done executing. Thus, once kick_all_cpus_sync() returns,
	 * it is guaranteed that all hooks which may read PMU registers will
	 * observe `fie_ready == false`.
	 */
	mutex_lock(&fie_init_lock);
	fie_initialized = false;
	if (cpuhp_state > 0) {
		static_branch_disable(&fie_ready);
		kick_all_cpus_sync();
		cpuhp_remove_state_nocalls(cpuhp_state);
		topology_clear_scale_freq_source(SCALE_FREQ_SOURCE_ARCH,
						 cpu_possible_mask);
		cpuhp_state = 0;
	}
	mutex_unlock(&fie_init_lock);
	return NOTIFY_OK;
}

/* Use the highest priority in order to run before kvm_reboot() */
static struct notifier_block fie_reboot_nb = {
	.notifier_call = fie_reboot,
	.priority = INT_MAX
};

static void fie_report_sources(void)
{
	cpumask_t amu = CPU_MASK_NONE, pmu = CPU_MASK_NONE;
	cpumask_t fallback = CPU_MASK_NONE;
	int cpu;

	/* Snapshot the online CPUs before sampling can rotate cur_ptr. */
	cpus_read_lock();
	for_each_online_cpu(cpu) {
		if (!per_cpu(cpu_pmu_evs, cpu).cur_ptr[0])
			cpumask_set_cpu(cpu, &fallback);
		else if (per_cpu(cpu_has_amu, cpu))
			cpumask_set_cpu(cpu, &amu);
		else
			cpumask_set_cpu(cpu, &pmu);
	}
	cpus_read_unlock();

	pr_info("FIE: online CPUs: AMU=[%*pbl] PMU=[%*pbl] fallback=[%*pbl]\n",
		cpumask_pr_args(&amu), cpumask_pr_args(&pmu),
		cpumask_pr_args(&fallback));
}

/* Register after CPUFreq so its policies exist on every hotplug startup. */
static int fie_start_locked(void)
{
	if (!fie_initialized || !cpufreq_ready || cpuhp_state > 0)
		return 0;

	cpuhp_state = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "fie",
					fie_cpuhp_up, fie_cpuhp_down);
	if (cpuhp_state < 0)
		return cpuhp_state;

	fie_report_sources();
	static_branch_enable(&fie_ready);
	return 0;
}

void fie_cpufreq_ready(bool ready)
{
	int ret;

	mutex_lock(&fie_init_lock);
	cpufreq_ready = ready;
	if (ready) {
		ret = fie_start_locked();
		if (ret)
			pr_warn("FIE: CPU hotplug registration failed: %d\n", ret);
	} else if (cpuhp_state > 0) {
		static_branch_disable(&fie_ready);
		kick_all_cpus_sync();
		cpuhp_remove_state(cpuhp_state);
		cpuhp_state = 0;
	}
	mutex_unlock(&fie_init_lock);
}

static int __init fie_init(void)
{
	int ret;

	calc_cntpct_arith();
	ret = register_reboot_notifier(&fie_reboot_nb);
	if (ret)
		return ret;

	mutex_lock(&fie_init_lock);
	fie_initialized = true;
	ret = fie_start_locked();
	mutex_unlock(&fie_init_lock);
	return ret;
}
late_initcall(fie_init);