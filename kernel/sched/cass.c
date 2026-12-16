// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2023-2025 Sultan Alsawaf <sultan@kerneltoast.com>.
 */

/**
 * DOC: Capacity Aware Superset Scheduler (CASS) description
 *
 * The Capacity Aware Superset Scheduler (CASS) optimizes runqueue selection of
 * CFS tasks. By using CPU capacity as a basis for comparing the relative
 * utilization between different CPUs, CASS fairly balances load across CPUs of
 * varying capacities. This results in improved multi-core performance,
 * especially when CPUs are overutilized because CASS doesn't clip a CPU's
 * utilization when it eclipses the CPU's capacity.
 *
 * As a superset of capacity aware scheduling, CASS implements a hierarchy of
 * criteria to determine the better CPU to wake a task upon between CPUs that
 * have the same relative utilization. This way, single-core performance,
 * latency, and cache affinity are all optimized where possible.
 *
 * CASS doesn't feature explicit energy awareness but its basic load balancing
 * principle results in decreased overall energy, often better than what is
 * possible with explicit energy awareness. By fairly balancing load based on
 * relative utilization, all CPUs are kept at their lowest P-state necessary to
 * satisfy the overall load at any given moment.
 */

struct cass_cpu_cand {
	int cpu;
	unsigned int exit_lat;
	unsigned long cap;
	unsigned long cap_max;
	unsigned long cap_no_therm;
	unsigned long cap_orig;
	unsigned long eff_util;
	unsigned long util;
	unsigned int nr_running;
	bool fits;
	bool rt_blocked;
	bool rt_pinned;
};

/* Match scale_rt_capacity() while keeping a nonzero divisor. */
static __always_inline unsigned long
cass_remaining_capacity(unsigned long cap, unsigned long used, unsigned long irq)
{
	if (unlikely(used >= cap || irq >= cap))
		return 1;

	if (!used || !irq)
		return cap - used - irq;

	return max(scale_irq_capacity(cap - used, irq, cap), 1UL);
}

static __always_inline
void cass_cpu_util(struct cass_cpu_cand *c, int p_cpu, unsigned long p_avg,
		   unsigned long p_est, bool sub_curr, bool cfs_idle,
		   unsigned long uc_min)
{
	struct rq *rq = cpu_rq(c->cpu);
	struct cfs_rq *cfs_rq = &rq->cfs;
	unsigned long avg, est = 0, eff_cfs;
	unsigned long irq, used;

	/*
	 * Only task_cpu(p) still includes the wakee's PELT contribution.
	 * Dequeue already removed its estimate from the runqueue.
	 */
	avg = READ_ONCE(cfs_rq->avg.util_avg);
	if (c->cpu == p_cpu)
		lsub_positive(&avg, p_avg);
	if (sub_curr)
		lsub_positive(&avg, task_util(current));

	if (sched_feat(UTIL_EST)) {
		est = READ_ONCE(cfs_rq->avg.util_est);
		if (sub_curr)
			lsub_positive(&est, _task_util_est(current));
	}

	/*
	 * Rank relative load as cpu_util() does. For overload, a resident
	 * with high PELT and a wakee with a high estimate can both need
	 * the CPU. With no other runnable work after a fair handoff,
	 * the residual PELT belongs to sleeping tasks.
	 */
	c->util = max(avg + p_avg, est + p_est);
	eff_cfs = max(p_avg, p_est);
	if (!cfs_idle)
		eff_cfs += max(avg, est);

	/* Get the utilization of everything other than CFS tasks */
	irq = cpu_util_irq(rq);
	used = cpu_util_rt(rq) + cpu_util_dl(rq);

	/*
	 * Account for lost capacity due to time spent in RT/DL tasks and IRQs.
	 * Capacity is considered lost to RT tasks even when @p is an RT task in
	 * order to produce consistently balanced task placement results between
	 * CFS and RT tasks when CASS selects a CPU for them.
	 */
	c->cap = cass_remaining_capacity(c->cap_max, used, irq);

	/* Reuse the result unless thermal or frequency pressure differs. */
	c->cap_no_therm = c->cap;
	if (c->cap_max != c->cap_orig)
		c->cap_no_therm = cass_remaining_capacity(c->cap_orig, used, irq);

	/* Preserve unclipped demand when comparing overloaded CPUs. */
	c->eff_util = max3(eff_cfs + used + irq, uc_min, irq + cpu_bw_dl(rq));
	c->util = max(c->util, uc_min);
}

/*
 * Returns true if @p belongs to a latency-sensitive cgroup (e.g. Android's
 * top-app). Caller holds p->pi_lock in non-preemptible context.
 */
static __always_inline
bool cass_task_latency_sensitive(struct task_struct *p)
{
#ifdef CONFIG_UCLAMP_TASK_GROUP
	struct task_group *tg = task_group(p);

	return tg && READ_ONCE(tg->latency_sensitive);
#else
	return false;
#endif
}

static __always_inline
bool cass_rt_group_throttled(struct task_struct *p, int cpu)
{
#ifdef CONFIG_RT_GROUP_SCHED
	struct task_group *tg;

	/* PI-boosted tasks temporarily unthrottle their RT group hierarchy. */
	if (p->prio != p->normal_prio)
		return false;

	tg = rt_group_sched_enabled() ? task_group(p) : &root_task_group;
	for (; tg; tg = tg->parent) {
		struct rt_rq *rt_rq = tg->rt_rq ? tg->rt_rq[cpu] : NULL;

		if (rt_rq && READ_ONCE(rt_rq->rt_throttled) &&
		    !READ_ONCE(rt_rq->rt_nr_boosted))
			return true;
	}
#endif
	return false;
}

/*
 * Returns true if @c is a CPU with the maximum possible original capacity and
 * there's only one such CPU in the system (i.e., if @c is the prime CPU).
 */
static __always_inline
bool cass_prime_cpu(const struct cass_cpu_cand *c)
{
	/*
	 * On arm64, the prime CPU is always the last CPU. If it doesn't have
	 * the same original capacity as the prior CPU, then it is prime.
	 */
	return c->cpu == nr_cpu_ids - 1 &&
	       arch_scale_cpu_capacity(nr_cpu_ids - 2) != SCHED_CAPACITY_SCALE;
}

static inline bool cass_shares_resources(int cpu, int prev_cpu, int prev_llc_id)
{
#ifdef CONFIG_SCHED_SMT
	return cpus_share_resources(cpu, prev_cpu);
#else
	/* The previous CPU itself has already won or lost the tie. */
	return READ_ONCE(per_cpu(sd_llc_id, cpu)) == prev_llc_id;
#endif
}

/* Returns true if @a is a better CPU than @b */
static __always_inline
bool cass_cpu_better(const struct cass_cpu_cand *a,
		     const struct cass_cpu_cand *b,
		     int this_cpu, int prev_cpu, int prev_llc_id, bool sync,
		     unsigned int *nr_cands)
{
#define cass_cmp(a, b) ({ res = (a) - (b); })
#define cass_eq(a, b) ({ res = (a) == (b); })
	long res;

	/* Prefer the CPU that's not overloaded */
	if (cass_cmp(b->eff_util > b->cap_max, a->eff_util > a->cap_max))
		goto done;

	/* Both CPUs have the same overload status at this point. */
	if (a->eff_util > a->cap_max) {
		/* Scaling by at least one preserves distinct integer loads. */
		if (a->cap_max == b->cap_max && a->cap_max <= SCHED_CAPACITY_SCALE) {
			if (a->eff_util != b->eff_util) {
				res = a->eff_util < b->eff_util ? 1 : -1;
				goto done;
			}
		} else if (cass_cmp(b->eff_util * SCHED_CAPACITY_SCALE / b->cap_max,
				    a->eff_util * SCHED_CAPACITY_SCALE / a->cap_max)) {
			goto done;
		}
	}

	/* Prefer the CPU that fits the task */
	if (cass_cmp(a->fits, b->fits))
		goto done;

	/* Avoid the prime CPU only when both CPUs fit the task. */
	if (a->fits && cass_cmp(cass_prime_cpu(b), cass_prime_cpu(a)))
		goto done;

	/*
	 * PELT lags burst wakes. Rank queues in two-task bands so a gap of
	 * two always matters, without a pairwise threshold that can cycle
	 * when utilization breaks ties between adjacent depths.
	 */
	if (a->nr_running / 2 != b->nr_running / 2) {
		res = a->nr_running < b->nr_running ? 1 : -1;
		goto done;
	}

	/* Prefer the CPU with lower relative utilization */
	if (cass_cmp(b->util, a->util))
		goto done;

	/* Prefer the CPU that is idle */
	if (cass_cmp(!!a->exit_lat, !!b->exit_lat))
		goto done;

	if (sync) {
		/* Prefer the current CPU for sync wakes */
		if (cass_eq(a->cpu, this_cpu))
			goto done;
		if (b->cpu == this_cpu) {
			res = -1; /* Explicitly mark 'b' as winner to avoid res=0 tie */
			goto done;
		}
	}

	/* Prefer the CPU with lower idle exit latency */
	if (a->exit_lat != b->exit_lat) {
		res = a->exit_lat < b->exit_lat ? 1 : -1;
		goto done;
	}

	/* Prefer the CPU with higher capacity */
	if (cass_cmp(a->cap, b->cap))
		goto done;

	/* Prefer an unpinned CPU when load and effective capacity tie. */
	if (cass_cmp(b->rt_pinned, a->rt_pinned))
		goto done;

	if (cass_eq(a->cpu, prev_cpu))
		goto done;
	if (b->cpu == prev_cpu) {
		res = -1; /* Explicitly mark 'b' as winner to avoid res=0 tie */
		goto done;
	}

	if (prev_llc_id >= 0) {
		/* Prefer the CPU that shares cache resources with the previous CPU */
		if (cass_cmp(cass_shares_resources(a->cpu, prev_cpu, prev_llc_id),
			     cass_shares_resources(b->cpu, prev_cpu, prev_llc_id)))
			goto done;
	} else {
		/*
		 * LLC spans all CPUs (DynamIQ). Clear the residual 'res' value
		 * from the previous CPU check so perfect ties evaluate to 0.
		 */
		res = 0;
	}

	/* @a isn't a better CPU than @b. @res must be <=0 to indicate such. */
done:
	/* Strictly better candidate found, reset the reservoir counter */
	if (res > 0) {
		*nr_cands = 1;
		return true;
	}

	/* Perfect tie, apply reservoir sampling for a 1/N chance to swap */
	if (res == 0 && !reciprocal_scale(sched_rng(), ++(*nr_cands)))
		return true;

	return false;
}

static inline unsigned int cass_nr_running(struct rq *rq)
{
	unsigned int nr = READ_ONCE(rq->nr_running);
	unsigned int queued, runnable;

	if (!nr)
		return 0;

	/* Remote counters can change between reads. Bound both subtractions. */
	queued = READ_ONCE(rq->cfs.h_nr_queued);
	runnable = READ_ONCE(rq->cfs.h_nr_runnable);
	if (runnable >= queued)
		return nr;

	return nr - min(nr, queued - runnable);
}

static int cass_best_cpu(struct task_struct *p, int prev_cpu, bool sync, bool rt)
{
	struct cass_cpu_cand cands[2], *best = NULL;
	int this_cpu = raw_smp_processor_id();
	unsigned int nr_cands = 1;
	int p_cpu = rt ? -1 : task_cpu(p);
	unsigned long p_avg, p_est, p_util, uc_min, uc_max;
	bool latency_sensitive = cass_task_latency_sensitive(p);
	bool sync_fair = sync && current->sched_class == &fair_sched_class;
	bool has_idle = false;
	int cidx = 0, cpu, prev_llc_id;

	/*
	 * Get the utilization and uclamp thresholds for this task. Note that
	 * RT tasks don't have per-entity load tracking.
	 */
	p_avg = rt ? 0 : task_util(p);
	p_est = rt || !sched_feat(UTIL_EST) ? 0 : _task_util_est(p);
	p_util = max(p_avg, p_est);
	uc_min = uclamp_eff_value(p, UCLAMP_MIN);
	uc_max = uclamp_eff_value(p, UCLAMP_MAX);
	if (uc_min > uc_max)
		uc_min = uc_max;

	/*
	 * When the LLC spans all CPUs (e.g. DynamIQ), every candidate shares
	 * the cache with prev_cpu and the comparison can never produce a winner.
	 * When sched domains are torn down, sd_llc_id holds stale values. We
	 * identify this by making sd_llc RCU-safe. There is no need of rcu_read_lock()
	 * here since this is a non-preemptible context.
	 *
	 * In such scenarios, set prev_llc_id to -1 so that cass_cpu_better() skips
	 * the check entirely, avoiding unnecessary per_cpu() reads in the hot-path.
	 */
	if (unlikely(!rcu_dereference(per_cpu(sd_llc, prev_cpu))) ||
	    per_cpu(sd_llc_size, prev_cpu) >= nr_cpu_ids)
		prev_llc_id = -1;
	else
		prev_llc_id = READ_ONCE(per_cpu(sd_llc_id, prev_cpu));

	/*
	 * Find the best CPU to wake @p on. Although idle_get_state() requires
	 * an RCU read lock, an RCU read lock isn't needed because we're not
	 * preemptible and RCU-sched is unified with normal RCU. Therefore,
	 * non-preemptible contexts are implicitly RCU-safe.
	 */
	for_each_cpu_and(cpu, &p->cpus_allowed, cpu_active_mask) {
		/* Use the free candidate slot for @curr */
		struct cass_cpu_cand *curr = &cands[cidx];
		struct cpuidle_state *idle_state;
		struct rq *rq = cpu_rq(cpu);
		bool is_idle, truly_idle, sync_idle;

		/* The prime CPU cannot displace an eligible idle CPU. */
		curr->cpu = cpu;
		if (has_idle && cass_prime_cpu(curr))
			break;

		/*
		 * Check if this CPU is idle or only has SCHED_IDLE tasks. For
		 * sync wakes, treat the current CPU as idle if @current is the
		 * only running task.
		 */
		curr->nr_running = cass_nr_running(rq);
		sync_idle = sync && cpu == this_cpu && curr->nr_running == 1;
		truly_idle = !sync_idle && available_idle_cpu(cpu);
		is_idle = sync_idle || truly_idle || choose_sched_idle_rq(rq, p);

		/* Avoid remote RT and capacity reads for discarded busy CPUs. */
		if (has_idle && !is_idle)
			continue;

		curr->rt_blocked = false;
		curr->rt_pinned = false;
		if (rt) {
			struct task_struct *rq_curr = rcu_dereference_raw(rq->curr);
			bool rt_handoff = sync_idle && rq_curr == current &&
					  rt_task(rq_curr);

			if ((rq_curr && rt_task(rq_curr) && !rt_handoff &&
			     rq_curr->prio <= p->prio) ||
			    READ_ONCE(rq->dl.dl_nr_running) ||
			    (!rt_handoff && READ_ONCE(rq->rt.rt_nr_running) &&
			     READ_ONCE(rq->rt.highest_prio.curr) <= p->prio) ||
			    cass_rt_group_throttled(p, cpu)) {
				curr->rt_blocked = true;
				if (sync_idle)
					is_idle = false;
			} else if (rq_curr && rt_task(rq_curr) && !rt_handoff) {
				curr->rt_pinned = rq_curr->nr_cpus_allowed < 2;
			}

			/*
			 * A CPU that can dispatch the wakee always wins over
			 * a blocked CPU, regardless of load or capacity.
			 */
			if (best && curr->rt_blocked != best->rt_blocked) {
				if (curr->rt_blocked)
					continue;
				best = NULL;
				nr_cands = 1;
			}
		}


		/* Get the original, maximum _possible_ capacity of this CPU */
		curr->cap_orig = arch_scale_cpu_capacity(cpu);

		/* Get the _current_, throttled maximum capacity of this CPU */
		curr->cap_max = max(get_actual_cpu_capacity(cpu), 1UL);

		/* Both candidates now have the same dispatch status. */
		if (curr->cap_max < uc_min && best &&
		    best->eff_util <= best->cap_max)
			continue;

		if (is_idle) {
			/* Nonzero exit latency indicates this CPU is idle */
			curr->exit_lat = 1;

			/* Add on the actual idle exit latency, if any */
			idle_state = idle_get_state(rq);
			if (idle_state)
				curr->exit_lat += idle_state->exit_latency;
		} else {
			/* Zero exit latency indicates this CPU isn't idle */
			curr->exit_lat = 0;
		}

		cass_cpu_util(curr, p_cpu, p_avg, p_est,
			      sync_fair && cpu == this_cpu,
			      truly_idle || (sync_idle && sync_fair),
			      uc_min);

		/* Check remaining capacity unless an explicit cap fits. */
		curr->fits = fits_capacity(p_util, curr->cap) ||
			     (uc_max < SCHED_CAPACITY_SCALE && uc_max <= curr->cap_orig);

		/* Ignore blocked load on an idle CPU if the task does not fit. */
		if (truly_idle && !curr->fits)
			curr->util = max(p_util, uc_min);

		/*
		 * The first eligible idle CPU replaces all earlier candidates.
		 * Apply the same eligibility test to later idle CPUs so scan
		 * order cannot reintroduce a CPU that needs a higher P-state.
		 */
		if (is_idle && curr->fits && curr->eff_util <= curr->cap_max &&
		    !curr->rt_blocked && !curr->rt_pinned &&
		    !cass_prime_cpu(curr) &&
		    (latency_sensitive ||
		     uc_min <= arch_scale_min_freq_capacity(cpu))) {
			if (!has_idle) {
				best = NULL;
				nr_cands = 1;
				has_idle = true;
			}
		} else if (has_idle) {
			continue;
		}

		/*
		 * Calculate the relative utilization for this CPU candidate
		 * without thermal pressure included. Thermal pressure needs to
		 * be disregarded in order to fairly distribute load such that
		 * higher P-states aren't pushed on CPUs that are throttled to a
		 * lesser degree. For example, if CPU A were throttled to 50% of
		 * its maximum possible capacity, and CASS targeted 20% relative
		 * load on all CPUs, CPU A would receive (20% * 50%) = 10% load
		 * relative to its maximum possible P-state. This burden would
		 * then be redistributed to other CPUs, causing a load imbalance
		 * that would reduce CASS's energy efficiency due to
		 * disproportionate P-states.
		 */
		curr->util =
			curr->util * SCHED_CAPACITY_SCALE / curr->cap_no_therm;

		if (!best || cass_cpu_better(curr, best, this_cpu, prev_cpu,
					    prev_llc_id, sync, &nr_cands)) {
			best = curr;
			cidx ^= 1;
		}
	}

	/* Hotplug may leave no active CPU in the affinity mask. */
	return best ? best->cpu : cpumask_first(&p->cpus_allowed);
}

static int cass_select_task_rq(struct task_struct *p, int prev_cpu,
			       int wake_flags, bool rt)
{
	bool sync;

	/* Don't balance on exec since we don't know what @p will look like */
	if (wake_flags & WF_EXEC)
		return prev_cpu;

	/* cass_best_cpu() needs the CFS task's utilization, so sync it up */
	if (!rt && !(wake_flags & WF_FORK))
		sync_entity_load_avg(&p->se);

	sync = wake_flags & WF_SYNC;
	if (rt)
		sync = should_honor_rt_sync(this_rq(), p, sync);
	else if (sync)
		sync = valid_sync_waker(this_rq());

	return cass_best_cpu(p, prev_cpu, sync, rt);
}

static int cass_select_task_rq_fair(struct task_struct *p, int prev_cpu,
				    int wake_flags)
{
	return cass_select_task_rq(p, prev_cpu, wake_flags, false);
}

int cass_select_task_rq_rt(struct task_struct *p, int prev_cpu,
 			   int wake_flags)
{
	return cass_select_task_rq(p, prev_cpu, wake_flags, true);
}
