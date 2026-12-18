// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2019-2023 Sultan Alsawaf <sultan@kerneltoast.com>.
 */

#define pr_fmt(fmt) "simple_lmk: " fmt

#include <linux/delay.h>
#include <linux/freezer.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/moduleparam.h>
#include <linux/oom.h>
#include <linux/proc_fs.h>
#include <linux/sched/mm.h>
#include <linux/seq_file.h>
#include <linux/sizes.h>
#include <linux/sort.h>
#include <linux/swap.h>
#include <linux/timekeeping.h>
#include <linux/vmpressure.h>
#include <uapi/linux/sched/types.h>

/* Cap the reclaim batch on devices with at most 6 GiB of usable RAM. */
#define LOW_RAM_LIMIT_PAGES (6UL * SZ_1G / PAGE_SIZE)
#define LOW_RAM_MINFREE_MB 48U

/* Android's perceptible-low adjustment, including more important tasks. */
#define PERCEPTIBLE_LOW_ADJ 250
#define CACHED_MIN_ADJ 900
#define PRESSURE_THRESHOLD 95

/* Kill up to this many victims per reclaim */
#define MAX_VICTIMS 1024

/* Timeout in jiffies for each reclaim */
#define RECLAIM_EXPIRES msecs_to_jiffies(CONFIG_ANDROID_SIMPLE_LMK_TIMEOUT_MSEC)

struct victim_info {
	struct task_struct *tsk;
	struct mm_struct *mm;
	unsigned long size;
	unsigned long rank;
	short adj;
	bool shared_peer;
	bool same_adj_choice;
};

/* Zero means no scan pending. Keep the first trigger across coalescing. */
enum pressure_source {
	PRESSURE_NORMAL = 1,
	PRESSURE_BOOSTED,
	PRESSURE_ZERO_SCAN,
	PRESSURE_CRITICAL,
	PRESSURE_SOURCES,
};

static struct victim_info victims[MAX_VICTIMS] __cacheline_aligned_in_smp;
static struct task_struct *task_bucket[SHRT_MAX + 1] __cacheline_aligned;
static DECLARE_WAIT_QUEUE_HEAD(oom_waitq);
static DECLARE_WAIT_QUEUE_HEAD(reaper_waitq);
static DECLARE_COMPLETION(reclaim_done);
static __cacheline_aligned_in_smp DEFINE_RWLOCK(mm_free_lock);
static unsigned long min_free_pages __read_mostly;
static int nr_victims;
static bool reclaim_active;
static bool reap_ready;
static atomic_t needs_reclaim = ATOMIC_INIT(0);
static atomic_t needs_reap = ATOMIC_INIT(0);
static atomic_t nr_killed = ATOMIC_INIT(0);

/* Publish a whole batch under mm_free_lock, never a partial victim list. */
struct reclaim_stats {
	unsigned long completed;
	unsigned long timed_out;
	unsigned long empty;
	unsigned long single;
	unsigned long single_timeouts;
	unsigned long timeout_pending_mms;
	unsigned long timeout_unreaped_mms;
	s64 last_first_reap_ms;
	s64 max_first_reap_ms;
	s64 last_mm_release_ms;
	s64 max_mm_release_ms;
	unsigned long victims;
	unsigned long adj_negative;
	unsigned long adj_0;
	unsigned long adj_1_100;
	unsigned long adj_101_250;
	unsigned long adj_251_899;
	unsigned long adj_900_plus;
	unsigned long important[PRESSURE_SOURCES];
	unsigned long important_after_completed;
	unsigned long important_within_500ms;
	unsigned long important_same_adj_choice;
	unsigned long important_swap_half_free;
	long last_important_swap_free;
	long last_important_swap_total;
	s64 last_important_gap_ms;
	u64 anon_pages;
	u64 swap_pages;
	s64 last_ms;
	s64 max_ms;
};

static struct reclaim_stats reclaim_stats = {
	.last_important_gap_ms = -1,
	.last_first_reap_ms = -1,
	.last_mm_release_ms = -1,
};

/* Protected by mm_free_lock. A reap can outlive its batch's wait. */
static unsigned long batch_id;
static ktime_t batch_start;
static s64 first_reap_ms, mm_release_ms;
static unsigned long reap_successes, late_reaps;
static atomic_long_t pressure_events[PRESSURE_SOURCES];
static ktime_t previous_wait_end;
static bool previous_completed;
static unsigned long last_pressure;

static atomic_long_t reap_incomplete = ATOMIC_LONG_INIT(0);
static atomic_long_t reap_lock_retries = ATOMIC_LONG_INIT(0);

#ifdef CONFIG_PROC_FS
static int simple_lmk_show(struct seq_file *m, void *v)
{
	struct reclaim_stats stats;
	unsigned long success, late, incomplete, busy;
	static const char * const sources[PRESSURE_SOURCES] = {
		[PRESSURE_NORMAL] = "normal",
		[PRESSURE_BOOSTED] = "stall_boosted",
		[PRESSURE_ZERO_SCAN] = "zero_scan",
		[PRESSURE_CRITICAL] = "critical_prio",
	};
	unsigned long events[PRESSURE_SOURCES], total = 0;
	int i;

	read_lock(&mm_free_lock);
	stats = reclaim_stats;
	success = reap_successes;
	late = late_reaps;
	read_unlock(&mm_free_lock);
	incomplete = atomic_long_read(&reap_incomplete);
	busy = atomic_long_read(&reap_lock_retries);

	seq_printf(m, "usable_ram_mib %lu\n", READ_ONCE(totalram_pages) /
		   (SZ_1M / PAGE_SIZE));
	seq_printf(m, "reclaim_target_mib %lu\n", min_free_pages /
		   (SZ_1M / PAGE_SIZE));
	seq_printf(m, "timeout_ms %u\n", CONFIG_ANDROID_SIMPLE_LMK_TIMEOUT_MSEC);
	seq_printf(m, "pressure_threshold %u\n", PRESSURE_THRESHOLD);
	for (i = PRESSURE_NORMAL; i < PRESSURE_SOURCES; i++) {
		events[i] = atomic_long_read(&pressure_events[i]);
		total += events[i];
	}
	seq_printf(m, "pressure_events %lu\n", total);
	seq_printf(m, "last_pressure %lu\n", READ_ONCE(last_pressure));
	seq_printf(m, "reclaim_batches %lu\n",
		   stats.completed + stats.timed_out + stats.empty);
	seq_printf(m, "completed_batches %lu\n", stats.completed);
	seq_printf(m, "timed_out_batches %lu\n", stats.timed_out);
	seq_printf(m, "empty_batches %lu\n", stats.empty);
	seq_printf(m, "victims_selected %lu\n", stats.victims);
	seq_printf(m, "adj_negative %lu\n", stats.adj_negative);
	seq_printf(m, "adj_0 %lu\n", stats.adj_0);
	seq_printf(m, "adj_1_100 %lu\n", stats.adj_1_100);
	seq_printf(m, "adj_101_250 %lu\n", stats.adj_101_250);
	seq_printf(m, "adj_251_899 %lu\n", stats.adj_251_899);
	seq_printf(m, "adj_900_plus %lu\n", stats.adj_900_plus);
	seq_printf(m, "selected_anon_kib %llu\n", stats.anon_pages << (PAGE_SHIFT - 10));
	seq_printf(m, "selected_swap_kib %llu\n", stats.swap_pages << (PAGE_SHIFT - 10));
	seq_printf(m, "reap_attempts %lu\n", success + incomplete);
	seq_printf(m, "reap_successes %lu\n", success);
	seq_printf(m, "reap_retries %lu\n", busy + incomplete);
	seq_printf(m, "reap_lock_retries %lu\n", busy);
	seq_printf(m, "reap_incomplete %lu\n", incomplete);
	seq_printf(m, "last_batch_duration_ms %lld\n", stats.last_ms);
	seq_printf(m, "max_batch_duration_ms %lld\n", stats.max_ms);
	seq_printf(m, "single_victim_batches %lu\n", stats.single);
	seq_printf(m, "single_victim_timeouts %lu\n", stats.single_timeouts);
	seq_printf(m, "multi_victim_batches %lu\n",
		   stats.completed + stats.timed_out - stats.single);
	seq_printf(m, "multi_victim_timeouts %lu\n",
		   stats.timed_out - stats.single_timeouts);
	seq_printf(m, "timeout_pending_mms %lu\n", stats.timeout_pending_mms);
	seq_printf(m, "timeout_unreaped_mms %lu\n", stats.timeout_unreaped_mms);
	seq_printf(m, "reaped_before_timeout %lu\n", success - late);
	seq_printf(m, "reaped_after_timeout %lu\n", late);
	seq_printf(m, "last_first_reap_ms %lld\n", stats.last_first_reap_ms);
	seq_printf(m, "max_first_reap_ms %lld\n", stats.max_first_reap_ms);
	seq_printf(m, "last_mm_release_ms %lld\n", stats.last_mm_release_ms);
	seq_printf(m, "max_mm_release_ms %lld\n", stats.max_mm_release_ms);
	for (i = PRESSURE_NORMAL; i < PRESSURE_SOURCES; i++) {
		seq_printf(m, "pressure_%s %lu\n", sources[i], events[i]);
		seq_printf(m, "important_batches_%s %lu\n", sources[i],
			   stats.important[i]);
	}
	seq_printf(m, "important_after_completed %lu\n",
		   stats.important_after_completed);
	seq_printf(m, "important_within_500ms %lu\n", stats.important_within_500ms);
	seq_printf(m, "important_same_adj_choice %lu\n",
		   stats.important_same_adj_choice);
	seq_printf(m, "important_swap_half_free %lu\n",
		   stats.important_swap_half_free);
	seq_printf(m, "last_important_swap_free_pages %ld\n",
		   stats.last_important_swap_free);
	seq_printf(m, "last_important_swap_total_pages %ld\n",
		   stats.last_important_swap_total);
	seq_printf(m, "last_important_gap_ms %lld\n", stats.last_important_gap_ms);
	return 0;
}
#endif

static int victim_cmp(const void *lhs_ptr, const void *rhs_ptr)
{
	const struct victim_info *lhs = (typeof(lhs))lhs_ptr;
	const struct victim_info *rhs = (typeof(rhs))rhs_ptr;

	return (rhs->rank > lhs->rank) - (rhs->rank < lhs->rank);
}

static int candidate_cmp(const void *lhs_ptr, const void *rhs_ptr)
{
	const struct victim_info *lhs = lhs_ptr, *rhs = rhs_ptr;
	bool lhs_cached = lhs->adj >= CACHED_MIN_ADJ;
	bool rhs_cached = rhs->adj >= CACHED_MIN_ADJ;

	if (lhs_cached != rhs_cached)
		return lhs_cached ? -1 : 1;
	return victim_cmp(lhs, rhs);
}

static void victim_swap(void *lhs_ptr, void *rhs_ptr, int size)
{
	struct victim_info *lhs = (typeof(lhs))lhs_ptr;
	struct victim_info *rhs = (typeof(rhs))rhs_ptr;

	swap(*lhs, *rhs);
}

static void size_candidate(struct victim_info *v)
{
	unsigned long anon = get_mm_counter(v->mm, MM_ANONPAGES);
	unsigned long swap = get_mm_counter(v->mm, MM_SWAPENTS);
	/*
	 * Estimate how much RAM a kill returns.
	 *
	 * File pages are excluded: on Android they are mostly framework, ART
	 * and library mappings shared with zygote; a kill frees almost none,
	 * so counting them makes small apps look as large as big ones and
	 * the reaper frees far less than it aims for (top apps getting
	 * killed on 6 GiB devices).
	 *
	 * Shmem is excluded because it is shared: a page is only freed if no
	 * other process maps it and nobody else holds the ashmem/memfd, which
	 * is often not the case, so counting it overestimates the yield.
	 *
	 * Keep the full swap budget to avoid increasing the batch target
	 * in practice. Discount swap only for ranking: a compressed zram
	 * entry generally returns less RAM than a resident anonymous page.
	 */
	v->size = anon + swap;
	v->rank = anon + (swap >> 1);
}

/* Reuse the consumed bucket links until the final dispatch list is built. */
static int unlock_candidate(struct task_struct *tsk)
{
	int count = 0;

	while (tsk) {
		struct task_struct *next = tsk->simple_lmk_next;

		task_unlock(tsk);
		tsk = next;
		count++;
	}
	return count;
}

/* Non-vfork CLONE_VM groups normally share an adjustment. */
static bool join_candidate(struct task_struct *tsk, int first, int end)
{
	int i;

	if (!test_bit(MMF_MULTIPROCESS, &tsk->mm->flags))
		return false;

	for (i = first; i < end; i++) {
		if (victims[i].mm == tsk->mm) {
			tsk->simple_lmk_next = victims[i].tsk;
			victims[i].tsk = tsk;
			return true;
		}
	}
	return false;
}

/* Don't reap a shared mm while an unselected group still uses it. */
static bool all_owners_selected(struct victim_info *v)
{
	struct task_struct *p, *tsk;
	int owners = 0;

	if (!test_bit(MMF_MULTIPROCESS, &v->mm->flags))
		return true;

	for (tsk = v->tsk; tsk; tsk = tsk->simple_lmk_next)
		owners++;
	for_each_process(p) {
		if (!(p->flags & PF_KTHREAD) && process_shares_mm(p, v->mm))
			owners--;
	}
	return !owners;
}

static unsigned long find_victims(int *vindex)
{
	short i, min_adj = SHRT_MAX, max_adj = 0;
	unsigned long pages_found = 0;
	struct task_struct *tsk, *next;
	int nr_locked = 0;

	rcu_read_lock();
	for_each_process(tsk) {
		struct signal_struct *sig;
		short adj;

		/*
		 * Snapshot nonnegative adjs. Keep adj 0 as a last resort in
		 * case no less important task can provide any reclaim.
		 */
		sig = tsk->signal;
		adj = READ_ONCE(sig->oom_score_adj);
		if (adj < 0 ||
		    sig->flags & (SIGNAL_GROUP_EXIT | SIGNAL_GROUP_COREDUMP) ||
		    (thread_group_empty(tsk) && tsk->flags & PF_EXITING))
			continue;

		/* Store the task in a linked-list bucket based on its adj */
		tsk->simple_lmk_next = task_bucket[adj];
		task_bucket[adj] = tsk;

		/* Track the min and max adjs to speed up the loop below */
		if (adj > max_adj)
			max_adj = adj;
		if (adj < min_adj)
			min_adj = adj;
	}

	/* Start searching for victims from the highest adj (least important) */
	for (i = max_adj; i >= min_adj; i--) {
		int j, old_vindex;

		tsk = task_bucket[i];
		if (!tsk)
			continue;

		/* Clear out this bucket for the next time reclaim is done */
		task_bucket[i] = NULL;

		/*
		 * Give less important victims a chance to exit before escalating
		 * to a perceptible task. A fresh scan can still select this bucket
		 * if pressure persists. Don't retain task pointers across scans.
		 */
		if (i <= PERCEPTIBLE_LOW_ADJ && pages_found)
			break;

		/* Iterate through every task with this adj */
		old_vindex = *vindex;
		for (; tsk && nr_locked < MAX_VICTIMS; tsk = next) {
			struct task_struct *vtsk;

			next = tsk->simple_lmk_next;
			vtsk = find_lock_task_mm(tsk);
			if (!vtsk)
				continue;
			/* A vfork child temporarily borrows its parent's mm. */
			if (vtsk->vfork_done) {
				task_unlock(vtsk);
				continue;
			}
			nr_locked++;
			if (join_candidate(vtsk, old_vindex, *vindex))
				continue;

			vtsk->simple_lmk_next = NULL;
			victims[*vindex].shared_peer = false;
			victims[*vindex].adj = i;
			victims[*vindex].tsk = vtsk;
			victims[*vindex].mm = vtsk->mm;
			(*vindex)++;
		}

		for (j = old_vindex; j < *vindex; ) {
			struct victim_info *v = &victims[j];

			if (!all_owners_selected(v)) {
				nr_locked -= unlock_candidate(v->tsk);
				*v = victims[--*vindex];
				continue;
			}
			size_candidate(v);
			pages_found += v->size;
			j++;
		}

		/* Go to the next bucket if nothing was found */
		if (*vindex == old_vindex)
			continue;

		/* Count address spaces before either selection pass drops any. */
		for (j = old_vindex; j < *vindex; j++)
			victims[j].same_adj_choice = *vindex - old_vindex > 1;

		/* Prefer resident memory within this adjustment bucket. */
		sort(&victims[old_vindex], *vindex - old_vindex,
		     sizeof(*victims), victim_cmp, victim_swap);

		/* Stop when we are out of space or have enough pages found */
		if (nr_locked == MAX_VICTIMS || pages_found >= min_free_pages)
			break;
	}
	/* The current bucket was already cleared before either early exit. */
	if (i > min_adj)
		memset(&task_bucket[min_adj], 0,
		       (i - min_adj) * sizeof(*task_bucket));
	rcu_read_unlock();

	return pages_found;
}

static int process_victims(int vlen)
{
	unsigned long pages_found = 0;
	int i, nr_to_kill = 0;

	/*
	 * Calculate the number of tasks that need to be killed and quickly
	 * release the references to those that'll live.
	 */
	for (i = 0; i < vlen; i++) {
		struct victim_info *victim = &victims[i];
		struct task_struct *vtsk = victim->tsk;

		if (pages_found >= min_free_pages) {
			unlock_candidate(vtsk);
		} else {
			pages_found += victim->size;
			nr_to_kill++;
		}
	}

	return nr_to_kill;
}

/* Android can promote a process after we snapshot its bucket. */
static int revalidate_victims(int nr)
{
	int i, kept = 0;

	for (i = 0; i < nr; i++) {
		struct victim_info *v = &victims[i];
		struct task_struct *tsk;

		for (tsk = v->tsk; tsk; tsk = tsk->simple_lmk_next) {
			if (READ_ONCE(tsk->signal->oom_score_adj) < v->adj)
				break;
		}
		if (tsk) {
			unlock_candidate(v->tsk);
			continue;
		}
		if (kept != i)
			victims[kept] = *v;
		kept++;
	}

	/* Restore one slot per signal and completion, not per page budget. */
	nr = kept;
	for (i = 0; i < kept; i++) {
		struct task_struct *tsk = victims[i].tsk->simple_lmk_next;

		for (; tsk; tsk = tsk->simple_lmk_next) {
			victims[nr] = victims[i];
			victims[nr].tsk = tsk;
			victims[nr].shared_peer = true;
			victims[nr++].size = 0;
		}
	}
	return nr;
}

static void set_task_rt_prio(struct task_struct *tsk, int priority)
{
	const struct sched_param rt_prio = {
		.sched_priority = priority
	};

	sched_setscheduler_nocheck(tsk, SCHED_RR, &rt_prio);
}

/* Only the reclaim thread updates these samples, once per nonempty batch. */
static void account_important_batch(struct reclaim_stats *stats,
				    enum pressure_source source, ktime_t start)
{
	long available = max(0L, get_nr_swap_pages());
	long total = 0;

#ifdef CONFIG_SWAP
	total = READ_ONCE(total_swap_pages);
#endif
	stats->important[source]++;
	if (previous_completed)
		stats->important_after_completed++;
	if (stats->completed || stats->timed_out) {
		stats->last_important_gap_ms = ktime_ms_delta(start, previous_wait_end);
		if (stats->last_important_gap_ms < 500)
			stats->important_within_500ms++;
	}
	stats->last_important_swap_free = available;
	stats->last_important_swap_total = total;
	if (total > 0 && available <= total && available >= DIV_ROUND_UP(total, 2))
		stats->important_swap_half_free++;
}

static void scan_and_kill(enum pressure_source source)
{
	int i, nr_to_kill, nr_found = 0;
	unsigned long pages_found;
	struct reclaim_stats stats;
	ktime_t start = ktime_get();
	bool completed, important = false, choice = false;

	/*
	 * Reset nr_victims so the reaper thread and simple_lmk_mm_freed() are
	 * aware that the victims array is no longer valid.
	 */
	write_lock(&mm_free_lock);
	nr_victims = 0;
	reap_ready = false;
	stats = reclaim_stats;
	write_unlock(&mm_free_lock);

	/* Populate the victims array with tasks sorted by adj and then size */
	pages_found = find_victims(&nr_found);
	if (unlikely(!nr_found)) {
		write_lock(&mm_free_lock);
		reclaim_stats.empty++;
		write_unlock(&mm_free_lock);
		pr_err_ratelimited("No processes available to kill!\n");
		return;
	}

	/* Minimize the number of victims if we found more pages than needed */
	if (pages_found > min_free_pages) {
		/* First round of processing to weed out unneeded victims */
		nr_to_kill = process_victims(nr_found);

		/* Minimize kills without displacing cached apps with services. */
		sort(victims, nr_to_kill, sizeof(*victims), candidate_cmp,
		     victim_swap);

		/* Second round of processing to finally select the victims */
		nr_to_kill = process_victims(nr_to_kill);
	} else {
		/* Too few pages found, so all the victims need to be killed */
		nr_to_kill = nr_found;
	}

	nr_to_kill = revalidate_victims(nr_to_kill);
	if (!nr_to_kill) {
		write_lock(&mm_free_lock);
		reclaim_stats.empty++;
		write_unlock(&mm_free_lock);
		return;
	}

	/*
	 * Account for early exits, but keep a previous batch's reaper out
	 * until every victim has been marked and signalled.
	 */
	write_lock(&mm_free_lock);
	nr_victims = nr_to_kill;
	batch_id++;
	batch_start = ktime_get();
	first_reap_ms = -1;
	mm_release_ms = -1;
	reclaim_active = true;
	write_unlock(&mm_free_lock);

	/* Kill the victims */
	for (i = 0; i < nr_to_kill; i++) {
		struct victim_info *victim = &victims[i];
		struct task_struct *t, *vtsk = victim->tsk;
		struct mm_struct *mm = victim->mm;
		short adj = READ_ONCE(vtsk->signal->oom_score_adj);

		if (adj >= 0 && adj <= PERCEPTIBLE_LOW_ADJ) {
			if (!important)
				account_important_batch(&stats, source, start);
			important = true;
			if (adj == victim->adj && victim->same_adj_choice)
				choice = true;
		}

		/* Sample before SIGKILL; these are estimates, not freed RAM. */
		stats.victims++;
		if (!victim->shared_peer) {
			stats.anon_pages += get_mm_counter(mm, MM_ANONPAGES);
			stats.swap_pages += get_mm_counter(mm, MM_SWAPENTS);
		}
		if (adj < 0)
			stats.adj_negative++;
		else if (!adj)
			stats.adj_0++;
		else if (adj <= 100)
			stats.adj_1_100++;
		else if (adj <= PERCEPTIBLE_LOW_ADJ)
			stats.adj_101_250++;
		else if (adj < CACHED_MIN_ADJ)
			stats.adj_251_899++;
		else
			stats.adj_900_plus++;

		pr_info("Killing %s with adj %d to free %lu KiB\n", vtsk->comm,
			adj, victim->size << (PAGE_SHIFT - 10));

		/* Make the victim reap anonymous memory first in exit_mmap() */
		set_bit(MMF_OOM_VICTIM, &mm->flags);

		/* Accelerate the victim's death by forcing the kill signal */
		do_send_sig_info(SIGKILL, SEND_SIG_FORCED, vtsk, PIDTYPE_TGID);

		/*
		 * Mark the thread group dead so that other kernel code knows,
		 * and then elevate the thread group to SCHED_RR with minimum RT
		 * priority. The entire group needs to be elevated because
		 * there's no telling which threads have references to the mm as
		 * well as which thread will happen to put the final reference
		 * and release the mm's memory. If the mm is released from a
		 * thread with low scheduling priority then it may take a very
		 * long time for exit_mmap() to complete.
		 */
		rcu_read_lock();
		for_each_thread(vtsk, t)
			set_tsk_thread_flag(t, TIF_MEMDIE);
		for_each_thread(vtsk, t)
			set_task_rt_prio(t, 1);
		/* Signals can't wake frozen tasks; only a thaw operation can */
		for_each_thread(vtsk, t)
			__thaw_task(t);
		rcu_read_unlock();

		/* Allow the victim to run on any CPU. This won't schedule. */
		set_cpus_allowed_ptr(vtsk, cpu_all_mask);

		/* Store the number of anon pages to sort victims for reaping */
		victim->rank = get_mm_counter(mm, MM_ANONPAGES);

		/* Finally release the victim's task lock acquired earlier */
		task_unlock(vtsk);
	}

	/*
	 * Sort the victims by descending order of anonymous pages so the reaper
	 * thread can prioritize reaping the victims with the most anonymous
	 * pages first. Use the waitqueue lock to order the wakeup against
	 * the reaper preparing to sleep.
	 */
	write_lock(&mm_free_lock);
	sort(victims, nr_to_kill, sizeof(*victims), victim_cmp, victim_swap);
	reap_ready = true;
	atomic_set(&needs_reap, 1);
	write_unlock(&mm_free_lock);
	wake_up(&reaper_waitq);

	/* Wait until all the victims die or until the timeout is reached */
	completed = wait_for_completion_timeout(&reclaim_done, RECLAIM_EXPIRES);
	previous_wait_end = ktime_get();
	previous_completed = completed;
	if (choice)
		stats.important_same_adj_choice++;
	/* Snapshot pending address spaces before dropping the batch. */
	write_lock(&mm_free_lock);
	stats.last_ms = ktime_ms_delta(ktime_get(), start);
	stats.max_ms = max(stats.max_ms, stats.last_ms);
	stats.last_first_reap_ms = first_reap_ms;
	stats.max_first_reap_ms = max(stats.max_first_reap_ms, first_reap_ms);
	stats.last_mm_release_ms = mm_release_ms;
	stats.max_mm_release_ms = max(stats.max_mm_release_ms, mm_release_ms);
	if (nr_to_kill == 1)
		stats.single++;
	if (!completed) {
		stats.timed_out++;
		if (nr_to_kill == 1)
			stats.single_timeouts++;
		for (i = 0; i < nr_victims; i++) {
			struct mm_struct *mm = victims[i].mm;

			if (!mm || victims[i].shared_peer)
				continue;
			stats.timeout_pending_mms++;
			if (!test_bit(MMF_OOM_SKIP, &mm->flags))
				stats.timeout_unreaped_mms++;
		}
	} else {
		stats.completed++;
	}
	reclaim_stats = stats;
	reinit_completion(&reclaim_done);
	reclaim_active = false;
	nr_killed = (atomic_t)ATOMIC_INIT(0);
	write_unlock(&mm_free_lock);

	if (!completed)
		pr_info("Timeout hit waiting for victims to die, proceeding\n");
	else
		msleep(28);
}

static int simple_lmk_reclaim_thread(void *data)
{
	/* Use maximum RT priority */
	set_task_rt_prio(current, MAX_RT_PRIO - 1);
	set_freezable();

	while (1) {
		if (wait_event_freezable(oom_waitq, atomic_read(&needs_reclaim)))
			continue;
		scan_and_kill(atomic_read(&needs_reclaim));
		atomic_set(&needs_reclaim, 0);
	}

	return 0;
}

static struct mm_struct *next_reap_victim(unsigned long *id)
{
	struct mm_struct *mm = NULL;
	bool should_retry = false;
	int i;

	/* Take a write lock so no victim's mm can be freed while scanning */
	write_lock(&mm_free_lock);
	if (!reap_ready) {
		write_unlock(&mm_free_lock);
		return NULL;
	}
	*id = batch_id;

	for (i = 0; i < nr_victims; i++, mm = NULL) {
		/* Check if this victim is alive and hasn't been reaped yet */
		mm = victims[i].mm;
		if (!mm || test_bit(MMF_OOM_SKIP, &mm->flags))
			continue;

		/* Do a trylock so the reaper thread doesn't sleep */
		if (!down_read_trylock(&mm->mmap_sem)) {
			should_retry = true;
			continue;
		}

		/*
		 * Check MMF_OOM_SKIP again under the lock in case this mm was
		 * reaped by exit_mmap() and then had its page tables destroyed.
		 * No mmgrab() is needed because the reclaim thread sets
		 * MMF_OOM_VICTIM under task_lock() for the mm's task, which
		 * guarantees that MMF_OOM_VICTIM is always set before the
		 * victim mm can enter exit_mmap(). Therefore, an mmap read lock
		 * is sufficient to keep the mm struct itself from being freed.
		 */
		if (!test_bit(MMF_OOM_SKIP, &mm->flags))
			break;
		up_read(&mm->mmap_sem);
	}

	if (!mm) {
		if (should_retry)
			/* Return ERR_PTR(-EAGAIN) to try reaping again later */
			mm = ERR_PTR(-EAGAIN);
		else if (!reclaim_active)
			/*
			 * Nothing left to reap, so stop simple_lmk_mm_freed()
			 * from iterating over the victims array since reclaim
			 * is no longer active. Return NULL to stop reaping.
			 */
			nr_victims = 0;
	}
	write_unlock(&mm_free_lock);

	return mm;
}

static void reap_victims(void)
{
	struct mm_struct *mm;
	unsigned long id;
	bool reaped;

	while ((mm = next_reap_victim(&id))) {
		if (IS_ERR(mm)) {
			atomic_long_inc(&reap_lock_retries);
			/* Wait one jiffy before trying to reap again */
			schedule_timeout_uninterruptible(1);
			continue;
		}

		/*
		 * Try to reap the victim. Unflag the mm for exit_mmap() reaping
		 * and mark it as reaped with MMF_OOM_SKIP if successful.
		 */
		reaped = __oom_reap_task_mm(mm);
		if (reaped) {
			/* Publish before exit_mmap() can finish under us. */
			write_lock(&mm_free_lock);
			clear_bit(MMF_OOM_VICTIM, &mm->flags);
			set_bit(MMF_OOM_SKIP, &mm->flags);
			reap_successes++;
			if (!reclaim_active || id != batch_id)
				late_reaps++;
			else if (first_reap_ms < 0)
				first_reap_ms = ktime_ms_delta(ktime_get(),
							       batch_start);
			write_unlock(&mm_free_lock);
		}
		up_read(&mm->mmap_sem);

		/* Let a contended MMU notifier make progress before retrying. */
		if (!reaped) {
			atomic_long_inc(&reap_incomplete);
			schedule_timeout_uninterruptible(1);
		}
	}
}

static int simple_lmk_reaper_thread(void *data)
{
	/* Use a lower priority than the reclaim thread */
	set_task_rt_prio(current, MAX_RT_PRIO - 2);
	set_freezable();

	while (1) {
		wait_event_freezable(reaper_waitq,
				     atomic_cmpxchg_relaxed(&needs_reap, 1, 0));
		reap_victims();
	}

	return 0;
}

void simple_lmk_mm_freed(struct mm_struct *mm)
{
	int i;

	/*
	 * Victims are guaranteed to have MMF_OOM_SKIP set after exit_mmap()
	 * finishes. Use this to ignore unrelated dying processes.
	 */
	if (!test_bit(MMF_OOM_SKIP, &mm->flags))
		return;

	/* Separate thread groups can share one mm and one final release. */
	write_lock(&mm_free_lock);
	for (i = 0; i < nr_victims; i++) {
		if (victims[i].mm == mm) {
			/*
			 * Clear out this victim from the victims array and only
			 * increment nr_killed if reclaim is active. If reclaim
			 * isn't active, then clearing out the victim is done
			 * solely for the reaper thread to avoid freed victims.
			 */
			victims[i].mm = NULL;
			if (reclaim_active &&
			    atomic_inc_return_relaxed(&nr_killed) == nr_victims) {
				mm_release_ms = ktime_ms_delta(ktime_get(),
							       batch_start);
				complete(&reclaim_done);
			}
		}
	}
	write_unlock(&mm_free_lock);
}

static int simple_lmk_vmpressure_cb(struct notifier_block *nb,
				    unsigned long pressure, void *data)
{
	if (pressure >= PRESSURE_THRESHOLD) {
		const struct vmpressure_sample *sample = data;
		enum pressure_source source = PRESSURE_NORMAL;

		/* Boosted means stall weighting alone crossed the threshold. */
		if (sample->critical)
			source = PRESSURE_CRITICAL;
		else if (sample->zero_scan)
			source = PRESSURE_ZERO_SCAN;
		else if (sample->raw < PRESSURE_THRESHOLD)
			source = PRESSURE_BOOSTED;
		atomic_long_inc(&pressure_events[source]);
		WRITE_ONCE(last_pressure, pressure);
		if (!atomic_cmpxchg(&needs_reclaim, 0, source))
			wake_up(&oom_waitq);
	}

	return NOTIFY_OK;
}

static struct notifier_block vmpressure_notif = {
	.notifier_call = simple_lmk_vmpressure_cb,
	.priority = INT_MAX
};

static int __init simple_lmk_init(void)
{
	unsigned long ram_pages = READ_ONCE(totalram_pages);
	unsigned int target_mb = CONFIG_ANDROID_SIMPLE_LMK_MINFREE;
	struct task_struct *thread;

	if (ram_pages <= LOW_RAM_LIMIT_PAGES)
		target_mb = min(target_mb, LOW_RAM_MINFREE_MB);
	min_free_pages = target_mb * (SZ_1M / PAGE_SIZE);
	pr_info("Usable RAM: %lu MiB, reclaim target: %u MiB\n",
		ram_pages / (SZ_1M / PAGE_SIZE), target_mb);

	thread = kthread_run(simple_lmk_reaper_thread, NULL, "simple_lmkd_reaper");
	BUG_ON(IS_ERR(thread));
	thread = kthread_run(simple_lmk_reclaim_thread, NULL, "simple_lmkd");
	BUG_ON(IS_ERR(thread));
	BUG_ON(vmpressure_notifier_register(&vmpressure_notif));
#ifdef CONFIG_PROC_FS
	if (!proc_create_single("simple_lmk", 0400, NULL, simple_lmk_show))
		pr_warn("Failed to create /proc/simple_lmk\n");
#endif
	return 0;
}

/* Run after vmpressure_global_init(), without waiting for Android userspace. */
late_initcall_sync(simple_lmk_init);

/* Older lmkd probes this writable parameter to select the kernel LMK. */
static int simple_lmk_minfree_set(const char *val, const struct kernel_param *kp)
{
	return 0;
}

static const struct kernel_param_ops simple_lmk_init_ops = {
	.set = simple_lmk_minfree_set,
};
#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "lowmemorykiller."
module_param_cb(minfree, &simple_lmk_init_ops, NULL, 0200);
