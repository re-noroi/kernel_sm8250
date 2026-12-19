// SPDX-License-Identifier: GPL-2.0
/*
 *  SamSung Generic I/O scheduler
 *  for the blk-mq scheduling framework
 *
 *  Copyright (C) 2021 Jisoo Oh <jisoo2146.oh@samsung.com>
 *  Copyright (C) 2021 Manjong Lee <mj0123.lee@samsung.com>
 *  Copyright (C) 2021 Changheun Lee <nanich.lee@samsung.com>
 */
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/blkdev.h>
#include <linux/blk-mq.h>
#include <linux/elevator.h>
#include <linux/bio.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/init.h>
#include <linux/compiler.h>
#include <linux/rbtree.h>
#include <linux/sbitmap.h>
#include <linux/hash.h>

#include "blk.h"
#include "blk-mq.h"
#include "blk-mq-debugfs.h"
#include "blk-mq-tag.h"
#include "blk-mq-sched.h"
#include "ssg.h"

#define MAX_ASYNC_WRITE_RQS	8

static const int read_expire = HZ / 20;		/* max time before a read is submitted. */
static const int write_expire = HZ;		/* ditto for writes, these limits are SOFT! */
static const int max_write_starvation = 2;	/* max times reads can starve a write */
static const int max_normal_starvation = 2;	/* boosts before normal I/O */
static const int congestion_threshold = 90;	/* percentage of congestion threshold */
static const int max_tgroup_io_ratio = 50;	/* maximum service ratio for each thread group */
static const int max_async_write_ratio = 25;	/* maximum service ratio for async write */

static int ssg_grow_rq_info(struct ssg_data *ssg, unsigned int nr_requests)
{
	struct ssg_request_info *rq_info;
	int i;

	if (nr_requests <= ssg->nr_rq_info)
		return 0;

	rq_info = kcalloc(nr_requests, sizeof(*rq_info), GFP_KERNEL);
	if (!rq_info)
		return -ENOMEM;

	for (i = 0; i < nr_requests; i++) {
		rq_info[i].tgid = -1;
		rq_info[i].rq_type = RQ_TYPE_UNKNOWN;
	}

	/* The queue is either being initialized or frozen and drained. */
	kfree(ssg->rq_info);
	ssg->rq_info = rq_info;
	ssg->nr_rq_info = nr_requests;
	return 0;
}

static inline struct ssg_request_info *ssg_rq_info(struct ssg_data *ssg,
		struct request *rq)
{
	if (unlikely(!ssg->rq_info))
		return NULL;

	if (unlikely(!rq))
		return NULL;

	if (unlikely(rq->internal_tag < 0))
		return NULL;

	if (unlikely(rq->internal_tag >= ssg->nr_rq_info))
		return NULL;

	return &ssg->rq_info[rq->internal_tag];
}

static inline int ssg_rq_type(struct ssg_data *ssg, struct request *rq)
{
	struct ssg_request_info *rqi = ssg_rq_info(ssg, rq);

	if (likely(rqi) && rqi->rq_type != RQ_TYPE_UNKNOWN)
		return rqi->rq_type;

	return rq_data_dir(rq);
}

#ifdef CONFIG_MQ_IOSCHED_SSG_CGROUP
static enum ssg_io_class ssg_merge_class(struct ssg_data *ssg, struct bio *bio)
{
	if (ssg->merge_class == SSG_CLASS_NR)
		ssg->merge_class = ssg_bio_class(bio);
	return ssg->merge_class;
}

static bool ssg_allow_merge(struct request_queue *q, struct request *rq,
			    struct bio *bio)
{
	struct ssg_data *ssg = q->elevator->elevator_data;
	struct ssg_request_info *rqi = ssg_rq_info(ssg, rq);

	if (!rqi)
		return true;
	return rqi->io_class == ssg_merge_class(ssg, bio);
}

static bool ssg_allow_plug_merge(struct request *rq, struct bio *bio)
{
	struct ssg_data *ssg = rq->q->elevator->elevator_data;
	struct ssg_request_info *rqi = ssg_rq_info(ssg, rq);

	/* Plug merges run outside ssg->lock, so don't use merge_class. */
	return rqi && rqi->io_class == ssg_bio_class(bio);
}

static bool ssg_allow_request_merge(struct request *rq, struct request *next)
{
	struct ssg_data *ssg = rq->q->elevator->elevator_data;
	struct ssg_request_info *a = ssg_rq_info(ssg, rq);
	struct ssg_request_info *b = ssg_rq_info(ssg, next);

	return (!a && !b) || (a && b && a->io_class == b->io_class);
}
#endif

static inline struct rb_root *ssg_rb_root(struct ssg_data *ssg, int rq_type)
{
	return &ssg->sort_list[rq_type];
}

/*
 * get the request after `rq' in sector-sorted order
 */
static inline struct request *ssg_latter_request(struct request *rq)
{
	struct rb_node *node = rb_next(&rq->rb_node);

	if (node)
		return rb_entry_rq(node);

	return NULL;
}

static void ssg_add_rq_rb(struct ssg_data *ssg, struct request *rq, int rq_type)
{
	struct rb_root *root = ssg_rb_root(ssg, rq_type);

	elv_rb_add(root, rq);
}

static inline void ssg_del_rq_rb(struct ssg_data *ssg, struct request *rq, int rq_type)
{
	if (ssg->next_rq[rq_type] == rq)
		ssg->next_rq[rq_type] = ssg_latter_request(rq);

	elv_rb_del(ssg_rb_root(ssg, rq_type), rq);
}

/*
 * remove rq from rbtree and fifo.
 */
static void ssg_remove_request(struct request_queue *q, struct request *rq)
{
	struct ssg_data *ssg = q->elevator->elevator_data;

	list_del_init(&rq->queuelist);

	/*
	 * We might not be on the rbtree, if we are doing an insert merge
	 */
	if (!RB_EMPTY_NODE(&rq->rb_node))
		ssg_del_rq_rb(ssg, rq, ssg_rq_type(ssg, rq));

	elv_rqhash_del(q, rq);
	if (q->last_merge == rq)
		q->last_merge = NULL;
}

static void ssg_request_merged(struct request_queue *q, struct request *req,
			      enum elv_merge type)
{
	struct ssg_data *ssg = q->elevator->elevator_data;
	int rq_type = ssg_rq_type(ssg, req);

	/*
	 * if the merge was a front merge, we need to reposition request
	 */
	if (type == ELEVATOR_FRONT_MERGE) {
		elv_rb_del(ssg_rb_root(ssg, rq_type), req);
		ssg_add_rq_rb(ssg, req, rq_type);
	}
}

static void ssg_merged_requests(struct request_queue *q, struct request *req,
			       struct request *next)
{
	/*
	 * if next expires before rq, assign its expire time to rq
	 * and move into next position (next will be deleted) in fifo
	 */
	if (!list_empty(&req->queuelist) && !list_empty(&next->queuelist)) {
		if (time_before((unsigned long)next->fifo_time,
				(unsigned long)req->fifo_time)) {
			list_move(&req->queuelist, &next->queuelist);
			req->fifo_time = next->fifo_time;
		}
	}

	/*
	 * kill knowledge of next, this one is a goner
	 */
	ssg_remove_request(q, next);
}

/*
 * move an entry to dispatch queue
 */
static void ssg_move_request(struct ssg_data *ssg, struct request *rq)
{
	ssg->next_rq[READ] = NULL;
	ssg->next_rq[WRITE] = NULL;
	ssg->next_rq[BOOST] = NULL;
	ssg->next_rq[ssg_rq_type(ssg, rq)] = ssg_latter_request(rq);

	/*
	 * take it off the sort and fifo list
	 */
	ssg_remove_request(rq->q, rq);
}

/*
 * ssg_check_fifo returns 0 if there are no expired requests on the fifo,
 * 1 otherwise. Requires !list_empty(&ssg->fifo_list[rq_type])
 */
static inline int ssg_check_fifo(struct ssg_data *ssg, int rq_type)
{
	struct request *rq = rq_entry_fifo(ssg->fifo_list[rq_type].next);

	/*
	 * rq is expired!
	 */
	if (time_after_eq(jiffies, (unsigned long)rq->fifo_time))
		return 1;

	return 0;
}

/*
 * For the specified data direction, return the next request to
 * dispatch using arrival ordered lists.
 */
static struct request *ssg_fifo_request(struct ssg_data *ssg, int rq_type)
{
	if (list_empty(&ssg->fifo_list[rq_type]))
		return NULL;

	return rq_entry_fifo(ssg->fifo_list[rq_type].next);
}

/*
 * For the specified data direction, return the next request to
 * dispatch using sector position sorted lists.
 */
static struct request *ssg_next_request(struct ssg_data *ssg, int rq_type)
{
	return ssg->next_rq[rq_type];
}

/*
 * ssg_dispatch_requests selects the best request according to
 * read/write expire, etc
 */
static struct request *__ssg_dispatch_request(struct ssg_data *ssg)
{
	struct request *rq, *next_rq;
	bool reads, writes, boosts;
	int rq_type;

	if (!list_empty(&ssg->dispatch)) {
		rq = list_first_entry(&ssg->dispatch, struct request, queuelist);
		list_del_init(&rq->queuelist);
		goto done;
	}

	reads = !list_empty(&ssg->fifo_list[READ]);
	writes = !list_empty(&ssg->fifo_list[WRITE]);
	boosts = !list_empty(&ssg->fifo_list[BOOST]);

	if (boosts) {
		if ((reads || writes) &&
		    (ssg->starved_normal++ >= ssg->max_normal_starvation))
			goto dispatch_normal;

		rq_type = BOOST;

		goto dispatch_find_request;
	}

dispatch_normal:
	/*
	 * select the appropriate data direction (read / write)
	 */
	if (reads) {
		if (writes &&
		    (ssg->starved_writes++ >= ssg->max_write_starvation))
			goto dispatch_writes;

		ssg->starved_normal = 0;
		rq_type = READ;

		goto dispatch_find_request;
	}

	/*
	 * there are either no reads or writes have been starved
	 */

	if (writes) {
dispatch_writes:
		ssg->starved_normal = 0;
		ssg->starved_writes = 0;

		rq_type = WRITE;

		goto dispatch_find_request;
	}

	return NULL;

dispatch_find_request:
	/*
	 * we are not running a batch, find best request for selected rq_type
	 */
	next_rq = ssg_next_request(ssg, rq_type);
	if (ssg_check_fifo(ssg, rq_type) || !next_rq) {
		/*
		 * A deadline has expired, the last request was in the other
		 * direction, or we have run out of higher-sectored requests.
		 * Start again from the request with the earliest expiry time.
		 */
		rq = ssg_fifo_request(ssg, rq_type);
	} else {
		/*
		 * The last req was the same dir and we have a next request in
		 * sort order. No expired requests so continue on from here.
		 */
		rq = next_rq;
	}

	if (!rq)
		return NULL;

	/*
	 * rq is the selected appropriate request.
	 */
	ssg_move_request(ssg, rq);
done:
	rq->rq_flags |= RQF_STARTED;
	return rq;
}

/*
 * One confusing aspect here is that we get called for a specific
 * hardware queue, but we may return a request that is for a
 * different hardware queue. This is because ssg-iosched has shared
 * state for all hardware queues, in terms of sorting, FIFOs, etc.
 */
static struct request *ssg_dispatch_request(struct blk_mq_hw_ctx *hctx)
{
	struct ssg_data *ssg = hctx->queue->elevator->elevator_data;
	struct request *rq;

	spin_lock(&ssg->lock);
	rq = __ssg_dispatch_request(ssg);
	spin_unlock(&ssg->lock);

	return rq;
}

static void ssg_set_shallow_depth(struct ssg_data *ssg, struct blk_mq_tags *tags)
{
	unsigned int depth = tags->bitmap_tags.sb.depth;
	unsigned int map_nr = tags->bitmap_tags.sb.map_nr;

	ssg_set_class_depth(ssg, tags);

	ssg->max_async_write_rqs =
		max_t(int, depth * max_async_write_ratio / 100U, 1);
	ssg->max_async_write_rqs =
		min_t(int, ssg->max_async_write_rqs, MAX_ASYNC_WRITE_RQS);
	ssg->async_write_shallow_depth =
		max_t(unsigned int, ssg->max_async_write_rqs / map_nr, 1);

	ssg->max_tgroup_rqs =
		max_t(int, depth * max_tgroup_io_ratio / 100U, 1);
	ssg->tgroup_shallow_depth =
		max_t(unsigned int, ssg->max_tgroup_rqs / map_nr, 1);
}

static int ssg_prepare_depth(struct blk_mq_hw_ctx *hctx, unsigned int nr)
{
	return ssg_grow_rq_info(hctx->queue->elevator->elevator_data, nr);
}

static void ssg_depth_updated(struct blk_mq_hw_ctx *hctx)
{
	struct request_queue *q = hctx->queue;
	struct ssg_data *ssg = q->elevator->elevator_data;
	struct blk_mq_tags *tags = hctx->sched_tags;
	unsigned int depth = tags->bitmap_tags.sb.depth;

	ssg->congestion_threshold_rqs = depth * congestion_threshold / 100U;

	ssg_set_shallow_depth(ssg, tags);
	sbitmap_queue_min_shallow_depth(&tags->bitmap_tags,
			ssg->async_write_shallow_depth);
}

static inline bool ssg_op_is_async_write(unsigned int op)
{
	return (op & REQ_OP_MASK) == REQ_OP_WRITE && !op_is_sync(op);
}

static unsigned int ssg_async_write_shallow_depth(unsigned int op,
		struct blk_mq_alloc_data *data)
{
	struct ssg_data *ssg = data->q->elevator->elevator_data;

	if (!ssg_op_is_async_write(op))
		return 0;

	if (atomic_read(&ssg->async_write_rqs) < ssg->max_async_write_rqs)
		return 0;

	return ssg->async_write_shallow_depth;
}

/*
 * The low word counts live tags. The high word identifies their sole
 * owner, or U32_MAX once two groups share a bucket. A drained bucket
 * can be claimed by the next issuer without a separate reset.
 */
static atomic64_t *ssg_tgroup_bucket(struct ssg_data *ssg, pid_t tgid)
{
	return &ssg->tgroups[hash_32(tgid, SSG_TGROUP_BITS)];
}

static void ssg_charge_tgroup(struct ssg_data *ssg, struct ssg_request_info *rqi)
{
	pid_t tgid = task_tgid_nr(current);
	atomic64_t *bucket = ssg_tgroup_bucket(ssg, tgid);
	s64 old = atomic64_read(bucket);
	u32 owner, count;

	WRITE_ONCE(rqi->tgid, tgid);
	do {
		count = lower_32_bits(old);
		owner = !count || upper_32_bits(old) == tgid ? tgid : U32_MAX;
	} while (!atomic64_try_cmpxchg_release(bucket, &old,
				((u64)owner << 32) | (count + 1)));
}

static unsigned int ssg_tgroup_shallow_depth(struct blk_mq_alloc_data *data)
{
	struct ssg_data *ssg = data->q->elevator->elevator_data;
	pid_t tgid = task_tgid_nr(current);
	u64 bucket = atomic64_read_acquire(ssg_tgroup_bucket(ssg, tgid));
	unsigned int i, count = 0;

	if (lower_32_bits(bucket) < ssg->max_tgroup_rqs)
		return 0;
	if (upper_32_bits(bucket) == tgid)
		return ssg->tgroup_shallow_depth;
	if (upper_32_bits(bucket) != U32_MAX)
		return 0;

	/* Only a saturated, mixed bucket needs an exact tag count. */
	for (i = 0; i < ssg->nr_rq_info; i++) {
		if (READ_ONCE(ssg->rq_info[i].tgid) == tgid &&
		    ++count >= ssg->max_tgroup_rqs)
			return ssg->tgroup_shallow_depth;
	}
	return 0;
}

static void ssg_limit_depth(unsigned int op, struct blk_mq_alloc_data *data)
{
	struct ssg_data *ssg = data->q->elevator->elevator_data;
	unsigned int shallow_depth;

	shallow_depth = ssg_blkcg_shallow_depth(ssg, data->hctx->sched_tags,
						data->bio);

	shallow_depth = min_not_zero(shallow_depth,
			ssg_async_write_shallow_depth(op, data));

	if (atomic_read(&ssg->allocated_rqs) > ssg->congestion_threshold_rqs)
		shallow_depth = min_not_zero(shallow_depth,
				ssg_tgroup_shallow_depth(data));

	data->shallow_depth = shallow_depth;
}

static int ssg_init_hctx(struct blk_mq_hw_ctx *hctx, unsigned int hctx_idx)
{
	struct ssg_data *ssg = hctx->queue->elevator->elevator_data;
	struct blk_mq_tags *tags = hctx->sched_tags;

	ssg_set_shallow_depth(ssg, tags);
	sbitmap_queue_min_shallow_depth(&tags->bitmap_tags,
			ssg->async_write_shallow_depth);

	return 0;
}

static void ssg_exit_queue(struct elevator_queue *e)
{
	struct ssg_data *ssg = e->elevator_data;

	ssg_blkcg_deactivate(ssg->queue);

	kfree(ssg->rq_info);
	kfree(ssg);
}

/*
 * initialize elevator private data (ssg_data).
 */
static int ssg_init_queue(struct request_queue *q, struct elevator_type *e)
{
	struct ssg_data *ssg;
	struct elevator_queue *eq;
	int ret;

	/* Scheduler tags are local to each hardware queue */
	if (q->nr_hw_queues != 1 || blk_queue_is_zoned(q))
		return -EINVAL;

	eq = elevator_alloc(q, e);
	if (!eq)
		return -ENOMEM;

	ssg = kzalloc_node(sizeof(*ssg), GFP_KERNEL, q->node);
	if (!ssg) {
		kobject_put(&eq->kobj);
		return -ENOMEM;
	}
	eq->elevator_data = ssg;

	ssg->queue = q;
	INIT_LIST_HEAD(&ssg->fifo_list[READ]);
	INIT_LIST_HEAD(&ssg->fifo_list[WRITE]);
	INIT_LIST_HEAD(&ssg->fifo_list[BOOST]);
	ssg->sort_list[READ] = RB_ROOT;
	ssg->sort_list[WRITE] = RB_ROOT;
	ssg->sort_list[BOOST] = RB_ROOT;
	ssg->fifo_expire[READ] = read_expire;
	ssg->fifo_expire[WRITE] = write_expire;
	ssg->fifo_expire[BOOST] = read_expire;
	ssg->max_normal_starvation = max_normal_starvation;
	ssg->max_write_starvation = max_write_starvation;
	ssg->front_merges = 0;

	atomic_set(&ssg->allocated_rqs, 0);
	atomic_set(&ssg->async_write_rqs, 0);
	ssg->congestion_threshold_rqs =
		q->nr_requests * congestion_threshold / 100U;
	ret = ssg_grow_rq_info(ssg, q->nr_requests);
	if (ret)
		goto free_ssg;

	spin_lock_init(&ssg->lock);
	INIT_LIST_HEAD(&ssg->dispatch);

	ret = ssg_blkcg_activate(q);
	if (ret)
		goto free_ssg;

	q->elevator = eq;
	return 0;

free_ssg:
	kfree(ssg->rq_info);
	kfree(ssg);
	kobject_put(&eq->kobj);
	return ret;
}

static int ssg_request_merge(struct request_queue *q, struct request **rq,
			    struct bio *bio)
{
	struct ssg_data *ssg = q->elevator->elevator_data;
	sector_t sector = bio_end_sector(bio);
	struct request *__rq;
	int rq_type = bio_data_dir(bio);

	if (!ssg->front_merges)
		return ELEVATOR_NO_MERGE;

#ifdef CONFIG_MQ_IOSCHED_SSG_CGROUP
	if (ssg_merge_class(ssg, bio) == SSG_CLASS_TOP)
		rq_type = BOOST;
#endif
	__rq = elv_rb_find(ssg_rb_root(ssg, rq_type), sector);
	if (__rq) {
		if (elv_bio_merge_ok(__rq, bio)) {
			*rq = __rq;

			if (req_op(__rq) == REQ_OP_DISCARD &&
			    queue_max_discard_segments(q) > 1)
				return ELEVATOR_DISCARD_MERGE;
			return ELEVATOR_FRONT_MERGE;
		}
	}

	return ELEVATOR_NO_MERGE;
}

static bool ssg_bio_merge(struct blk_mq_hw_ctx *hctx, struct bio *bio)
{
	struct request_queue *q = hctx->queue;
	struct ssg_data *ssg = q->elevator->elevator_data;
	struct request *free = NULL;
	bool ret;

	spin_lock(&ssg->lock);
#ifdef CONFIG_MQ_IOSCHED_SSG_CGROUP
	/* All candidates for this bio share one class under ssg->lock. */
	ssg->merge_class = SSG_CLASS_NR;
#endif
	ret = blk_mq_sched_try_merge(q, bio, &free);
	spin_unlock(&ssg->lock);

	if (free)
		blk_mq_free_request(free);

	return ret;
}

/*
 * add rq to rbtree and fifo
 */
static void ssg_insert_request(struct blk_mq_hw_ctx *hctx, struct request *rq,
			      bool at_head)
{
	struct request_queue *q = hctx->queue;
	struct ssg_data *ssg = q->elevator->elevator_data;
	const int rq_type = ssg_rq_type(ssg, rq);

	if (blk_mq_sched_try_insert_merge(q, rq))
		return;

	blk_mq_sched_request_inserted(rq);

	if (at_head || blk_rq_is_passthrough(rq)) {
		if (at_head)
			list_add(&rq->queuelist, &ssg->dispatch);
		else
			list_add_tail(&rq->queuelist, &ssg->dispatch);
	} else {
		ssg_add_rq_rb(ssg, rq, rq_type);

		if (rq_mergeable(rq)) {
			elv_rqhash_add(q, rq);
			if (!q->last_merge)
				q->last_merge = rq;
		}

		/*
		 * set expire time and add to fifo list
		 */
		rq->fifo_time = jiffies + ssg->fifo_expire[rq_type];
		list_add_tail(&rq->queuelist, &ssg->fifo_list[rq_type]);
	}
}

static void ssg_insert_requests(struct blk_mq_hw_ctx *hctx,
			       struct list_head *list, bool at_head)
{
	struct request_queue *q = hctx->queue;
	struct ssg_data *ssg = q->elevator->elevator_data;

	spin_lock(&ssg->lock);
	while (!list_empty(list)) {
		struct request *rq;

		rq = list_first_entry(list, struct request, queuelist);
		list_del_init(&rq->queuelist);
		ssg_insert_request(hctx, rq, at_head);
	}
	spin_unlock(&ssg->lock);
}

static void ssg_prepare_request(struct request *rq, struct bio *bio)
{
	struct ssg_data *ssg = rq->q->elevator->elevator_data;
	struct ssg_request_info *rqi;

	atomic_inc(&ssg->allocated_rqs);

	rqi = ssg_rq_info(ssg, rq);
	if (likely(rqi)) {
		ssg_charge_tgroup(ssg, rqi);
		/* Cached requests can be reused with different command flags. */
		rqi->async_write = ssg_op_is_async_write(rq->cmd_flags);
		if (rqi->async_write)
			atomic_inc(&ssg->async_write_rqs);
		ssg_blkcg_prepare_request(ssg, rqi, bio);
	}
}

static void ssg_finish_request(struct request *rq)
{
	struct request_queue *q = rq->q;
	struct ssg_data *ssg = q->elevator->elevator_data;
	struct ssg_request_info *rqi;

	if (unlikely(!(rq->rq_flags & RQF_ELVPRIV)))
		return;

	atomic_dec(&ssg->allocated_rqs);

	rqi = ssg_rq_info(ssg, rq);
	if (likely(rqi)) {
		atomic64_dec(ssg_tgroup_bucket(ssg, rqi->tgid));
		WRITE_ONCE(rqi->tgid, -1);
		rqi->rq_type = RQ_TYPE_UNKNOWN;
		if (rqi->async_write)
			atomic_dec(&ssg->async_write_rqs);
		ssg_blkcg_finish_request(ssg, rqi);
	}
}

static bool ssg_has_work(struct blk_mq_hw_ctx *hctx)
{
	struct ssg_data *ssg = hctx->queue->elevator->elevator_data;

	return !list_empty_careful(&ssg->dispatch) ||
		!list_empty_careful(&ssg->fifo_list[READ]) ||
		!list_empty_careful(&ssg->fifo_list[WRITE]) ||
		!list_empty_careful(&ssg->fifo_list[BOOST]);
}

/*
 * sysfs parts below
 */
static ssize_t ssg_var_show(int var, char *page)
{
	return sysfs_emit(page, "%d\n", var);
}

#define SHOW_FUNCTION(__FUNC, __VAR, __CONV)				\
static ssize_t __FUNC(struct elevator_queue *e, char *page)		\
{									\
	struct ssg_data *ssg = e->elevator_data;			\
	int __data = __VAR;						\
	if (__CONV)							\
		__data = jiffies_to_msecs(__data);			\
	return ssg_var_show(__data, (page));				\
}
SHOW_FUNCTION(ssg_read_expire_show, ssg->fifo_expire[READ], 1);
SHOW_FUNCTION(ssg_write_expire_show, ssg->fifo_expire[WRITE], 1);
SHOW_FUNCTION(ssg_max_write_starvation_show, ssg->max_write_starvation, 0);
SHOW_FUNCTION(ssg_front_merges_show, ssg->front_merges, 0);
SHOW_FUNCTION(ssg_max_tgroup_rqs_show, ssg->max_tgroup_rqs, 0);
SHOW_FUNCTION(ssg_max_async_write_rqs_show, ssg->max_async_write_rqs, 0);
SHOW_FUNCTION(ssg_tgroup_shallow_depth_show, ssg->tgroup_shallow_depth, 0);
SHOW_FUNCTION(ssg_async_write_shallow_depth_show, ssg->async_write_shallow_depth, 0);
#undef SHOW_FUNCTION

#define STORE_FUNCTION(__FUNC, __PTR, MIN, MAX, __CONV)			\
static ssize_t __FUNC(struct elevator_queue *e, const char *page, size_t count)	\
{									\
	struct ssg_data *ssg = e->elevator_data;			\
	int __data;							\
	int ret = kstrtoint(page, 10, &__data);				\
									\
	if (ret)							\
		return ret;						\
	if (__data < (MIN))						\
		__data = (MIN);						\
	else if (__data > (MAX))					\
		__data = (MAX);						\
	if (__CONV)							\
		*(__PTR) = msecs_to_jiffies(__data);			\
	else								\
		*(__PTR) = __data;					\
	return count;							\
}
STORE_FUNCTION(ssg_read_expire_store, &ssg->fifo_expire[READ], 0, INT_MAX, 1);
STORE_FUNCTION(ssg_write_expire_store, &ssg->fifo_expire[WRITE], 0, INT_MAX, 1);
STORE_FUNCTION(ssg_max_write_starvation_store, &ssg->max_write_starvation, INT_MIN, INT_MAX, 0);
STORE_FUNCTION(ssg_front_merges_store, &ssg->front_merges, 0, 1, 0);
#undef STORE_FUNCTION

#define SSG_ATTR(name) \
	__ATTR(name, 0644, ssg_##name##_show, ssg_##name##_store)
#define SSG_ATTR_RO(name) \
	__ATTR(name, 0444, ssg_##name##_show, NULL)

static struct elv_fs_entry ssg_attrs[] = {
	SSG_ATTR(read_expire),
	SSG_ATTR(write_expire),
	SSG_ATTR(max_write_starvation),
	SSG_ATTR(front_merges),
	SSG_ATTR_RO(max_tgroup_rqs),
	SSG_ATTR_RO(max_async_write_rqs),
	SSG_ATTR_RO(tgroup_shallow_depth),
	SSG_ATTR_RO(async_write_shallow_depth),

	__ATTR_NULL
};

static struct elevator_type ssg_iosched = {
	.uses_mq = true,
	.ops.mq = {
		.insert_requests = ssg_insert_requests,
		.dispatch_request = ssg_dispatch_request,
		.prepare_request = ssg_prepare_request,
		.finish_request = ssg_finish_request,
#ifdef CONFIG_MQ_IOSCHED_SSG_CGROUP
		.allow_merge = ssg_allow_merge,
		.allow_plug_merge = ssg_allow_plug_merge,
		.allow_request_merge = ssg_allow_request_merge,
#endif
		.next_request = elv_rb_latter_request,
		.former_request = elv_rb_former_request,
		.bio_merge = ssg_bio_merge,
		.request_merge = ssg_request_merge,
		.requests_merged = ssg_merged_requests,
		.request_merged = ssg_request_merged,
		.has_work = ssg_has_work,
		.limit_depth = ssg_limit_depth,
		.prepare_depth = ssg_prepare_depth,
		.depth_updated = ssg_depth_updated,
		.init_hctx = ssg_init_hctx,
		.init_sched = ssg_init_queue,
		.exit_sched = ssg_exit_queue,
	},

	.elevator_attrs = ssg_attrs,
	.elevator_name = "ssg",
	.elevator_alias = "ssg",
	.elevator_owner = THIS_MODULE,
};
MODULE_ALIAS("ssg");

static int __init ssg_iosched_init(void)
{
	int ret;

	ret = ssg_blkcg_init();
	if (ret)
		return ret;

	ret = elv_register(&ssg_iosched);
	if (ret)
		ssg_blkcg_exit();

	return ret;
}

static void __exit ssg_iosched_exit(void)
{
	elv_unregister(&ssg_iosched);
	ssg_blkcg_exit();
}

module_init(ssg_iosched_init);
module_exit(ssg_iosched_exit);

MODULE_AUTHOR("Jisoo Oh");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("SSG IO Scheduler");
