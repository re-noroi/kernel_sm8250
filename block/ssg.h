/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SSG_H
#define SSG_H

#include <linux/blk-cgroup.h>

enum ssg_request_type {
	/*
	   use READ, WRITE definition in include/linux/kernel.h
	   READ = 0, WRITE = 1,
	 */
	BOOST = 2,

	SSG_RQ_TYPES,

	RQ_TYPE_UNKNOWN = SSG_RQ_TYPES
};

struct ssg_request_info {
	pid_t tgid;

	int rq_type;

	struct blkcg_gq *blkg;
};

struct ssg_data {
	struct request_queue *queue;

	/*
	 * requests are present on both sort_list and fifo_list
	 */
	struct rb_root sort_list[SSG_RQ_TYPES];
	struct list_head fifo_list[SSG_RQ_TYPES];

	/*
	 * next in sort order. read, write or both are NULL
	 */
	struct request *next_rq[SSG_RQ_TYPES];
	unsigned int starved_writes;	/* times reads have starved writes */
	unsigned int starved_normal;	/* times boosts have starved normal reads or writes */

	/*
	 * settings that change how the i/o scheduler behaves
	 */
	int fifo_expire[SSG_RQ_TYPES];
	int max_write_starvation;
	int max_normal_starvation;
	int front_merges;

	/*
	 * to control request allocation
	 */
	atomic_t allocated_rqs;
	atomic_t async_write_rqs;
	int congestion_threshold_rqs;
	int max_tgroup_rqs;
	int max_async_write_rqs;
	unsigned int tgroup_shallow_depth;	/* thread group shallow depth for each tag map */
	unsigned int async_write_shallow_depth;	/* async write shallow depth for each tag map */

	/*
	 * I/O context information for each request
	 */
	struct ssg_request_info *rq_info;
	unsigned int nr_rq_info;

	spinlock_t lock;
	struct list_head dispatch;

	/*
	 * Write booster
	 */
	void *wb_data;
};

/* ssg-cgroup.c */
#if IS_ENABLED(CONFIG_MQ_IOSCHED_SSG_CGROUP)
struct ssg_blkcg {
	struct blkcg_policy_data cpd; /* must be the first member */

	int max_available_ratio;
	bool boost_on;

	spinlock_t lock;
};

struct ssg_blkg {
	struct blkg_policy_data pd; /* must be the first member */

	atomic_t current_rqs;
	int max_available_rqs;
	unsigned int shallow_depth; /* shallow depth for each tag map to get sched tag */
};

extern int ssg_blkcg_init(void);
extern void ssg_blkcg_exit(void);
extern int ssg_blkcg_activate(struct request_queue *q);
extern void ssg_blkcg_deactivate(struct request_queue *q);
extern unsigned int ssg_blkcg_shallow_depth(struct request_queue *q);
extern void ssg_blkcg_depth_updated(struct blk_mq_hw_ctx *hctx);
extern void ssg_blkcg_inc_rq(struct blkcg_gq *blkg);
extern void ssg_blkcg_dec_rq(struct blkcg_gq *blkg);
extern bool ssg_blkcg_check_boost(struct blkcg_gq *blkg);
#else
static inline int ssg_blkcg_init(void)
{
	return 0;
}

static inline void ssg_blkcg_exit(void)
{
}

static inline int ssg_blkcg_activate(struct request_queue *q)
{
	return 0;
}

static inline void ssg_blkcg_deactivate(struct request_queue *q)
{
}

static inline unsigned int ssg_blkcg_shallow_depth(struct request_queue *q)
{
	return 0;
}

static inline void ssg_blkcg_depth_updated(struct blk_mq_hw_ctx *hctx)
{
}

static inline void ssg_blkcg_inc_rq(struct blkcg_gq *blkg)
{
}

static inline void ssg_blkcg_dec_rq(struct blkcg_gq *blkg)
{
}

static inline bool ssg_blkcg_check_boost(struct blkcg_gq *blkg)
{
	return false;
}
#endif

#endif /* SSG_H */
