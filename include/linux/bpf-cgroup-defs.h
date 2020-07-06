/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _BPF_CGROUP_DEFS_H
#define _BPF_CGROUP_DEFS_H

#ifdef CONFIG_CGROUP_BPF

#include <linux/list.h>
#include <uapi/linux/bpf.h>

/* Keep the original cgroup indices and array sizes for the vendor ABI. */
enum cgroup_bpf_attach_type {
	CGROUP_BPF_ATTACH_TYPE_INVALID = -1,
	CGROUP_INET_INGRESS = BPF_CGROUP_INET_INGRESS,
	CGROUP_INET_EGRESS = BPF_CGROUP_INET_EGRESS,
	CGROUP_INET_SOCK_CREATE = BPF_CGROUP_INET_SOCK_CREATE,
	CGROUP_SOCK_OPS = BPF_CGROUP_SOCK_OPS,
	CGROUP_DEVICE = BPF_CGROUP_DEVICE,
	CGROUP_INET4_BIND = BPF_CGROUP_INET4_BIND,
	CGROUP_INET6_BIND = BPF_CGROUP_INET6_BIND,
	CGROUP_INET4_CONNECT = BPF_CGROUP_INET4_CONNECT,
	CGROUP_INET6_CONNECT = BPF_CGROUP_INET6_CONNECT,
	CGROUP_INET4_POST_BIND = BPF_CGROUP_INET4_POST_BIND,
	CGROUP_INET6_POST_BIND = BPF_CGROUP_INET6_POST_BIND,
	CGROUP_UDP4_SENDMSG = BPF_CGROUP_UDP4_SENDMSG,
	CGROUP_UDP6_SENDMSG = BPF_CGROUP_UDP6_SENDMSG,
	CGROUP_SYSCTL = BPF_CGROUP_SYSCTL,
	CGROUP_UDP4_RECVMSG = BPF_CGROUP_UDP4_RECVMSG,
	CGROUP_UDP6_RECVMSG = BPF_CGROUP_UDP6_RECVMSG,
	CGROUP_GETSOCKOPT = BPF_CGROUP_GETSOCKOPT,
	CGROUP_SETSOCKOPT = BPF_CGROUP_SETSOCKOPT,
	/* Slot 4 was unused: stream parsers attach to sockmaps. */
	CGROUP_INET_SOCK_RELEASE = 4,
	MAX_CGROUP_BPF_ATTACH_TYPE = CGROUP_SETSOCKOPT + 1
};

struct bpf_prog_array;

struct cgroup_bpf {
	/* array of effective progs in this cgroup */
	struct bpf_prog_array __rcu *effective[MAX_CGROUP_BPF_ATTACH_TYPE];

	/* attached progs to this cgroup and attach flags
	 * when flags == 0 or BPF_F_ALLOW_OVERRIDE the progs list will
	 * have either zero or one element
	 * when BPF_F_ALLOW_MULTI the list can have up to BPF_CGROUP_MAX_PROGS
	 */
	struct list_head progs[MAX_CGROUP_BPF_ATTACH_TYPE];
	u32 flags[MAX_CGROUP_BPF_ATTACH_TYPE];

	/* temp storage for effective prog array used by prog_attach/detach */
	struct bpf_prog_array __rcu *inactive;
};

#else /* CONFIG_CGROUP_BPF */
struct cgroup_bpf {};
#endif /* CONFIG_CGROUP_BPF */

#endif
