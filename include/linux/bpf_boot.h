/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BPF_BOOT_H
#define _LINUX_BPF_BOOT_H

#include <linux/compiler.h>

#define ANDROID_BPF_RELEASE "6.6.117"

void __printf(1, 2) netd_boot_trace(const char *fmt, ...);
void bpf_boot_uname(const char *release);
void bpf_boot_loader_error(const char *stage, unsigned int type,
			   unsigned int count, int err);
void bpf_boot_get_load(unsigned int id, unsigned int insns, unsigned int sites);

#endif
