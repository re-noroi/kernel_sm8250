/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BPF_BOOT_H
#define _LINUX_BPF_BOOT_H

#include <linux/compiler.h>

void __printf(1, 2) netd_boot_trace(const char *fmt, ...);
void bpf_boot_uname(const char *release);

#endif
