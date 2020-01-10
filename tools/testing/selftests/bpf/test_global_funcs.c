// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2020 Facebook */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <bpf/libbpf.h>
#include "bpf_rlimit.h"

static const char *err_str;
static bool found;

static int libbpf_debug_print(enum libbpf_print_level level,
			      const char *format, va_list args)
{
	char *log_buf;

	if (level != LIBBPF_WARN ||
	    strcmp(format, "libbpf: \n%s\n")) {
		vprintf(format, args);
		return 0;
	}

	log_buf = va_arg(args, char *);
	if (!log_buf)
		return 0;
	if (err_str && strstr(log_buf, err_str))
		found = true;
	printf("%s\n", log_buf);
	return 0;
}

static int check_load(const char *file, enum bpf_prog_type type)
{
	struct bpf_prog_load_attr attr;
	struct bpf_object *obj = NULL;
	int err, prog_fd;

	memset(&attr, 0, sizeof(struct bpf_prog_load_attr));
	attr.file = file;
	attr.prog_type = type;
	attr.prog_flags = BPF_F_TEST_RND_HI32;
	found = false;
	err = bpf_prog_load_xattr(&attr, &obj, &prog_fd);
	bpf_object__close(obj);
	return err;
}

struct test_def {
	enum bpf_prog_type type;
	const char *file;
	const char *err_str;
};

int main(void)
{
	struct test_def tests[] = {
		{ BPF_PROG_TYPE_SCHED_CLS, "test_global_func1.o",
		  "combined stack size of 4 calls is 544" },
		{ BPF_PROG_TYPE_SCHED_CLS, "test_global_func2.o" },
		{ BPF_PROG_TYPE_SCHED_CLS, "test_global_func3.o",
		  "the call stack of 8 frames" },
		{ BPF_PROG_TYPE_SCHED_CLS, "test_global_func4.o" },
		{ BPF_PROG_TYPE_SCHED_CLS, "test_global_func5.o",
		  "expected pointer to ctx, but got PTR" },
		{ BPF_PROG_TYPE_SCHED_CLS, "test_global_func6.o",
		  "modified ctx ptr R2" },
		{ BPF_PROG_TYPE_SCHED_CLS, "test_global_func7.o",
		  "foo() doesn't return scalar" },
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func8.o" },
	};
	int err, failures = 0;
	size_t i;

	libbpf_set_print(libbpf_debug_print);
	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		const struct test_def *test = &tests[i];

		err_str = test->err_str;
		err = check_load(test->file, test->type);
		if (!!err != !!err_str || (err_str && !found)) {
			fprintf(stderr, "%s: load returned %d, expected %s\n",
				test->file, err, err_str ? err_str : "success");
			failures++;
		}
	}
	return failures != 0;
}
