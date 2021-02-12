// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2020 Facebook */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <bpf/bpf.h>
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

static int test_global_func_args(void)
{
	static const int expected[] = { 0, 1, 100, 101, 42, 43, 1 };
	unsigned char packet[64] = { 0 };
	struct bpf_object *obj = NULL;
	struct bpf_map *map;
	__u32 retval, duration, i;
	int err, prog_fd, value;

	err = bpf_prog_load("test_global_func_args.o", BPF_PROG_TYPE_CGROUP_SKB,
			    &obj, &prog_fd);
	if (err)
		return err;
	map = bpf_object__find_map_by_name(obj, "values");
	if (!map) {
		err = -1;
		goto out;
	}
	/* A missing store of zero must not pass on a fresh array. */
	i = 0;
	value = -1;
	err = bpf_map_update_elem(bpf_map__fd(map), &i, &value, BPF_ANY);
	if (err)
		goto out;
	err = bpf_prog_test_run(prog_fd, 1, packet, sizeof(packet), NULL, NULL,
				&retval, &duration);
	if (err || retval) {
		fprintf(stderr, "global args: test run failed\n");
		err = -1;
		goto out;
	}
	for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		if (bpf_map_lookup_elem(bpf_map__fd(map), &i, &value) ||
		    value != expected[i]) {
			fprintf(stderr, "global args: index %u expected %d\n",
				i, expected[i]);
		err = -1;
		}
	}
out:
	bpf_object__close(obj);
	return err;
}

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
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func9.o" },
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func10.o",
		  "invalid indirect read from stack" },
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func11.o",
		  "Caller passes invalid args into func#1" },
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func12.o",
		  "invalid mem access 'mem_or_null'" },
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func13.o",
		  "Caller passes invalid args into func#1" },
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func14.o",
		  "reference type FWD size cannot be determined" },
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func15.o",
		  "At program exit the register R0 has" },
		{ BPF_PROG_TYPE_CGROUP_SKB, "test_global_func16.o",
		  "invalid indirect read from stack" },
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
	err_str = NULL;
	if (test_global_func_args())
		failures++;
	return failures != 0;
}
