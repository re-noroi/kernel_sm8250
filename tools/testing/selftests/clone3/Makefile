# SPDX-License-Identifier: GPL-2.0-only
CFLAGS += -g -I../../../../usr/include/

TEST_GEN_PROGS := clone3 clone3_clear_sighand clone3_set_tid clone3_cap_checkpoint_restore

include ../lib.mk

$(OUTPUT)/clone3_cap_checkpoint_restore: LDLIBS += -lcap
