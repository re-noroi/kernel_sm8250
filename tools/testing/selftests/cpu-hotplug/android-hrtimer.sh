#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0
# From Termux: sh android-hrtimer.sh cycle > ~/hrtimer.log 2>&1
# After manual sleep/wake: sh android-hrtimer.sh snapshot >> ~/hrtimer.log 2>&1
# Keep the screen on during cycling. Run only on a recoverable test device.
# A kernel hang or SIGKILL can prevent even the exit trap from running.

mode=${1:-snapshot}
case "$mode" in
    snapshot|cycle) ;;
    *) echo 'Usage: sh android-hrtimer.sh [snapshot|cycle]' >&2; exit 2 ;;
esac
if [ "$(id -u)" != 0 ]; then
    exec su -c "/system/bin/sh -s -- $mode" < "$0"
fi

root=/sys/devices/system/cpu
restore_path=
sleeper=
fail() { echo "FAIL: $*" >&2; exit 1; }
skip() { echo "SKIP: $*" >&2; exit 4; }

snapshot() {
    echo "===== $1: $(date) ====="
    uname -a
    for f in /proc/uptime "$root/online" /proc/sys/kernel/sched_rt_runtime_us \
             /proc/sys/kernel/timer_migration /sys/power/suspend_stats/success \
             /sys/power/suspend_stats/fail; do
        if [ -r "$f" ]; then echo "$f: $(cat "$f")"; fi
    done
    if [ -r "$root/hotplug/states" ]; then
        grep -E 'hrtimers:|tick:dying|smpcfd:dying' "$root/hotplug/states"
    fi
    grep -E 'arch_timer|IPI.*Function call' /proc/interrupts
    grep -E 'HRTIMER|TIMER|RCU' /proc/softirqs
    echo '===== Recent kernel messages (may include earlier events) ====='
    if dmesg >/dev/null; then
        dmesg | grep -iE -e 'hrtimer|clockevent|CPU[0-9]+: shutdown|CPU[0-9]+ is up' \
            -e 'BUG:|WARNING:|rcu.*stall|soft lockup|hung task|blocked for more' \
            -e 'csd.*(lock|wait)|PM: suspend|Abort CPU freeze|Error taking CPU' | tail -n 80
    else
        echo 'Kernel log unavailable'
    fi
}

restore() {
    [ -n "$restore_path" ] || return 0
    if [ "$(cat "$restore_path")" != 1 ]; then
        echo 1 > "$restore_path" || return 1
    fi
    [ "$(cat "$restore_path")" = 1 ] || return 1
    restore_path=
}

cleanup() {
    rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if ! restore; then
        echo "FAIL: restore $restore_path to 1 manually or reboot" >&2
        rc=1
    fi
    if [ -n "$sleeper" ]; then kill "$sleeper" 2>/dev/null || :; fi
    snapshot end
    exit "$rc"
}

snapshot start
[ "$mode" = cycle ] || exit 0
command -v taskset >/dev/null || skip 'taskset unavailable'
[ "$(cat "$root/online")" = 0-7 ] || skip 'Expected all eight CPUs online'
if [ -r "$root/hotplug/states" ]; then
    grep -q 'hrtimers:dying' "$root/hotplug/states" || skip 'Missing hrtimers:dying state'
fi
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Pin the sleeper, not the controller. Affinity does not guarantee that
# NO_HZ placed the underlying timer on the same CPU.
for cpu in 7 3; do
    path="$root/cpu$cpu/online"
    [ -w "$path" ] || skip "CPU$cpu hotplug is not writable"
    mask=$(printf '%x' "$((1 << cpu))")
    taskset "$mask" sleep 0.05 || skip "Cannot run a timed sleep on CPU$cpu"
    for round in 1 2 3 4; do
        [ "$(cat "$root/online")" = 0-7 ] || fail 'Online mask changed before test'
        echo "===== CPU$cpu round $round ====="
        read -r start rest < /proc/uptime
        taskset "$mask" sleep 0.6 &
        sleeper=$!
        sleep 0.08 || fail 'Fractional sleep failed'
        grep -q "^Cpus_allowed_list:[[:space:]]*$cpu$" "/proc/$sleeper/status" ||
            skip 'Sleeper affinity not confirmed'
        grep -q '^State:[[:space:]]*S' "/proc/$sleeper/status" || skip 'Sleeper not asleep'
        [ "$(cat "$path")" = 1 ] || fail "CPU$cpu already offline"
        restore_path=$path
        echo 0 > "$path" || fail "Cannot offline CPU$cpu"
        [ "$(cat "$path")" = 0 ] || fail "CPU$cpu did not stay offline"
        read -r down rest < /proc/uptime
        grep -q '^State:[[:space:]]*S' "/proc/$sleeper/status" ||
            skip 'Sleep ended before offline confirmation; inconclusive'
        # Bound the observation period without waiting on a stranded timer.
        n=0
        while kill -0 "$sleeper" 2>/dev/null; do
            grep -q '^State:[[:space:]]*Z' "/proc/$sleeper/status" 2>/dev/null && break
            [ "$n" -lt 40 ] || fail 'Sleeper still present after 2 s offline'
            sleep 0.05 || fail 'Controller sleep failed'
            n=$((n + 1))
        done
        wait "$sleeper" || fail 'Timed sleep exited unsuccessfully'
        sleeper=
        read -r woke rest < /proc/uptime
        [ "$(cat "$path")" = 0 ] || fail "CPU$cpu came online externally"
        restore || fail "Cannot bring CPU$cpu online"
        read -r up rest < /proc/uptime
        echo "uptime_s start=$start offline=$down observed_wake=$woke online=$up"
        taskset "$mask" sleep 0.05 || fail "CPU$cpu post-online sleep failed"
    done
done
[ "$(cat "$root/online")" = 0-7 ] || fail 'Final online mask differs'
echo 'PASS: 8 offline/wake/online cycles; review kernel messages separately.'
