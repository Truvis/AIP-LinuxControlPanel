#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The safety timer of a change that can cut off its own session (here sshd's configuration), as root on a
# booted system. A change that takes long to apply (a reload of 12 s) leaves the person the whole time they
# are told; "keep" stops the timer; and "keep" typed after the timer has undone the change isn't called
# kept: it says so, exits 1, and the history has the change as rolled back.
#   sh e2e-keep.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}; pass=0; fail=0
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then echo "  ok    $d"; pass=$((pass+1)); else echo "  FAIL  $d"; fail=$((fail+1)); fi; }
F=/etc/ssh/sshd_config; O=/tmp/e2e-keep; rm -rf $O; mkdir -p $O
U=ssh.service; systemctl cat $U >/dev/null 2>&1 || U=sshd.service
systemctl start $U; cp -p $F $O/before
printf '#!/bin/sh\necho "# e2e-keep $(date +%%N)" >> "$1"\n' > $O/ed; chmod +x $O/ed
unit() { systemctl list-timers --all --no-legend 'ctrlpanel-*' 2>/dev/null | grep -oE 'ctrlpanel-[^ ]*\.timer' | head -1; }
# the seconds until a timer runs, on the clock it counts by
left() {
    p=$(busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s "$1" | cut -d'"' -f2)
    n=$(busctl get-property org.freedesktop.systemd1 "$p" org.freedesktop.systemd1.Timer NextElapseUSecMonotonic | cut -d' ' -f2)
    awk -v n="$n" '{print int(n / 1000000 - $1)}' /proc/uptime
}
# ask NAME: edit in the background, its answer coming from a FIFO; returns once it asks
ask() {
    rm -f $O/in; mkfifo $O/in; : > $O/$1
    ( EDITOR=$O/ed "$CP" apps edit sshd $F --yes < $O/in > $O/$1 2>&1; echo $? > $O/$1.rc ) &
    exec 3> $O/in
    i=0; while ! grep -q "Type 'keep'" $O/$1 && [ $i -lt 240 ]; do sleep 0.5; i=$((i + 1)); done
}
answer() { echo "$2" >&3; exec 3>&-; i=0; while [ ! -s $O/$1.rc ] && [ $i -lt 240 ]; do sleep 0.5; i=$((i + 1)); done; }

echo "== a change that takes 12 s to apply"
mkdir -p /run/systemd/system/$U.d; printf '[Service]\nExecReload=\nExecReload=/bin/sleep 12\n' > /run/systemd/system/$U.d/slow.conf; systemctl daemon-reload
ask slow; T=$(unit); L=$(left "$T")
check "the timer starts over once it is made: ${L:-?} s left, more than the 180 asked for" [ "${L:-0}" -ge 185 ]
answer slow keep
check "kept" sh -c "grep -q 'kept; the automatic revert is cancelled' $O/slow && [ \"\$(cat $O/slow.rc)\" = 0 ]"
check "  the timer is gone, the change is there" sh -c "[ -z \"$(unit)\" ] && ! cmp -s $F $O/before"
rm -rf /run/systemd/system/$U.d; systemctl daemon-reload
"$CP" rollback latest --yes >/dev/null 2>&1
check "  rolled back" cmp -s $F $O/before

echo "== keep, after the timer has run"
ask late; T=$(unit)
systemctl start "${T%.timer}.service"; systemctl stop "$T"
i=0; while ! cmp -s $F $O/before && [ $i -lt 40 ]; do sleep 0.5; i=$((i + 1)); done
check "the timer put the file back" cmp -s $F $O/before
answer late keep
check "not called kept: too late, exit 1" sh -c "grep -q 'too late: the safety timer has undone the change' $O/late && ! grep -q '^kept' $O/late && [ \"\$(cat $O/late.rc)\" = 1 ]"
check "  the file is as it was" cmp -s $F $O/before
check "  the history has it as rolled back" sh -c "'$CP' history | tail -1 | grep -q 'rolled back'"
check "sshd runs" systemctl is-active --quiet $U

echo "== five changes and their rollbacks at once: systemd's start limit"
systemctl reset-failed $U 2>/dev/null
for i in 1 2 3 4 5; do printf 'keep\n' | EDITOR=$O/ed "$CP" apps edit sshd $F --yes >/dev/null 2>&1; "$CP" rollback latest --yes >/dev/null 2>&1; done
check "sshd still runs, with the file as it was" sh -c "systemctl is-active --quiet $U && cmp -s $F $O/before"
echo; echo "$pass passed, $fail failed"
[ $fail = 0 ]
