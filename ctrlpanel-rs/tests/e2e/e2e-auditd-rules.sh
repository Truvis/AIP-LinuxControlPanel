#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# auditd rules through ctrlpanel, in a VM (auditd needs a kernel of its own; a container shares
# its host's): the default file (50-ctrlpanel-custom.rules) filled by `watch`, `rule add` and
# `pick`, a rule removed with its comment, a rule the kernel refuses rolled back with the old
# rules loaded again, and every one of ctrlpanel's sample sets loaded on its own and all together,
# with what each records proved by a harmless trigger and `ausearch -k KEY` (audit-triggers.sh).
# Nothing here runs an attack: the triggers touch test files, run harmless commands and undo
# what they did.
#   bash e2e-auditd-rules.sh [path to ctrlpanel] [path to audit-triggers.sh]
set -u
CP=${1:-/work/ctrlpanel}
TRIG=${2:-$(dirname "$0")/audit-triggers.sh}
D=/etc/audit/rules.d
C=$D/50-ctrlpanel-custom.rules
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { if eval "$1"; then ok "$2"; else bad "$2"; return 1; fi; }
. /etc/os-release
echo "$PRETTY_NAME, $(uname -m), kernel $(uname -r), $(auditctl -v 2>/dev/null || echo 'no auditctl')"

# auditd installed and running, with nothing of ours left from an earlier run
if ! command -v auditctl >/dev/null; then
    if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd >/dev/null; else dnf install -y -q audit >/dev/null; fi
fi
systemctl enable --now auditd >/dev/null 2>&1 || service auditd start >/dev/null 2>&1
rm -f $D/*ctrlpanel*.rules
# Fedora's default audit.rules turns system-call recording off ("-a task,never")
"$CP" controls auditd syscalls-on --yes >/dev/null 2>&1
augenrules --load >/dev/null 2>&1
base=$(auditctl -l | wc -l)
# ausearch takes --start's date and time as two words: $2 is split on purpose
recent() { ausearch -k "$1" --start $2 -i 2>/dev/null | grep -c "^type=SYSCALL\|^type=PATH\|^type=EXECVE\|^type=CONFIG_CHANGE"; }
# ausearch reads --start in the locale's own date format (%x) and time (%T)
since() { date '+%x %T'; }
# loaded: auditctl -l writes a watch without an ABI as "-w PATH -p wa -k KEY"
loaded() { auditctl -l | grep -qE "(key=|-k )$1( |$)"; }
# a trigger's records since $2: looked for again after 3 s if none yet (auditd writes the log
# behind the kernel, later in a busy guest), said so when only the second look finds them
seen() {
    n=$(recent "$1" "$2")
    if [ "$n" -eq 0 ]; then
        sleep 3; n=$(recent "$1" "$2")
        [ "$n" -gt 0 ] && echo "        $1: recorded, but only seen after 3 s more"
    fi
    echo "$n" > /tmp/seen.n
}
# why a trigger wasn't recorded: events the kernel dropped, the key's rules as loaded, and the
# inode each path= or -w names now (a path rule binds to the inode it found when it loaded)
why() {
    auditctl -s | grep -E '^(lost|backlog|backlog_limit) ' | tr '\n' ' ' | sed 's/^/        kernel: /'; echo
    auditctl -l | grep -E "(key=|-k )$1( |$)" | head -4 | sed 's/^/        rule: /'
    for p in $(auditctl -l | grep -E "(key=|-k )$1( |$)" | grep -oE '(path=|-w )[^ ]+' | sed 's/^path=//; s/^-w //' | sort -u | head -4); do
        stat -c "        now: %n inode %i on %m" "$p" 2>/dev/null || echo "        now: $p is gone"
    done
}

echo "the default file"
mkdir -p /srv/ctrlpanel-lab && echo x >/srv/ctrlpanel-lab/watched.conf
"$CP" controls auditd watch /srv/ctrlpanel-lab/watched.conf wa lab_watch --yes >/tmp/a.txt 2>&1
check "[ -f $C ] && grep -q 'ctrlpanel controls auditd watch' $C && grep -q 'key=lab_watch' $C" "watch: written to $C with its comment"
check "loaded lab_watch" "  and loaded"
# the write from a subshell, a process made after recording was turned on (see trigger_in)
t=$(since); sleep 1; (echo y >>/srv/ctrlpanel-lab/watched.conf); sleep 1
seen lab_watch "$t"
check "[ \$(cat /tmp/seen.n) -gt 0 ]" "  a write is recorded under its key" || why lab_watch
"$CP" controls auditd watch /srv/ctrlpanel-lab wa lab_dir --yes >/dev/null 2>&1
check "grep -q 'dir=/srv/ctrlpanel-lab .*key=lab_dir' $C" "a folder: watched with dir= (everything under it)"
t=$(since); sleep 1; touch /srv/ctrlpanel-lab/new-file; sleep 1
check "[ \$(recent lab_dir \"$t\") -gt 0 ]" "  a file made in it is recorded"
"$CP" controls auditd rule add --yes -- -a always,exit -F arch=b64 -S sethostname -F key=lab_raw >/dev/null 2>&1
check "loaded lab_raw" "rule add: a rule as written, loaded"
"$CP" controls auditd watch /srv/ctrlpanel-lab/watched.conf wa lab_watch --yes >/tmp/a.txt 2>&1
check "grep -q 'has that rule already' /tmp/a.txt" "the same rule again: refused"
check "$CP controls auditd mine | grep -q lab_raw" "mine lists them"

echo "a rule the kernel refuses"
cp $C /tmp/custom.before
"$CP" controls auditd rule add --yes -- -a always,exit -F arch=b64 -S no_such_call -F key=lab_bad >/tmp/a.txt 2>&1
check "cmp -s $C /tmp/custom.before" "  the file is put back"
check "loaded lab_watch && ! auditctl -l | grep -q lab_bad" "  and the rules before it loaded again"

echo "remove"
"$CP" controls auditd rule remove lab_raw --yes >/dev/null 2>&1
check "! grep -q lab_raw $C && ! auditctl -l | grep -q lab_raw" "rule remove: gone from the file and the kernel"
check "! grep -q 'added with ctrlpanel controls auditd rule add' $C" "  with its comment"

echo "pick"
"$CP" controls auditd pick 30-ctrlpanel-persist-sched.rules cp_persist_cron --yes >/tmp/a.txt 2>&1
check "grep -q 'key=cp_persist_cron' $C && loaded cp_persist_cron" "a set's cron rules copied into the default file and loaded"
check "grep -B1 'key=cp_persist_cron' $C | grep -q '^# .*T1053.003'" "  each with its comment and ATT&CK ID"
"$CP" controls auditd add 30-ctrlpanel-persist-sched.rules --yes >/tmp/a.txt 2>&1
check "[ -f $D/30-ctrlpanel-persist-sched.rules ] && grep -q '^## left out by ctrlpanel: already in 50-ctrlpanel-custom.rules' $D/30-ctrlpanel-persist-sched.rules" "  then the whole set: loads, its picked copies commented out (a rule loaded twice fails)"
"$CP" controls auditd remove 30-ctrlpanel-persist-sched.rules --yes >/dev/null 2>&1
for k in cp_persist_cron; do "$CP" controls auditd rule remove $k --yes >/dev/null 2>&1; done
while grep -q 'key=cp_persist_cron' $C 2>/dev/null; do "$CP" controls auditd rule remove cp_persist_cron --yes >/dev/null 2>&1 || break; done

echo "ctrlpanel's sample sets"
mapfile -t sets < <("$CP" controls auditd samples 2>/dev/null | awk '/ctrlpanel:/ {print $1}')
check "[ \${#sets[@]} -ge 8 ]" "${#sets[@]} sets listed"
. "$TRIG"
for s in "${sets[@]}"; do
    case $s in 99-*) continue ;; esac
    "$CP" controls auditd add "$s" --yes >/tmp/a.txt 2>&1
    if grep -q "isn't for this machine" /tmp/a.txt; then
        ok "$s: refused here, with why ($(grep -o "isn't for this machine.*" /tmp/a.txt | head -1))"; continue
    fi
    if [ ! -f "$D/$s" ]; then
        bad "$s: not added"; sed 's/^/        /' /tmp/a.txt | tail -5; continue
    fi
    # every key the file names is loaded, unless its rule was left out for this machine
    want=$(grep -v '^#' "$D/$s" | grep -oE '(-k |key=)[A-Za-z0-9_-]+' | sed 's/^-k //; s/^key=//' | sort -u)
    missing=""
    for k in $want; do loaded "$k" || missing="$missing $k"; done
    check "[ -z \"$missing\" ]" "$s: loads, every key in the kernel${missing:+ (missing:$missing)}"
    left=$(grep -c '^## left out by ctrlpanel' "$D/$s")
    [ "$left" -gt 0 ] && echo "        $left rules left out for this machine"
    # each trigger the set has, and its key
    skipped=""
    for k in $(triggers_for "$s"); do
        t=$(since); sleep 1
        trigger_in "$s" "$k" >/dev/null 2>&1
        if [ $? -eq 2 ]; then skipped="$skipped $k"; continue; fi
        sleep 1
        seen "$k" "$t"
        check "[ \$(cat /tmp/seen.n) -gt 0 ]" "  $k: its trigger is recorded" || why "$k"
    done
    [ -n "$skipped" ] && echo "        no harmless trigger here for:$skipped"
    "$CP" controls auditd remove "$s" --yes >/dev/null 2>&1
    first=$(echo $want | awk '{print $1}')
    check "[ ! -f $D/$s ] && { [ -z \"$first\" ] || ! loaded $first; }" "  removed, its rules unloaded"
done

echo "the lockdown set"
"$CP" controls auditd add 99-ctrlpanel-lockdown.rules --dry-run >/tmp/a.txt 2>&1
check "grep -q 'LOCKS the rules until reboot' /tmp/a.txt && [ ! -f $D/99-ctrlpanel-lockdown.rules ]" "previewed with its warning (not applied: it would lock the test VM's rules)"

echo "all of them together"
for s in "${sets[@]}"; do case $s in 99-*) ;; *) "$CP" controls auditd add "$s" --yes >/dev/null 2>&1 ;; esac; done
check "augenrules --load >/tmp/a.txt 2>&1 && ! grep -qi error /tmp/a.txt" "every set at once loads without an error"
n=$(auditctl -l | wc -l)
echo "        $n rules loaded ($base before)"
lost0=$(auditctl -s | awk '/^lost/ {print $2}')
for s in "${sets[@]}"; do [ -f "$D/$s" ] || continue; for k in $(triggers_for "$s"); do trigger_in "$s" "$k" >/dev/null 2>&1; done; done
sleep 2
lost1=$(auditctl -s | awk '/^lost/ {print $2}')
check "[ \"$lost0\" = \"$lost1\" ]" "  every trigger run with all of them loaded: no record lost ($lost0 lost before, $lost1 after)"
"$CP" controls auditd pick 30-ctrlpanel-persist-sched.rules cp_persist_cron --yes >/tmp/a.txt 2>&1
check "grep -q 'already loaded from\\|already in' /tmp/a.txt" "pick with the whole set loaded: told the rules are there already, nothing broken"
for s in "${sets[@]}"; do "$CP" controls auditd remove "$s" --yes >/dev/null 2>&1; done
rm -f $C
augenrules --load >/dev/null 2>&1
cleanup_triggers >/dev/null 2>&1
rm -rf /srv/ctrlpanel-lab
check "[ \$(auditctl -l | wc -l) -eq $base ]" "all taken out: the rules are as they were ($base)"
echo "passed $pass, failed $fail"
[ $fail -eq 0 ]
