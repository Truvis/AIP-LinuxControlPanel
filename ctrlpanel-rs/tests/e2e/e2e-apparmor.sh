#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# AppArmor and the LSM order end to end on a real kernel (Debian 12 in a QEMU guest: a container
# shares its host's LSMs): disabling a profile and the undo that brings back the mode it had, a
# new profile confining a program, editing a profile and its local/ overrides with the parser's
# check (a broken edit undone), removing ctrlpanel's own profile, and lsm= across real reboots.
#   sh e2e-apparmor.sh [path to ctrlpanel] [1|2|3]
# Phase 1 ends with lsm= set without tomoyo; reboot, run phase 2, which removes lsm=; reboot,
# run phase 3.
CP=${1:-/work/ctrlpanel}
PHASE=${2:-1}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-apparmor; mkdir -p $O
rb() { $CP rollback latest --yes > $O/rb.txt 2>&1 || { bad "rollback failed"; cat $O/rb.txt; }; }
mode() { sed -n "s/^$1 (\(.*\))\$/\1/p" /sys/kernel/security/apparmor/profiles; }
P=/etc/apparmor.d/usr.bin.tcpdump
echo "kernel $(uname -r), LSMs $(cat /sys/kernel/security/lsm)"

if [ "$PHASE" = 1 ]; then
section "disable and enable a packaged profile (tcpdump)"
check "tcpdump is enforced" sh -c "[ \"\$(sed -n 's/^tcpdump (\(.*\))\$/\1/p' /sys/kernel/security/apparmor/profiles)\" = enforce ]"
$CP mac profile tcpdump disable --yes > $O/dis.txt 2>&1 && ok "disabled" || { bad "failed"; cat $O/dis.txt; }
check "unloaded, and linked in disable/ so it doesn't load at boot" sh -c "! grep -q '^tcpdump ' /sys/kernel/security/apparmor/profiles && [ -L /etc/apparmor.d/disable/usr.bin.tcpdump ]"
check "ctrlpanel lists it as disabled, with its file" sh -c "$CP mac | grep -E '^ +tcpdump +disabled'"
check "--json too" sh -c "$CP mac --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert any(r[\"name\"]==\"tcpdump\" and r[\"state\"]==\"disabled\" and r[\"file\"]==\"$P\" for r in d[\"rules\"])'"
$CP mac profile tcpdump disable --dry-run > /dev/null 2>&1 && bad "twice should be refused" || ok "twice is refused"
$CP mac profile tcpdump enable --yes > $O/en.txt 2>&1 && ok "enabled" || { bad "failed"; cat $O/en.txt; }
check "loaded in enforce mode, the link gone" sh -c "[ \"\$(sed -n 's/^tcpdump (\(.*\))\$/\1/p' /sys/kernel/security/apparmor/profiles)\" = enforce ] && [ ! -e /etc/apparmor.d/disable/usr.bin.tcpdump ]"
$CP mac profile tcpdump complain --yes > /dev/null 2>&1
$CP mac profile tcpdump disable --yes > /dev/null 2>&1
rb
check "rollback of a disable puts back the mode it had (complain)" sh -c "[ \"\$(sed -n 's/^tcpdump (\(.*\))\$/\1/p' /sys/kernel/security/apparmor/profiles)\" = complain ]"
rb
check "and rolling back complain enforces it again" sh -c "[ \"\$(sed -n 's/^tcpdump (\(.*\))\$/\1/p' /sys/kernel/security/apparmor/profiles)\" = enforce ]"
$CP mac profile tcpdump remove --dry-run > $O/rmpkg.txt 2>&1 && bad "a packaged profile can't be removed" || ok "a packaged profile can't be removed: $(head -1 $O/rmpkg.txt | cut -c1-80)"

section "a mode rolled back: the file as it was, and what complain mode taught it kept"
# tcpdump's (enforced), and one of the unconfined ones Ubuntu 23.10 and later ship for user namespaces
U=$(grep -lE '^profile [a-zA-Z0-9_.-]+ .*flags=\(unconfined\)' /etc/apparmor.d/* 2>/dev/null | while read -r f; do n=$(sed -nE 's/^profile ([^ ]+) .*flags=\(unconfined\).*/\1/p' "$f" | head -1); [ "$(mode "$n")" = unconfined ] && echo "$n:$f" && break; done)
for x in "tcpdump:$P" "$U"; do
    [ -n "$x" ] || { echo "  (no unconfined profile here)"; continue; }
    n=${x%%:*} f=${x#*:}; was=$(mode "$n"); cp -p "$f" $O/mode.before
    for learned in no yes; do
        $CP mac profile "$n" complain --yes > $O/c.txt 2>&1
        check "$n ($was) to complain" [ "$(mode "$n")" = complain ]
        # as aa-logprof does it: a rule in the profile itself
        [ $learned = yes ] && sed -i '0,/^}/s|^}|  /etc/cp-learned r,\n}|' "$f"
        rb
        check "  rolled back: $was again" [ "$(mode "$n")" = "$was" ]
        if [ $learned = no ]; then
            check "  and the file as it was" cmp -s "$f" $O/mode.before
        else
            check "  with a rule added since: kept" grep -q '^  /etc/cp-learned r,$' "$f"
            check "  and nothing else changed" sh -c "grep -v cp-learned '$f' | tr -d ' ' | cmp -s - $O/mode.flat"
        fi
        tr -d ' ' < $O/mode.before > $O/mode.flat
    done
    cp -p $O/mode.before "$f"; apparmor_parser -r "$f"
done

section "a new profile confines a program"
cp /usr/bin/sleep /usr/local/bin/cpsleep
$CP mac new-profile cpsleep /usr/local/bin/cpsleep --yes > $O/new.txt 2>&1 && ok "created" || { bad "failed"; cat $O/new.txt; }
check "the file is ctrlpanel's, in complain mode, with abi 3.0" sh -c "grep -q 'profile cpsleep /usr/local/bin/cpsleep flags=(complain)' /etc/apparmor.d/ctrlpanel.cpsleep && grep -q 'abi <abi/3.0>,' /etc/apparmor.d/ctrlpanel.cpsleep"
check "the preview checks it with apparmor_parser -Q -K first" grep -q "apparmor_parser -Q -K /etc/apparmor.d/ctrlpanel.cpsleep" $O/new.txt
check "loaded in complain mode" sh -c "grep -qx 'cpsleep (complain)' /sys/kernel/security/apparmor/profiles"
/usr/local/bin/cpsleep 30 & SP=$!; sleep 1
check "a new process of the program is confined by it" sh -c "grep -q '^cpsleep (complain)' /proc/$SP/attr/current"
kill $SP 2>/dev/null
$CP mac profile cpsleep enforce --yes > /dev/null 2>&1
check "enforce: the program still runs (abstractions/base is enough for sleep)" /usr/local/bin/cpsleep 0.1
$CP mac new-profile cpsleep /usr/local/bin/cpsleep --dry-run > /dev/null 2>&1 && bad "a second one should be refused" || ok "a second one with the name is refused"
$CP mac new-profile cpx /usr/local/bin/nosuch --dry-run > /dev/null 2>&1 && bad "a missing program should be refused" || ok "a missing program is refused"
$CP mac new-profile 'cp x' /usr/local/bin/cpsleep --dry-run > /dev/null 2>&1 && bad "a name with a blank should be refused" || ok "a name with a blank is refused"

section "editing: a broken profile is undone, a good one is loaded"
cp /etc/apparmor.d/ctrlpanel.cpsleep $O/before
# "editors" that change the copy they are given (ctrlpanel runs $EDITOR with the copy's path)
printf '#!/bin/sh\nsed -i "s/include <abstractions.base>/include_broken/" "$1"\n' > $O/ed-break; chmod +x $O/ed-break
printf '#!/bin/sh\nsed -i "s|^}|  /etc/hostname r,\\n}|" "$1"\n' > $O/ed-rule; chmod +x $O/ed-rule
printf '#!/bin/sh\nprintf "/etc/hostname r,\\n" >> "$1"\n' > $O/ed-append; chmod +x $O/ed-append
EDITOR=$O/ed-break $CP mac profile cpsleep edit --yes > $O/bad.txt 2>&1 && bad "a broken edit should fail" || ok "a broken edit fails the check"
check "  and the file is as it was" cmp -s $O/before /etc/apparmor.d/ctrlpanel.cpsleep
check "  the check is what refused it" grep -qi "apparmor_parser" $O/bad.txt
EDITOR=$O/ed-rule $CP mac profile cpsleep edit --yes > $O/good.txt 2>&1 && ok "a good edit applies" || { bad "a good edit failed"; cat $O/good.txt; }
check "  the rule is in the file" grep -q "/etc/hostname r," /etc/apparmor.d/ctrlpanel.cpsleep
check "  and it was loaded (apparmor_parser -r ran)" grep -q "apparmor_parser -r /etc/apparmor.d/ctrlpanel.cpsleep" $O/good.txt
rb
check "rollback: the file is as it was" cmp -s $O/before /etc/apparmor.d/ctrlpanel.cpsleep
EDITOR=$O/ed-append $CP mac profile tcpdump local --yes > $O/local.txt 2>&1 && ok "tcpdump's local overrides edited" || { bad "local edit failed"; cat $O/local.txt; }
check "  checked through the profile that includes it, then that profile loaded" sh -c "grep -q 'apparmor_parser -Q -K $P' $O/local.txt && grep -q 'apparmor_parser -r $P' $O/local.txt"
check "  the rule is in local/usr.bin.tcpdump" grep -q "/etc/hostname r," /etc/apparmor.d/local/usr.bin.tcpdump
rb
check "rollback: local/usr.bin.tcpdump is empty again" sh -c "[ ! -s /etc/apparmor.d/local/usr.bin.tcpdump ]"
check "man's local overrides are found too (an unchanged edit changes nothing)" sh -c "EDITOR=true $CP mac profile /usr/bin/man local --yes | grep -q 'no changes'"
$CP mac profile cpsleep local --dry-run > $O/nolocal.txt 2>&1 && bad "ctrlpanel's own profile has no local/ include" || ok "a profile without a local/ include says so"

section "removing ctrlpanel's profile, and the rollback"
$CP mac profile cpsleep remove --yes > $O/rm.txt 2>&1 && ok "removed" || { bad "failed"; cat $O/rm.txt; }
check "unloaded and the file gone" sh -c "! grep -q '^cpsleep ' /sys/kernel/security/apparmor/profiles && [ ! -e /etc/apparmor.d/ctrlpanel.cpsleep ]"
rb
check "rollback: the file is back and loaded" sh -c "[ -f /etc/apparmor.d/ctrlpanel.cpsleep ] && grep -q '^cpsleep (' /sys/kernel/security/apparmor/profiles"
$CP mac profile cpsleep remove --yes > /dev/null 2>&1
rm -f /usr/local/bin/cpsleep

section "LSMs: lsm= without tomoyo, for the next boot"
$CP mac lsm > $O/lsm.txt 2>&1
check "active and built-in lists shown" sh -c "grep -q '^active:.*apparmor' $O/lsm.txt && grep -q '^built in: .*tomoyo' $O/lsm.txt"
$CP mac lsm set landlock,yama,bpf --dry-run > $O/noaa.txt 2>&1 && bad "an order without apparmor should be refused" || ok "an order without apparmor is refused: $(head -1 $O/noaa.txt | cut -c1-80)"
$CP mac lsm set selinux,apparmor --dry-run > $O/sel.txt 2>&1 && bad "selinux before apparmor should be refused" || ok "selinux before apparmor is refused"
$CP mac lsm set landlock,lockdown,yama,apparmor,bpf --yes > $O/set.txt 2>&1 && ok "set" || { bad "failed"; cat $O/set.txt; }
check "GRUB_CMDLINE_LINUX_DEFAULT has it, and the menu was regenerated" sh -c "grep -qs '^GRUB_CMDLINE_LINUX_DEFAULT=.*lsm=landlock,lockdown,yama,apparmor,bpf' /etc/default/grub /etc/default/grub.d/*.cfg && grep -q 'lsm=landlock,lockdown,yama,apparmor,bpf' /boot/grub/grub.cfg"
echo "reboot, then run phase 2"
fi

if [ "$PHASE" = 2 ]; then
section "after the reboot: the order without tomoyo"
check "lsm= was on the kernel command line" grep -q "lsm=landlock,lockdown,yama,apparmor,bpf" /proc/cmdline
check "tomoyo isn't active; apparmor is" sh -c "! grep -q tomoyo /sys/kernel/security/lsm && grep -q apparmor /sys/kernel/security/lsm"
check "AppArmor still enforces tcpdump" sh -c "grep -qx 'tcpdump (enforce)' /sys/kernel/security/apparmor/profiles"
check "ctrlpanel shows the lsm= it booted with" sh -c "$CP mac lsm | grep -q '^lsm= *landlock,lockdown,yama,apparmor,bpf'"
$CP mac lsm reset --yes > $O/reset.txt 2>&1 && ok "lsm= removed" || { bad "failed"; cat $O/reset.txt; }
check "gone from /etc/default/grub (and grub.d) and grub.cfg" sh -c "! grep -qs 'lsm=' /etc/default/grub /etc/default/grub.d/*.cfg && ! grep -q 'lsm=' /boot/grub/grub.cfg"
echo "reboot, then run phase 3"
fi

if [ "$PHASE" = 3 ]; then
section "after the second reboot: the built-in order again"
check "no lsm= on the command line" sh -c "! grep -q 'lsm=' /proc/cmdline"
# what comes back is the kernel's default order (CONFIG_LSM): Debian's includes tomoyo, Ubuntu's
# builds tomoyo and bpf in without enabling them, so there bpf (from the lsm= just removed) is off again
DEF=$(sed -n 's/^CONFIG_LSM="\(.*\)"/\1/p' /boot/config-"$(uname -r)" 2>/dev/null)
if echo ",$DEF," | grep -q ',tomoyo,'; then
    check "tomoyo is active again" grep -q tomoyo /sys/kernel/security/lsm
else
    check "bpf is off again (outside this kernel's default order: $DEF)" sh -c "! grep -q bpf /sys/kernel/security/lsm"
fi
fi

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
