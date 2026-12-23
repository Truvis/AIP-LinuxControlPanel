#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# SELinux end to end under an enforcing policy (Fedora 44 Cloud in a QEMU guest: a container
# can't load a policy): file-context rules with the relabel of the files they cover, permissive
# domains, policy modules (disable, install a CIL module, remove it and bring it back from the
# saved copy), port labels, and an LSM order that would turn SELinux off, refused. Each change
# is rolled back and the system checked to be as before. Last, a keep timer putting a file back
# (sshd's lockout guard) keeps the label the file had.
#   sh e2e-selinux.sh [path to ctrlpanel]
# Every semanage or semodule change rebuilds the policy: about a minute each without KVM.
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-selinux; mkdir -p $O
rb() { $CP rollback latest --yes > $O/rb.txt 2>&1 || { bad "rollback failed"; cat $O/rb.txt; }; }
label() { stat -c %C "$1" | cut -d: -f3; }
rule() { semanage fcontext -l -C | grep -F "$1" | awk '{print $NF}' | cut -d: -f3; }
echo "$(getenforce), kernel $(uname -r), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"
[ "$(getenforce)" = Enforcing ] || { echo "SELinux isn't enforcing: nothing to test"; exit 1; }

section "file contexts: a web root outside /var/www"
SPEC='/srv/cpweb(/.*)?'
rm -rf /srv/cpweb; mkdir -p /srv/cpweb && echo hi > /srv/cpweb/index.html
restorecon -RF /srv/cpweb
DEFAULT=$(label /srv/cpweb/index.html)
echo "  the policy labels it $DEFAULT"
check "the listing has no local rule for it" sh -c "! $CP mac fcontext | grep -qF '/srv/cpweb'"
$CP mac fcontext add "$SPEC" httpd_sys_content_t --yes > $O/add.txt 2>&1 && ok "added" || { bad "add failed"; cat $O/add.txt; }
check "semanage lists the rule as httpd_sys_content_t" sh -c "[ \"\$(semanage fcontext -l -C | grep -F '/srv/cpweb' | awk '{print \$NF}' | cut -d: -f3)\" = httpd_sys_content_t ]"
check "the files were relabelled at once" sh -c "[ \"\$(stat -c %C /srv/cpweb/index.html | cut -d: -f3)\" = httpd_sys_content_t ]"
check "the preview names the relabel" grep -q "restorecon -RF -- /srv/cpweb" $O/add.txt
check "--json lists it" sh -c "$CP mac fcontext --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert any(r[\"path\"]==\"/srv/cpweb(/.*)?\" and \"httpd_sys_content_t\" in r[\"context\"] for r in d)'"
$CP mac fcontext add "$SPEC" public_content_t --yes > $O/dup.txt 2>&1 && bad "a second add should be refused" || ok "a second add is refused: $(head -1 $O/dup.txt | cut -c1-90)"
$CP mac fcontext set "$SPEC" public_content_t --yes > $O/set.txt 2>&1 && ok "changed to public_content_t" || { bad "set failed"; cat $O/set.txt; }
check "rule and files are public_content_t" sh -c "[ \"\$(stat -c %C /srv/cpweb/index.html | cut -d: -f3)\" = public_content_t ] && semanage fcontext -l -C | grep -F /srv/cpweb | grep -q public_content_t"
rb
check "rollback: rule and files are httpd_sys_content_t again" sh -c "[ \"\$(stat -c %C /srv/cpweb/index.html | cut -d: -f3)\" = httpd_sys_content_t ] && semanage fcontext -l -C | grep -F /srv/cpweb | grep -q httpd_sys_content_t"
$CP mac fcontext remove "$SPEC" --yes > $O/rm.txt 2>&1 && ok "removed" || { bad "remove failed"; cat $O/rm.txt; }
check "no local rule, and the files have the policy's label again ($DEFAULT)" sh -c "! semanage fcontext -l -C | grep -qF /srv/cpweb && [ \"\$(stat -c %C /srv/cpweb/index.html | cut -d: -f3)\" = $DEFAULT ]"
rb
check "rollback of the removal: the rule and the label are back" sh -c "semanage fcontext -l -C | grep -F /srv/cpweb | grep -q httpd_sys_content_t && [ \"\$(stat -c %C /srv/cpweb/index.html | cut -d: -f3)\" = httpd_sys_content_t ]"
rb
check "rollback of the add: no rule, and the files relabelled after it was gone ($DEFAULT)" sh -c "! semanage fcontext -l -C | grep -qF /srv/cpweb && [ \"\$(stat -c %C /srv/cpweb/index.html | cut -d: -f3)\" = $DEFAULT ]"
$CP mac fcontext remove '/var/www(/.*)?' --dry-run > $O/pol.txt 2>&1 && bad "removing a policy rule should be refused" || ok "a policy rule can't be removed: $(head -1 $O/pol.txt | cut -c1-90)"
$CP mac fcontext add /srv/cpweb Httpd --dry-run > $O/badty.txt 2>&1 && bad "a bad type should be refused" || ok "a bad type is refused"
$CP mac fcontext add "/srv/cp web" httpd_sys_content_t --dry-run > $O/badsp.txt 2>&1 && bad "a path with a blank should be refused" || ok "a path with a blank is refused"
$CP mac fcontext add /srv/cpweb httpd_sys_content_t directory --yes > $O/dir.txt 2>&1 && ok "a rule for the directory alone (file type directory)" || { bad "directory rule failed"; cat $O/dir.txt; }
check "semanage lists it as a directory rule" sh -c "semanage fcontext -l -C | grep -E '^/srv/cpweb +directory' "
check "  which labels the directory, not the file in it" sh -c "[ \"\$(stat -c %C /srv/cpweb | cut -d: -f3)\" = httpd_sys_content_t ] && [ \"\$(stat -c %C /srv/cpweb/index.html | cut -d: -f3)\" = $DEFAULT ]"
rb
check "rollback: gone, directory relabelled" sh -c "! semanage fcontext -l -C | grep -qF /srv/cpweb && [ \"\$(stat -c %C /srv/cpweb | cut -d: -f3)\" = $DEFAULT ]"

section "permissive domains"
check "httpd_t isn't permissive" sh -c "! semanage permissive -l | grep -qx 'httpd_t'"
$CP mac permissive add httpd_t --yes > $O/perm.txt 2>&1 && ok "httpd_t made permissive" || { bad "failed"; cat $O/perm.txt; }
check "semanage lists httpd_t as customized" sh -c "semanage permissive -l | sed -n '/Customized/,\$p' | grep -qx 'httpd_t'"
check "ctrlpanel lists it as local" sh -c "$CP mac permissive | grep -E '^httpd_t +local'"
$CP mac permissive add httpd_t --dry-run > /dev/null 2>&1 && bad "twice should be refused" || ok "twice is refused"
rb
check "rollback: enforced again" sh -c "! semanage permissive -l | grep -qx 'httpd_t'"
B=$(semanage permissive -l | sed -n '/Builtin/,/Customized/p' | grep -E '_t$' | head -1)
$CP mac permissive remove "$B" --dry-run > $O/bperm.txt 2>&1 && bad "a builtin one can't be taken back" || ok "a builtin permissive domain ($B) can't be taken back"

section "policy modules"
check "the listing has games at priority 100, enabled" sh -c "$CP mac module | grep -E '^games +100 +pp +enabled'"
$CP mac module disable games --yes > $O/dis.txt 2>&1 && ok "games disabled" || { bad "failed"; cat $O/dis.txt; }
check "semodule lists it disabled" sh -c "semodule --list-modules=full | grep -E '^100 games +pp +disabled'"
rb
check "rollback: enabled again" sh -c "semodule --list-modules=full | grep -E '^100 games +pp *$'"
$CP mac module remove games --dry-run > $O/rmpol.txt 2>&1 && bad "a policy module can't be removed" || ok "a policy module can't be removed: $(head -1 $O/rmpol.txt | cut -c1-80)"
printf '(type cpe2e_t)\n(roletype object_r cpe2e_t)\n' > /root/cpe2e.cil
$CP mac module install /root/cpe2e.cil --yes > $O/inst.txt 2>&1 && ok "a CIL module installed" || { bad "install failed"; cat $O/inst.txt; }
check "at priority 400" sh -c "semodule --list-modules=full | grep -E '^400 cpe2e +cil'"
check "its files are in the policy store" test -d /var/lib/selinux/targeted/active/modules/400/cpe2e
$CP mac module remove cpe2e --yes > $O/rmmod.txt 2>&1 && ok "removed" || { bad "remove failed"; cat $O/rmmod.txt; }
check "gone from the policy" sh -c "! semodule --list-modules=full | grep -q ' cpe2e '"
check "a copy was saved for the rollback" sh -c "ls /var/lib/ctrlpanel/selinux-modules/*/cpe2e.cil"
rb
check "rollback: installed again from the copy, at 400" sh -c "semodule --list-modules=full | grep -E '^400 cpe2e +cil'"
rb
check "rollback of the install: gone" sh -c "! semodule --list-modules=full | grep -q ' cpe2e '"
$CP mac module install /root/nosuch.pp --dry-run > /dev/null 2>&1 && bad "a missing file should be refused" || ok "a missing file is refused"
$CP mac module install /root/cpe2e.te --dry-run > /dev/null 2>&1 && bad "a .te should be refused" || ok "a .te source is refused"

section "port labels"
$CP mac port add http_port_t tcp 8999 --yes > $O/port.txt 2>&1 && ok "tcp 8999 labelled http_port_t" || { bad "failed"; cat $O/port.txt; }
check "semanage lists it as local" sh -c "semanage port -l -C | grep -E '^http_port_t +tcp +8999'"
check "ctrlpanel lists it as local" sh -c "$CP mac port | grep -E '^http_port_t +tcp .*\(local: 8999\)'"
rb
check "rollback: gone" sh -c "! semanage port -l -C | grep -q 8999"

section "LSMs"
$CP mac lsm > $O/lsm.txt 2>&1
check "the active list has selinux" grep -q "^active:.*selinux" $O/lsm.txt
check "--json has the active list" sh -c "$CP mac lsm --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert \"selinux\" in d[\"active\"]'"
$CP mac lsm set lockdown,yama,bpf --dry-run > $O/nosel.txt 2>&1 && bad "an order without selinux should be refused" || ok "an order without selinux is refused: $(head -1 $O/nosel.txt | cut -c1-90)"
ORDER=$(cat /sys/kernel/security/lsm | tr ',' '\n' | grep -v capability | paste -sd,)
$CP mac lsm set "$ORDER" --dry-run > $O/lsmset.txt 2>&1 && ok "the active order is accepted (dry run)" || { bad "refused"; cat $O/lsmset.txt; }
check "  through grubby, for every kernel" grep -q "grubby --update-kernel=ALL --args=lsm=" $O/lsmset.txt

section "keep timers: a file put back keeps its label"
# sshd's lockout guard puts sshd_config back unless the edit is kept. The timer renames a copy
# over the file and gives it the label the file has (chcon --reference), so a label an
# administrator set survives; sshd_key_t here, as a new file in /etc/ssh would get another.
F=/etc/ssh/sshd_config
L0=$(stat -c %C $F) M0=$(stat -c %a $F)
check "  sshd_config has the line the edit changes (#MaxAuthTries 6)" grep -q '^#MaxAuthTries 6' $F
cp $F $O/sshd_config.before
chcon -t sshd_key_t $F
touch /etc/ssh/.cplabel; NEWDEF=$(label /etc/ssh/.cplabel); rm -f /etc/ssh/.cplabel
check "  a new file in /etc/ssh would be $NEWDEF, not sshd_key_t" [ "$NEWDEF" != sshd_key_t ]
T0=$(date +%s) A0=$(wc -l < /var/log/audit/audit.log 2>/dev/null || echo 0)
printf '#!/bin/sh\nsed -i "s/^#MaxAuthTries 6/MaxAuthTries 4/" "$1"\n' > $O/ed; chmod +x $O/ed
# the edit waits for keep on a pipe that stays silent; killed, only the timer is left
(sleep 600 | EDITOR=$O/ed $CP apps edit sshd $F --yes > $O/guard.txt 2>&1) &
i=0; while [ -z "$(systemctl list-units --plain --no-legend 'ctrlpanel-keep-*.timer')" ] && [ $i -lt 300 ]; do sleep 1; i=$((i + 1)); done
sleep 2
check "  edited and waiting: the label stays sshd_key_t" sh -c "grep -q '^MaxAuthTries 4' $F && [ \"\$(stat -c %C $F | cut -d: -f3)\" = sshd_key_t ]"
unit=$(systemctl list-units --plain --no-legend 'ctrlpanel-keep-*.timer' | awk '{print $1}' | head -1)
pkill -9 -f "apps edit sshd"; pkill -f 'sleep 600'
# fire it now rather than in 180 s; systemd-run's service is Type=simple, so start returns
# once the script runs, not when it is done: wait for it (the restore and sshd's reload)
systemctl start "${unit%.timer}.service"
i=0; while systemctl is-active -q "${unit%.timer}.service" && [ $i -lt 120 ]; do sleep 0.25; i=$((i + 1)); done
check "  the timer put the file back" cmp -s $F $O/sshd_config.before
check "  with its label (sshd_key_t) and mode" sh -c "[ \"\$(stat -c %C $F | cut -d: -f3)\" = sshd_key_t ] && [ \"\$(stat -c %a $F)\" = $M0 ]"
check "  nothing left beside it" sh -c '! ls -A /etc/ssh | grep -q ctrlpanel-undo'
check "  sshd reads it, and runs" sh -c 'sshd -t && systemctl is-active -q sshd'
# denials from the restore (cp, chcon, mv) or on sshd_config, in the audit log or the journal
{ tail -n +$((A0 + 1)) /var/log/audit/audit.log 2>/dev/null; journalctl -q --since "@$T0" 2>/dev/null; } | grep 'avc: *denied' | grep -E 'comm="(cp|chcon|mv|sync|sh|sshd)"|sshd_config|ctrlpanel' > $O/avc.txt
check "  no SELinux denials" [ ! -s $O/avc.txt ]
sed 's/^/      /' $O/avc.txt | head -5
systemctl stop "$unit" 2>/dev/null
chcon "$L0" $F
check "  the label is back to $(echo "$L0" | cut -d: -f3)" [ "$(stat -c %C $F)" = "$L0" ]

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
