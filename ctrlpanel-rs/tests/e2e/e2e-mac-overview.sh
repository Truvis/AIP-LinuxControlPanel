#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Access control's overview end to end (`ctrlpanel mac summary`, what the Overview page shows),
# on a real kernel in a QEMU guest:
# - SELinux (Fedora 44, enforcing): a Samba share left var_t and sshd on an unlabelled port are
#   refused; the summary groups the denials, gives audit2why's booleans, and leads with the
#   narrower label; the port label is applied, sshd binds the port, and the rollback undoes it.
# - AppArmor (Debian 12): a profile refuses a read, a program runs without the profile it has;
#   complain mode (installing apparmor-utils first where aa-complain is missing) turns the
#   refusal into a logged access, and the rollback puts enforce back.
#   sh e2e-mac-overview.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
has() { if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else bad "$3: no '$2'"; fi; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-mac-overview; mkdir -p $O
rb() { $CP rollback latest --yes > $O/rb.txt 2>&1 || { bad "rollback failed"; cat $O/rb.txt; }; }
plain() { sed 's/\x1b\[[0-9;]*m//g'; }

if command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then
  section "SELinux: denials explained, the narrow fix first"
  # an unlabelled share (when Samba is here) and sshd on a port the policy doesn't give it
  if systemctl is-active -q smb 2>/dev/null && command -v smbclient >/dev/null; then
    SAMBA=1
    mkdir -p /srv/cpshare && echo hi > /srv/cpshare/readme.txt && restorecon -RF /srv/cpshare
    grep -q '^\[cpshare\]' /etc/samba/smb.conf || printf '\n[cpshare]\n  path = /srv/cpshare\n  guest ok = yes\n  read only = yes\n' >> /etc/samba/smb.conf
    systemctl restart smb && smbclient -N //127.0.0.1/cpshare -c ls >/dev/null 2>&1
  fi
  printf 'Port 22\nPort 2223\n' > /etc/ssh/sshd_config.d/99-e2e-mac.conf
  systemctl restart sshd; sleep 2
  S=$($CP mac summary 2>&1 | plain); echo "$S" > $O/summary.txt
  has "$S" "enforcing: what the policy doesn't allow is refused" "the mode in words"
  has "$S" "sshd (sshd_t) name_bind on tcp_socket unreserved_port_t (port 2223)" "sshd's refused port is listed"
  has "$S" "label tcp port 2223 ssh_port_t (l)" "the narrow fix comes first: label the port ssh_port_t"
  has "$S" "nis_enabled (f), which lets every confined service" "audit2why's nis_enabled is named, and called wider"
  if [ "${SAMBA:-0}" = 1 ]; then
    has "$S" "smbd (smbd_t)" "the share's denial is listed"
    has "$S" "label /srv/cpshare(/.*)? samba_share_t (l)" "the narrow fix: label the share samba_share_t"
    has "$S" "samba_export_all_ro" "audit2why's samba booleans are offered after it"
  fi
  $CP mac summary --json > $O/summary.json 2>&1
  python3 -c "import json,sys; d=json.load(open('$O/summary.json')); assert d['kind']=='selinux' and any('nis_enabled' in x['booleans'] for x in d['denials'])" && ok "--json carries the denials and their booleans" || bad "--json"
  $CP mac port add ssh_port_t tcp 2223 --yes > $O/port.txt 2>&1 && ok "port 2223 labelled ssh_port_t" || { bad "port label failed"; cat $O/port.txt; }
  systemctl restart sshd; sleep 2
  [ "$(ss -ltnH 'sport = :2223' | wc -l)" -gt 0 ] && ok "sshd binds 2223 now" || bad "sshd still can't bind 2223"
  rb
  semanage port -l | grep -w ssh_port_t | grep -qv 2223 && ok "rolled back: 2223 isn't ssh_port_t" || bad "2223 is still labelled"
  rm -f /etc/ssh/sshd_config.d/99-e2e-mac.conf; systemctl restart sshd
  if [ "${SAMBA:-0}" = 1 ]; then
    sed -i '/^\[cpshare\]/,/^  read only = yes/d' /etc/samba/smb.conf; systemctl restart smb; rm -rf /srv/cpshare
  fi
elif [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then
  section "AppArmor: a refusal, an unconfined program, complain mode"
  cp /usr/bin/cat /usr/local/bin/cpaatest; cp /usr/bin/sleep /usr/local/bin/cpaasleep
  for n in cpaatest cpaasleep; do
    printf 'abi <abi/3.0>,\ninclude <tunables/global>\nprofile %s /usr/local/bin/%s {\n  include <abstractions/base>\n  /usr/local/bin/%s mr,\n}\n' $n $n $n > /etc/apparmor.d/$n
  done
  apparmor_parser -r /etc/apparmor.d/cpaatest
  # started before its profile loads: it keeps running unconfined
  nohup /usr/local/bin/cpaasleep 600 >/dev/null 2>&1 &
  SPID=$!
  sleep 1; apparmor_parser -r /etc/apparmor.d/cpaasleep
  /usr/local/bin/cpaatest /etc/hostname >/dev/null 2>&1 && bad "the profile should refuse the read" || ok "the profile refuses reading /etc/hostname"
  sleep 1
  S=$($CP mac summary 2>&1 | plain); echo "$S" > $O/summary.txt
  has "$S" "cpaatest (cpaatest) open /etc/hostname (r)" "the refusal is listed by program and profile"
  has "$S" "local overrides" "the fix names the profile's local overrides"
  has "$S" "/usr/local/bin/cpaasleep" "the program running without its profile is named"
  $CP mac profile cpaatest complain --yes > $O/complain.txt 2>&1 && ok "cpaatest in complain mode" || { bad "complain failed"; cat $O/complain.txt; }
  grep -q 'apparmor-utils is installed first' $O/complain.txt && echo "  (aa-complain was missing: apparmor-utils was installed first)"
  grep -q '^cpaatest (complain)' /sys/kernel/security/apparmor/profiles && ok "the kernel has it in complain mode" || bad "not in complain mode"
  /usr/local/bin/cpaatest /etc/hostname >/dev/null 2>&1 && ok "the read is allowed now" || bad "the read is still refused"
  sleep 1
  S=$($CP mac summary 2>&1 | plain)
  has "$S" "(logged only)" "the access in complain mode shows as logged only, apart from the refusals"
  rb
  grep -q '^cpaatest (enforce)' /sys/kernel/security/apparmor/profiles && ok "rolled back: enforce again" || bad "the rollback left it $(grep '^cpaatest' /sys/kernel/security/apparmor/profiles)"
  kill "$SPID" 2>/dev/null
  for n in cpaatest cpaasleep; do apparmor_parser -R /etc/apparmor.d/$n 2>/dev/null; rm -f /etc/apparmor.d/$n /usr/local/bin/$n; done
else
  echo "neither SELinux (enforcing) nor AppArmor is active here: nothing to test"
  exit 1
fi

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
