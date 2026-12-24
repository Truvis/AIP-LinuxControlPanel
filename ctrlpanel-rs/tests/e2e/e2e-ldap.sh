#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# LDAP accounts through SSSD, as root on a booted client that can reach a test OpenLDAP server:
# `ctrlpanel ldap join`, then what NSS (getent, id), PAM (a password login through su, the home
# directory made at first login), sssd.conf and the acct-ldap-tls check say; not kept (rolled
# back: no sssd.conf, no directory users); leaving; a domain without TLS (lookups, no logins,
# the check failing) and one over ldaps; one of two domains left, the other staying; refusals.
#   sh e2e-ldap.sh [path to ctrlpanel] [server] [base] [CA file] [user] [password]
# Defaults fit the test server of tests/e2e/README.md: 172.30.0.10, dc=example,dc=test,
# /ldap/ca.crt, alice / alice-pass-1 (uid 20001, in the group ldapstaff).

set -u
CP=${1:-/work/ctrlpanel}
SRV=${2:-172.30.0.10}
BASE=${3:-dc=example,dc=test}
CA=${4:-/ldap/ca.crt}
USR=${5:-alice}
PW=${6:-alice-pass-1}
DOM=$(echo "$BASE" | sed 's/dc=//g; s/,/./g')
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
t() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
keep() { printf 'keep\n' | "$CP" ldap "$@" --yes; }
nokeep() { printf 'no\n' | "$CP" ldap "$@" --yes; }
wait_for() { i=0; while ! eval "$1" >/dev/null 2>&1 && [ $i -lt 60 ]; do sleep 0.5; i=$((i + 1)); done; eval "$1" >/dev/null 2>&1; }
known() { getent passwd "$USR" | grep -q "^$USR:"; }
check() { "$CP" audit --json 2>/dev/null | python3 -c "import json,sys; print([c['status'] for c in json.load(sys.stdin)['checks'] if c['id'] == 'acct-ldap-tls'][0])"; }
# A password login the way a person logs in: su from an unprivileged account, the password typed
# at its prompt (in a pseudo-terminal), then pwd in the new session.
login() {
    python3 - "$USR" "$1" <<'EOF'
import os, pty, sys, time, select
user, pw = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("runuser", ["runuser", "-u", "nobody", "--", "su", "-", user, "-c", "echo LOGIN-OK; pwd"])
out = b""
sent = False
end = time.time() + 30
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.5)
    if r:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        if not sent and b"assword" in out:
            os.write(fd, (pw + "\n").encode())
            sent = True
_, status = os.waitpid(pid, 0)
text = out.decode("utf-8", "replace")
print(text)
sys.exit(0 if "LOGIN-OK" in text else 1)
EOF
}

echo "== $(. /etc/os-release; echo "$PRETTY_NAME"), server $SRV, domain $DOM"
"$CP" ldap >/tmp/l0 2>&1
t "ctrlpanel ldap: the sources and SSSD's state" 'grep -q "passwd:" /tmp/l0 && grep -qE "SSSD" /tmp/l0'

echo "-- join, not kept"
nokeep join "$SRV" "$BASE" ca "$CA" >/tmp/l1 2>&1; rc=$?
t "rolled back, exit 1" '[ $rc = 1 ] && grep -q "rolling back" /tmp/l1'
t "no sssd.conf, $USR unknown" '[ ! -e /etc/sssd/sssd.conf ] && ! known'

echo "-- join, kept"
keep join "$SRV" "$BASE" ca "$CA" >/tmp/l2 2>&1
t "kept" 'grep -q kept..the.automatic /tmp/l2'
t "the plan wrote the TLS choice and checked the configuration" 'grep -q "ldap_id_use_start_tls = true" /tmp/l2 && grep -q "sssctl config-check" /tmp/l2'
t "sssd.conf is root's only (no access for others)" '[ "$(stat -c %a /etc/sssd/sssd.conf | cut -c3)" = 0 ] && [ "$(stat -c %a /etc/sssd/sssd.conf | cut -c1)" -ge 4 ]'
t "sssd is active" 'wait_for "systemctl is-active -q sssd"'
t "getent passwd $USR: from the directory" 'wait_for known'
t "id $USR: in ldapstaff" 'id "$USR" | grep -q ldapstaff'
t "ctrlpanel ldap lookup: from the directory" '"$CP" ldap lookup "$USR" | grep -q "from the directory"'
"$CP" ldap >/tmp/l3 2>&1
t "ctrlpanel ldap: the domain, StartTLS, certificate checked, sss in passwd" 'grep -q "domain $DOM" /tmp/l3 && grep -q StartTLS /tmp/l3 && grep -q "certificate checked" /tmp/l3 && grep -qE "passwd: .*sss" /tmp/l3'
t "acct-ldap-tls passes" '[ "$(check)" = pass ]'
rm -rf "/home/$USR"
login "$PW" >/tmp/l4 2>&1
t "a password login as $USR (su, through PAM)" 'grep -q LOGIN-OK /tmp/l4'
t "  its home directory was made at that login" '[ -d "/home/$USR" ] && grep -q "/home/$USR" /tmp/l4'
login "wrong-$PW" >/tmp/l5 2>&1
t "a wrong password is refused" '! grep -q LOGIN-OK /tmp/l5'
"$CP" ldap join "$SRV" "$BASE" ca "$CA" --dry-run >/tmp/l6 2>&1; rc=$?
t "joining the same domain again is refused" '[ $rc != 0 ] && grep -q "already" /tmp/l6'

echo "-- leave, not kept, then kept"
nokeep leave "$DOM" >/tmp/l7 2>&1; rc=$?
t "not kept: rolled back, $USR still known" '[ $rc = 1 ] && [ -e /etc/sssd/sssd.conf ] && wait_for "systemctl is-active -q sssd" && wait_for known'
keep leave "$DOM" >/tmp/l8 2>&1
t "kept: sssd.conf gone, sssd stopped, $USR unknown" 'grep -q kept..the.automatic /tmp/l8 && [ ! -e /etc/sssd/sssd.conf ] && ! systemctl is-active -q sssd && wait_for "! known"'

echo "-- a domain without TLS: lookups, no logins, the check failing"
keep join "$SRV" "$BASE" tls none name plain nohome >/tmp/l9 2>&1
t "kept, with the plan's warning" 'grep -q kept..the.automatic /tmp/l9 && grep -q "no TLS" /tmp/l9'
t "$USR is looked up" 'wait_for known'
login "$PW" >/tmp/l10 2>&1
t "a password login is refused (SSSD sends passwords only over TLS)" '! grep -q LOGIN-OK /tmp/l10'
t "acct-ldap-tls fails" '[ "$(check)" = fail ]'
keep leave plain >/dev/null 2>&1
t "left" '[ ! -e /etc/sssd/sssd.conf ]'

echo "-- ldaps"
keep join "ldaps://$SRV" "$BASE" tls ldaps ca "$CA" name secure nocache >/tmp/l11 2>&1
t "kept; $USR is looked up over ldaps" 'grep -q kept..the.automatic /tmp/l11 && wait_for known'
login "$PW" >/tmp/l12 2>&1
t "a password login over ldaps" 'grep -q LOGIN-OK /tmp/l12'
keep leave secure >/dev/null 2>&1
t "left" '[ ! -e /etc/sssd/sssd.conf ] && wait_for "! known"'

echo "-- two domains: one left, not kept, then kept"
# (sssd is started often here: its start limit is counted anew before each change)
again() { systemctl reset-failed sssd 2>/dev/null; "$@"; sleep 3; }
# SSSD runs a process for each domain it serves
serves() { pgrep -f "sssd_be .*--domain $1( |\$)"; }
again keep join "$SRV" "$BASE" ca "$CA" name one nohome >/tmp/l14 2>&1
again keep join "$SRV" "$BASE" ca "$CA" name two nohome >/tmp/l15 2>&1
t "sssd serves both" 'serves one && serves two'
again nokeep leave two >/tmp/l16 2>&1
t "not kept: sssd serves both again (restarted once its file was back)" 'grep -q "domain/two" /etc/sssd/sssd.conf && serves one && serves two'
# turned on with enabled = true, no list of domains
sed -i '/^domains *=/d; s/^\[domain\/.*/&\nenabled = true/' /etc/sssd/sssd.conf
again systemctl restart sssd
again keep leave two >/tmp/l17 2>&1
t "kept: the other one stays, and its users" 'grep -q "domain/one" /etc/sssd/sssd.conf && ! grep -q "domain/two" /etc/sssd/sssd.conf && serves one && ! serves two && wait_for known'
again keep leave one >/dev/null 2>&1
t "left" '[ ! -e /etc/sssd/sssd.conf ] && ! systemctl is-active -q sssd'

echo "-- refusals"
for args in "$SRV example" "ldaps://$SRV $BASE tls starttls" "$SRV $BASE tls tls13" "$SRV $BASE ca relative.crt" "$SRV $BASE ca /nonexistent/ca.crt"; do
    # shellcheck disable=SC2086
    "$CP" ldap join $args --dry-run >/tmp/l13 2>&1 && bad "refused: $args" || ok "refused: $args"
done
t "no keep timer left" '[ "$(systemctl list-timers --all --no-legend "ctrlpanel-keep-*" | grep -c ctrlpanel-keep)" = 0 ]'

echo
echo "passed $pass, failed $fail"
[ $fail = 0 ]
