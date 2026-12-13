#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Apps › Activity against real servers: run in the apps lab (apps-lab.sh: nginx, Apache, HAProxy,
# Squid, MariaDB, PostgreSQL, Redis with a password, Memcached, Postfix, Dovecot, Unbound, BIND
# and fail2ban, with steady traffic). Every app is read; the panel's figures are compared with
# the app's own (mysql, psql, redis-cli, postqueue, the HAProxy socket); every action and
# set-up runs and is rolled back where it can be; and Redis's password never shows in ps, in
# the JSON or in the change history.
#   sh e2e-appstats.sh [path to ctrlpanel]
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
has() { if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else bad "$3: no '$2'"; fi; }
hasnt() { if printf '%s' "$1" | grep -qF -- "$2"; then bad "$3: '$2' is there"; else ok "$3"; fi; }
code() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3: exit $1, wanted $2"; fi; }
near() { if python3 -c "import sys; a,b,t=map(float,sys.argv[1:4]); sys.exit(0 if abs(a-b)<=t else 1)" "$1" "$2" "$3" 2>/dev/null; then ok "$4 ($1 and $2)"; else bad "$4: $1 vs $2 (tolerance $3)"; fi; }
section() { echo; echo "== $1"; }
plain() { sed 's/\x1b\[[0-9;]*m//g'; }
export TERM=dumb
O=/tmp/e2e-appstats; mkdir -p $O
# a metric, a signal's text, or the keys of a list from `apps stats APP --json`
J() { $CP apps stats "$1" "${2:-1}" --json 2>/dev/null; }
metric() { J "$1" | python3 -c "import json,sys; d=json.load(sys.stdin); print(next((m['value'] for m in d['metrics'] if m['key']=='$2'), 'none'))"; }
rows() { J "$1" 0 | python3 -c "import json,sys; d=json.load(sys.stdin); print('\n'.join(r['key'] + ' ' + ' '.join(r['cells']) for l in d['lists'] if l['id']=='$2' for r in l['rows']))"; }
sock() { python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+'\n').encode()); b=b''
while True:
    x=s.recv(65536)
    if not x: break
    b+=x
print(b.decode())" "$@"; }
if command -v apache2 >/dev/null; then APACHE=apache2; fam=deb; else APACHE=httpd; fam=rpm; fi
REDIS_PASS=$(sed -n 's/^requirepass *//p' /etc/redis/redis.conf /etc/redis.conf 2>/dev/null | head -1)

section "every app reads"
for a in nginx $APACHE haproxy mariadb postgresql redis memcached postfix dovecot unbound named fail2ban squid; do
  T=$($CP apps stats $a 1 2>&1 | plain); rc=$?
  echo "$T" > $O/stats-$a.txt
  if [ $rc = 0 ] || [ $rc = 2 ]; then ok "$a: read (exit $rc)"; else bad "$a: exit $rc"; fi
  has "$T" "read from:" "  $a: says where it read from"
  hasnt "$T" "! couldn't log in" "  $a: logged in without a password typed"
done

section "nginx: a status page set up, read, rolled back"
T=$(cat $O/stats-nginx.txt)
# a status page left by an earlier run goes first
if [ -f /etc/nginx/conf.d/ctrlpanel-status.conf ]; then rm -f /etc/nginx/conf.d/ctrlpanel-status.conf; systemctl reload nginx; fi
T=$($CP apps stats nginx 1 2>&1 | plain)
has "$T" "nginx has no status page" "no status page: offered"
has "$T" "Logged req/min" "requests from the access log meanwhile"
$CP apps setup nginx status-page --yes > $O/nginx-setup.txt 2>&1; code $? 0 "apps setup nginx status-page"
has "$(cat $O/nginx-setup.txt)" "nginx -t checks the configuration first" "  checked with nginx -t before the reload"
URL=$(sed -n 's/^ *listen \(127.0.0.1:[0-9]*\);/\1/p' /etc/nginx/conf.d/ctrlpanel-status.conf)
T=$($CP apps stats nginx 1 2>&1 | plain)
has "$T" "stub_status at http://$URL/nginx_status" "  read through it"
mine=$(metric nginx nginx_requests); theirs=$(curl -s http://$URL/nginx_status | awk 'NR==3 {print $3}')
near "$mine" "$theirs" 20 "  requests: the panel's total and stub_status's own"
$CP rollback latest --yes >/dev/null 2>&1
[ -f /etc/nginx/conf.d/ctrlpanel-status.conf ] && bad "the rollback left the status page" || ok "a rollback removes it (and nginx reloads)"

section "Apache: mod_status"
T=$($CP apps stats $APACHE 1 2>&1 | plain)
if [ $fam = rpm ]; then
  has "$T" "add /server-status" "RHEL ships no status page: offered"
  $CP apps setup $APACHE status-page --yes > $O/apache-setup.txt 2>&1; code $? 0 "apps setup httpd status-page"
  T=$($CP apps stats $APACHE 1 2>&1 | plain)
fi
has "$T" "mod_status at http://127.0.0.1:8080/server-status?auto" "mod_status read on Apache's own port"
mine=$(metric $APACHE apache_accesses); theirs=$(curl -s "http://127.0.0.1:8080/server-status?auto" | sed -n 's/^Total Accesses: //p')
near "$mine" "$theirs" 20 "requests: the panel's total and mod_status's own"
has "$T" "Workers by state" "the scoreboard by state"
if [ $fam = rpm ]; then $CP rollback latest --yes >/dev/null 2>&1; [ -f /etc/httpd/conf.d/ctrlpanel-status.conf ] && bad "rollback left it" || ok "rolled back"; fi

section "HAProxy: servers, drained and back"
T=$(cat $O/stats-haproxy.txt)
has "$T" "2 of 2" "both servers up"
$CP apps act haproxy drain webs/nginx --yes >/dev/null 2>&1; code $? 0 "drain webs/nginx"
has "$(sock /run/haproxy/admin.sock 'show stat' | grep '^webs,nginx,')" ",DRAIN," "  HAProxy's own socket: DRAIN"
$CP rollback latest --yes >/dev/null 2>&1
has "$(sock /run/haproxy/admin.sock 'show stat' | grep '^webs,nginx,')" ",UP," "  rolled back: UP"
$CP apps act haproxy maint webs/apache --yes >/dev/null 2>&1; code $? 0 "maint webs/apache"
has "$(sock /run/haproxy/admin.sock 'show stat' | grep '^webs,apache,')" ",MAINT," "  MAINT"
$CP apps act haproxy ready webs/apache --yes >/dev/null 2>&1; code $? 0 "ready webs/apache"
# back in rotation once its health check passes (rise 2, inter 2 s by default)
for i in $(seq 1 15); do sock /run/haproxy/admin.sock 'show stat' | grep -q '^webs,apache,[^#]*,UP,' && break; sleep 1; done
has "$(sock /run/haproxy/admin.sock 'show stat' | grep '^webs,apache,')" ",UP," "  UP again once its check passes"
E=$($CP apps act haproxy drain 'webs/x;y' --yes 2>&1); code $? 1 "a server name with shell characters: refused"

section "MariaDB: sessions, a statement stopped"
mine=$(metric mariadb Threads_connected); theirs=$(mysql -N -B -e "SHOW GLOBAL STATUS LIKE 'Threads_connected'" | cut -f2)
near "$mine" "$theirs" 2 "sessions: the panel's and SHOW GLOBAL STATUS's"
(mysql -e "SELECT SLEEP(120)" > $O/sleep.txt 2>&1 &); sleep 3
ID=$(rows mariadb sessions | awk '/SLEEP\(120\)/ {print $1; exit}')
[ -n "$ID" ] && ok "the running statement is listed (session $ID)" || bad "SLEEP(120) not in the sessions"
$CP apps act mariadb kill-query "$ID" --yes >/dev/null 2>&1; code $? 0 "kill-query $ID"
sleep 1; has "$(cat $O/sleep.txt)" "Query execution was interrupted" "  the client got: interrupted"
E=$($CP apps act mariadb kill "1 or 1" --yes 2>&1); code $? 1 "a session id that isn't a number: refused"

section "PostgreSQL: sessions, a query cancelled, a session ended"
mine=$(metric postgresql backends); theirs=$(runuser -u postgres -- psql -XAtc "SELECT sum(numbackends) FROM pg_stat_database")
near "$mine" "$theirs" 2 "sessions: the panel's and pg_stat_database's"
(runuser -u postgres -- psql -d labdb -c "SELECT pg_sleep(120)" > $O/pgsleep.txt 2>&1 &); sleep 3
PID=$(rows postgresql sessions | awk '/pg_sleep\(120\)/ {print $1; exit}')
[ -n "$PID" ] && ok "the running query is listed (PID $PID)" || bad "pg_sleep(120) not in the sessions"
$CP apps act postgresql cancel "$PID" --yes >/dev/null 2>&1; code $? 0 "cancel $PID"
sleep 1; has "$(cat $O/pgsleep.txt)" "canceling statement due to user request" "  the client got: cancelled"
(runuser -u postgres -- psql -d labdb -c "SELECT pg_sleep(120)" > $O/pgsleep2.txt 2>&1 &); sleep 3
PID=$(rows postgresql sessions | awk '/pg_sleep\(120\)/ {print $1; exit}')
$CP apps act postgresql terminate "$PID" --yes >/dev/null 2>&1; code $? 0 "terminate $PID"
sleep 1; has "$(cat $O/pgsleep2.txt)" "terminating connection due to administrator command" "  the client got: terminated"

section "Redis: the password from its config, never shown"
T=$(cat $O/stats-redis.txt)
has "$T" "with the password in /etc/redis" "logged in with the password from redis.conf"
mine=$(metric redis connected_clients)
keys=$(rows redis keyspace | awk '$1=="db0" {print $3}'); theirs=$(REDISCLI_AUTH="$REDIS_PASS" redis-cli dbsize)
near "$keys" "$theirs" 0 "keys: the panel's and DBSIZE"
# while it reads, nothing on any command line holds the password
( for i in $(seq 1 20); do ps -eo args >> $O/ps.txt; sleep 0.1; done ) & $CP apps stats redis 2 > /dev/null 2>&1; wait
hasnt "$(cat $O/ps.txt)" "$REDIS_PASS" "the password is on no command line (ps, 20 looks)"
hasnt "$(J redis 0)" "$REDIS_PASS" "nor in the JSON"
hasnt "$($CP history 2>&1)" "$REDIS_PASS" "nor in the change history"

section "Memcached"
mine=$(metric memcached cmd_get); theirs=$(python3 -c "import socket; s=socket.create_connection(('127.0.0.1',11211)); s.sendall(b'stats\r\n'); d=b''
while not d.endswith(b'END\r\n'): d+=s.recv(65536)
print([l.split()[2] for l in d.decode().splitlines() if l.startswith('STAT cmd_get ')][0])")
near "$mine" "$theirs" 10 "gets: the panel's total and memcached's own"

section "Postfix: the queue, a message held, released, deleted"
mine=$(metric postfix queue_deferred); theirs=$(postqueue -j | grep -c '"queue_name": "deferred"')
near "$mine" "$theirs" 2 "deferred: the panel's count and postqueue's"
has "$($CP apps stats postfix 0 2>&1 | plain)" "messages deferred" "the deferred queue judged (Checkmk's 10 and 20)"
QID=$(postqueue -j | head -1 | python3 -c "import json,sys; print(json.load(sys.stdin)['queue_id'])")
$CP apps act postfix hold "$QID" --yes >/dev/null 2>&1; code $? 0 "hold $QID"
has "$(postqueue -j | grep "$QID")" '"queue_name": "hold"' "  held"
$CP rollback latest --yes >/dev/null 2>&1
hasnt "$(postqueue -j | grep "$QID")" '"queue_name": "hold"' "  rolled back: released"
$CP apps act postfix delete "$QID" --yes >/dev/null 2>&1; code $? 0 "delete $QID"
hasnt "$(postqueue -j)" "$QID" "  gone"
E=$($CP apps act postfix delete ALL --yes 2>&1); code $? 1 "delete ALL (every message): refused"
$CP apps act postfix flush --yes >/dev/null 2>&1; code $? 0 "flush"

section "fail2ban: a ban lifted"
fail2ban-client set sshd banip 203.0.113.77 >/dev/null 2>&1
has "$(rows fail2ban bans)" "203.0.113.77" "the ban is listed"
$CP apps act fail2ban unban "sshd 203.0.113.77" --yes >/dev/null 2>&1; code $? 0 "unban"
hasnt "$(fail2ban-client status sshd)" "203.0.113.77" "  fail2ban's own list: gone"

section "Unbound, BIND, Dovecot, Squid"
q=$(metric unbound total.num.queries); theirs=$(unbound-control stats_noreset | sed -n 's/^total.num.queries=//p')
near "$q" "$theirs" 20 "Unbound: queries, the panel's and unbound-control's"
$CP apps act unbound flush-cache --yes >/dev/null 2>&1; code $? 0 "Unbound: flush-cache"
has "$(cat $O/stats-named.txt)" "server is up and running" "BIND: rndc status read"
$CP apps act named flush-cache --yes >/dev/null 2>&1; code $? 0 "BIND: flush-cache"
E=$($CP apps act dovecot kick 'a b' --yes 2>&1); code $? 1 "Dovecot: a user name with a space: refused"
has "$(cat $O/stats-squid.txt)" "squid-internal-mgr" "Squid: the cache manager read"

echo
echo "passed $pass, failed $fail"
[ $fail = 0 ]
