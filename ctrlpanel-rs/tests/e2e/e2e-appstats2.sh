#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Apps › Activity's second round against real servers: run in the second apps lab (apps-lab2.sh:
# Exim, Samba, Varnish, RabbitMQ, CUPS, PHP-FPM, with steady traffic). Every app is read without a
# password; the panel's figures are compared with the server's own (exim -bpc, smbstatus,
# varnishstat and varnishadm, rabbitmqctl, lpstat); every action runs and is checked on the
# server, rolled back where it can be; PHP-FPM's status page is set up, read and rolled back.
#   sh e2e-appstats2.sh [path to ctrlpanel]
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
O=/tmp/e2e-appstats2; mkdir -p $O
J() { $CP apps stats "$1" "${2:-1}" --json 2>/dev/null; }
metric() { J "$1" | python3 -c "import json,sys; d=json.load(sys.stdin); print(next((m['value'] for m in d['metrics'] if m['key']=='$2'), 'none'))"; }
rows() { J "$1" 0 | python3 -c "import json,sys; d=json.load(sys.stdin); print('\n'.join(r['key'] + ' ' + ' '.join(r['cells']) for l in d['lists'] if l['id']=='$2' for r in l['rows']))"; }
act() { $CP apps act "$@" --yes > $O/act.txt 2>&1; }
EXIM=$(command -v exim4 || command -v exim)
# the servers' own tools, each with a deadline: a busy daemon (Debian's cupsd stopping a printer
# whose backend failed) fails a check instead of hanging the run
for t in lpstat smbstatus varnishadm varnishstat rabbitmqctl; do eval "T_$t=\$(command -v $t)"; done
lpstat() { timeout 30 "$T_lpstat" "$@"; }
smbstatus() { timeout 30 "$T_smbstatus" "$@"; }
varnishadm() { timeout 30 "$T_varnishadm" "$@"; }
varnishstat() { timeout 30 "$T_varnishstat" "$@"; }
rabbitmqctl() { timeout 60 "$T_rabbitmqctl" "$@"; }

section "every app reads, without a password"
for a in exim samba varnish rabbitmq cups php-fpm; do
  T=$($CP apps stats $a 1 2>&1 | plain); rc=$?
  echo "$T" > $O/stats-$a.txt
  if [ $rc = 0 ] || [ $rc = 2 ]; then ok "$a: read (exit $rc)"; else bad "$a: exit $rc"; fi
  has "$T" "read from:" "  $a: says where it read from"
  hasnt "$T" "couldn't log in" "  $a: no login asked for"
done

section "Exim: the queue against exim -bpc and -bp"
mine=$(metric exim queue); theirs=$($EXIM -bpc)
near "$mine" "$theirs" 2 "messages queued"
mine=$(metric exim frozen); theirs=$($EXIM -bp | grep -c 'frozen')
near "$mine" "$theirs" 2 "frozen messages"
ID=$(rows exim queue | head -1 | cut -d' ' -f1)
if [ -n "$ID" ]; then
  frozen() { $EXIM -bp | grep -F " $ID " | grep -q frozen; }
  if frozen; then act exim thaw "$ID"; code $? 0 "thaw $ID"; frozen && bad "  still frozen" || ok "  exim -bp: no longer frozen"; fi
  act exim freeze "$ID"; code $? 0 "freeze $ID"
  frozen && ok "  exim -bp: frozen" || bad "  not frozen"
  act exim delete "$ID"; code $? 0 "delete $ID"
  $EXIM -bp | grep -qF " $ID " && bad "  still queued" || ok "  exim -bp: gone"
else
  bad "no message queued to act on"
fi
act exim delete 'x;rm -rf /'; [ $? != 0 ] && ok "a queue id that isn't one is refused" || bad "a bad queue id was accepted"
act exim flush; code $? 0 "flush the queue (exim -qf)"

section "Samba: sessions and shares against smbstatus"
# the lab's client (lab-smbclient) connected to share lab: started again when an earlier kick
# left it waiting in its sleep, then given time to connect
smb_ready() {
  smbstatus -S 2>/dev/null | awk '$1=="lab"' | grep -q . && return 0
  systemctl restart lab-smbclient 2>/dev/null
  for i in 1 2 3 4 5 6 7 8 9 10; do smbstatus -S 2>/dev/null | awk '$1=="lab"' | grep -q . && return 0; sleep 1; done
  return 1
}
smb_ready && ok "the lab's client is connected to lab" || bad "no client on lab"
S=$(rows samba sessions); echo "$S" > $O/samba-sessions.txt
n=$(smbstatus -b 2>/dev/null | grep -cE '^[0-9]+ ')
near "$(printf '%s\n' "$S" | grep -c .)" "$n" 0 "sessions"
has "$(rows samba shares)" "lab" "share lab connected"
PID=$(smbstatus -b 2>/dev/null | awk '/^[0-9]+ /{print $1; exit}')
[ -n "$PID" ] || bad "no session to kick"
act samba kick 127.0.0.1; code $? 0 "kick the client at 127.0.0.1"
sleep 1
smbstatus -b 2>/dev/null | grep -q "^$PID " && bad "  session $PID still there" || ok "  smbstatus: session $PID ended"
# the lab's client sits in its sleep after the kick: start it again and wait for its connection
smb_ready
PID=$(smbstatus -S 2>/dev/null | awk '$1=="lab"{print $2; exit}')
[ -n "$PID" ] && ok "  the client is back on lab (PID $PID)" || bad "  no connection to lab to close"
act samba close-share lab; code $? 0 "close share lab"
sleep 1
smbstatus -S 2>/dev/null | awk '$1=="lab"{print $2}' | grep -qx "$PID" && bad "  connection $PID still there" || ok "  smbstatus: connection $PID to lab closed"

section "Varnish: requests and backends against varnishstat and varnishadm"
mine=$(metric varnish MAIN.client_req); theirs=$(varnishstat -1 -f MAIN.client_req | awk '{print $2}')
near "$mine" "$theirs" 60 "client requests"
B=$(rows varnish backends | head -1 | cut -d' ' -f1)
has "$B" "default" "backend listed: $B"
act varnish sick "$B"; code $? 0 "sick $B"
varnishadm backend.list | grep -F "$B" | grep -qi sick && ok "  varnishadm: sick" || bad "  not sick: $(varnishadm backend.list | grep -F "$B")"
act varnish auto "$B"; code $? 0 "auto $B"
varnishadm backend.list | grep -F "$B" | grep -qi sick && bad "  still sick" || ok "  varnishadm: following its probe"
act varnish flush-cache; code $? 0 "flush the cache (ban)"
varnishadm ban.list | grep -qF 'req.url ~ .' && ok "  varnishadm ban.list: req.url ~ ." || bad "  no ban"

section "RabbitMQ: queues against rabbitmqctl"
mine=$(metric rabbitmq messages); theirs=$(rabbitmqctl list_queues -q messages 2>/dev/null | awk 'NR>1 || $1 ~ /^[0-9]+$/ {s+=$1} END {print s+0}')
near "$mine" "$theirs" 3 "messages"
has "$(rows rabbitmq queues)" "lab.jobs" "queue lab.jobs listed"
act rabbitmq purge /lab.jobs; rc=$?
[ $rc != 0 ] && { act rabbitmq purge lab.jobs; rc=$?; }
code $rc 0 "purge lab.jobs"
ready=$(rabbitmqctl list_queues -q name messages_ready 2>/dev/null | awk '$1=="lab.jobs"{print $2}')
near "$ready" 0 2 "  rabbitmqctl: lab.jobs emptied (the traffic adds one now and then)"
act rabbitmq purge nosuchqueue; [ $? != 0 ] && ok "a queue that doesn't exist is refused" || bad "purging a missing queue was accepted"

section "CUPS: jobs and printers against lpstat"
mine=$(metric cups jobs); theirs=$(lpstat -o | grep -c .)
near "$mine" "$theirs" 1 "jobs waiting"
JOB=$(rows cups jobs | head -1 | cut -d' ' -f1)
held() { lpstat -l -o lab | grep -A3 "^$JOB " | grep -q 'job-hold-until-specified'; }
act cups hold "$JOB"; code $? 0 "hold $JOB"
held && ok "  lpstat: held" || bad "  not held"
act cups release "$JOB"; code $? 0 "release $JOB"
held && bad "  still held" || ok "  lpstat: released"
act cups cancel "$JOB"; code $? 0 "cancel $JOB"
lpstat -o | grep -q "^$JOB " && bad "  still queued" || ok "  lpstat: gone"
act cups stop lab; code $? 0 "stop printer lab"
lpstat -p lab | grep -q disabled && ok "  lpstat: disabled" || bad "  not disabled: $(lpstat -p lab | head -1)"
has "$($CP apps stats cups 1 2>&1 | plain)" "1 stopped" "  the panel counts it stopped"
act cups start lab; code $? 0 "start printer lab"
lpstat -p lab | grep -q disabled && bad "  still disabled" || ok "  lpstat: enabled"
act cups cancel 'lab-1;id'; [ $? != 0 ] && ok "a job id that isn't one is refused" || bad "a bad job id was accepted"

section "PHP-FPM: the status page offered, set up, read, rolled back"
POOL=$(ls /etc/php/*/fpm/pool.d/www.conf 2>/dev/null | head -1)
has "$(cat $O/stats-php-fpm.txt)" "have no status page" "no status page: offered"
$CP apps setup php-fpm status-page --yes > $O/fpm-setup.txt 2>&1; code $? 0 "apps setup php-fpm status-page"
grep -q '^pm.status_path' "$POOL" && ok "  $POOL: pm.status_path set" || bad "  pm.status_path not set"
sleep 2
T=$($CP apps stats php-fpm 1 2>&1 | plain); echo "$T" > $O/fpm-after.txt
hasnt "$T" "no status page" "  read through it"
P=$(J php-fpm 0 | python3 -c "import json,sys; d=json.load(sys.stdin); r=[r for l in d['lists'] if l['id']=='pools' for r in l['rows']][0]; c=r['cells']; print(c)")
echo "        pool row: $P"
workers=$(ps -eo args | grep -c '^php-fpm: pool www')
mine=$(J php-fpm 0 | python3 -c "
import json,sys
d=json.load(sys.stdin)
h=[l for l in d['lists'] if l['id']=='pools'][0]
r=h['rows'][0]['cells']
print(int(r[3]) + int(r[4]))" 2>/dev/null)
near "${mine:-0}" "$workers" 1 "  active + idle workers and the pool's processes"
$CP rollback latest --yes > $O/fpm-rollback.txt 2>&1; code $? 0 "roll the set-up back"
grep -q '^pm.status_path' "$POOL" && bad "  pm.status_path still set" || ok "  pm.status_path gone"

echo
echo "e2e-appstats2: $pass passed, $fail failed"
[ "$fail" = 0 ]
