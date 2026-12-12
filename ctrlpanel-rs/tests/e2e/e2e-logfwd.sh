#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Log forwarding against a real collector: `ctrlpanel logs forward` on a booted sender container,
# delivery checked on the collector.
#
#   e2e-logfwd.sh SENDER COLLECTOR BIN
#
# SENDER: a container booted with systemd. COLLECTOR: a container running rsyslogd with
# UDP/TCP 514 and TLS 6514 inputs that tag each line [udp], [tcp] or [tls], and
# systemd-journal-remote on 19532 (http) and 19533 (https), with its PKI in /pki and its control
# script at /collector-ctl.sh (start|stop). BIN: the ctrlpanel binary inside SENDER.
#
# Checked: TCP, UDP and TLS deliver; TLS with the wrong CA or the wrong name delivers nothing;
# with the collector down, messages logged meanwhile arrive once it is back, and those queued
# across a restart of the sender's rsyslog too (saved to disk), though not the one being retried
# at the restart, which is reported as known; remove and rollback stop delivery; the journal
# uploaded over http and https arrives in the collector's journal; the panel's own refusals.
set -u
S=$1 C=$2 BIN=$3
pass=0 fail=0 skip=0
ok() { pass=$((pass + 1)); echo "  ok    $*"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $*"; }
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
in_s() { docker exec "$S" bash -c "$1"; }
in_c() { docker exec "$C" bash -c "$1"; }
cp_() { "$BIN" "$@"; }

CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$C")
HOST=$(in_s hostname)
echo "== $S ($HOST) -> $C ($CIP)"
# the collector by name, and its CA (and an unrelated one) on the sender
in_s "grep -q collector.test /etc/hosts || echo '$CIP collector.test' >> /etc/hosts"
docker cp "$C:/pki/ca.pem" /tmp/lf-ca.pem && docker cp /tmp/lf-ca.pem "$S:/etc/ctrlpanel-test-ca.pem"
docker cp "$C:/pki/other-ca.pem" /tmp/lf-other.pem && docker cp /tmp/lf-other.pem "$S:/etc/ctrlpanel-test-other-ca.pem"
for f in client.key client.pem; do docker cp "$C:/pki/$f" "/tmp/lf-$f" && docker cp "/tmp/lf-$f" "$S:/etc/ctrlpanel-test-$f"; done
in_s "chmod 644 /etc/ctrlpanel-test-*"

# a test message from the panel; prints its marker
send() { in_s "$BIN logs forward test" | sed -n 's/^logged: //p'; }
# the marker arrives at the collector within T seconds, tagged TAG (udp, tcp, tls)
arrives() { local m=$1 tag=$2 t=${3:-20}; for _ in $(seq "$t"); do in_c "grep -rqF -- '$m [$tag]' /var/log/remote/" && return 0; sleep 1; done; return 1; }
absent() { ! in_c "grep -rqF -- '$1' /var/log/remote/"; }
fwd() { in_s "$BIN -y logs forward $*" > /tmp/lf-out 2>&1; local rc=$?; [ $rc -ne 0 ] && sed 's/^/        /' /tmp/lf-out | tail -8; return $rc; }

# --- before
out=$(in_s "$BIN logs forward")
check "lists where logs go before anything is set up" grep -q "rsyslog" <<<"$out"

# --- TCP (the default): rsyslog installed and started where missing
check "add collector.test (TCP by default)" fwd add collector.test
check "  its drop-in is there and rsyslogd -N1 accepts the configuration" in_s "test -f /etc/rsyslog.d/60-ctrlpanel-forward-collector.test.conf && rsyslogd -N1 >/dev/null 2>&1"
check "  rsyslog runs" in_s "systemctl is-active --quiet rsyslog"
m=$(send)
check "  a test message arrives over TCP ($m)" arrives "$m" tcp 30
out=$(in_s "$BIN logs forward")
check "  the list shows it as the panel's, queued on disk" grep -q "collector.test:514.*queued on disk.*(ctrlpanel)" <<<"$out"
check "  adding the same collector again is refused" bash -c "! docker exec $S $BIN -y logs forward add collector.test >/dev/null 2>&1"

# --- the collector goes away: what is logged meanwhile arrives once it is back
in_c "/collector-ctl.sh stop"
a1=$(send); sleep 3; a2=$(send); sleep 3
check "  with the collector down, nothing arrives" absent "$a1"
in_c "/collector-ctl.sh start"
check "  once it is back, the first message logged meanwhile arrives" arrives "$a1" tcp 150
check "  and the second" arrives "$a2" tcp 60

# --- and across a restart of rsyslog: the queued messages are saved to disk and arrive; the one
# the suspended action was retrying at the restart is lost (rsyslog holds it outside the queue)
in_c "/collector-ctl.sh stop"
h=$(send); sleep 3
q1=$(send); sleep 2
in_s "systemctl restart rsyslog"
q2=$(send); sleep 3
in_s "ls /var/spool/rsyslog /var/lib/rsyslog 2>/dev/null | grep -q ctrlpanel-fwd" && ok "  the queue was saved to disk at the restart (ctrlpanel-fwd-collector.test.*)" || echo "  note  no queue file seen at the restart"
in_c "/collector-ctl.sh start"
check "  a message queued before the restart arrives once the collector is back" arrives "$q1" tcp 150
check "  and one logged after the restart" arrives "$q2" tcp 60
if in_c "grep -rqF -- '$h' /var/log/remote/"; then echo "  note  the message being retried at the restart arrived too"; else echo "  known the message being retried at the restart is lost (rsyslog; the preview says so)"; fi

# --- remove
check "remove collector.test" fwd remove collector.test
check "  the drop-in is gone" in_s "! test -e /etc/rsyslog.d/60-ctrlpanel-forward-collector.test.conf"
m=$(send)
sleep 8
check "  a new message doesn't arrive" absent "$m"

# --- UDP
check "add collector.test udp" fwd add collector.test udp
m=$(send)
check "  a test message arrives over UDP" arrives "$m" udp 20
fwd remove collector.test >/dev/null

# --- TLS: the wrong CA, the wrong name, then right
check "add collector.test tls with a CA that didn't sign the collector's certificate" fwd add collector.test tls /etc/ctrlpanel-test-other-ca.pem
m=$(send)
sleep 15
check "  nothing arrives (the collector isn't trusted)" absent "$m"
fwd remove collector.test >/dev/null
check "add $CIP tls (the certificate names collector.test, not the address)" fwd add "$CIP" tls /etc/ctrlpanel-test-ca.pem
m=$(send)
sleep 15
check "  nothing arrives (the name doesn't match)" absent "$m"
fwd remove "$CIP" >/dev/null
check "add collector.test tls with the CA that signed it" fwd add collector.test tls /etc/ctrlpanel-test-ca.pem
check "  rsyslog's TLS driver is there" in_s "ls /usr/lib*/rsyslog/lmnsd_gtls.so /usr/lib/*-linux-gnu*/rsyslog/lmnsd_gtls.so 2>/dev/null | grep -q ."
m=$(send)
check "  a test message arrives over TLS" arrives "$m" tls 30
check "  ctrlpanel rollback latest takes it out again" bash -c "docker exec $S $BIN -y rollback latest >/dev/null 2>&1"
check "  the drop-in is gone and the configuration still checks" in_s "! test -e /etc/rsyslog.d/60-ctrlpanel-forward-collector.test.conf && rsyslogd -N1 >/dev/null 2>&1"

# --- refusals
check "refused: a CA file that doesn't exist" bash -c "! docker exec $S $BIN -y logs forward add collector.test tls /nope.pem >/dev/null 2>&1"
check "refused: a host that isn't one" bash -c "! docker exec $S $BIN -y logs forward add -- '-oProxy' >/dev/null 2>&1"
check "refused: removing a forward that doesn't exist" bash -c "! docker exec $S $BIN -y logs forward remove nowhere.test >/dev/null 2>&1"

# --- the journal, uploaded
jfind() { local m=$1 dir=$2 t=${3:-40}; for _ in $(seq "$t"); do in_c "journalctl -D /var/log/journal/remote/$dir --no-pager -q -o cat 2>/dev/null | grep -qF -- '$m'" && return 0; sleep 1; done; return 1; }
check "upload the journal to http://collector.test:19532" fwd upload http://collector.test:19532
check "  systemd-journal-upload runs" in_s "for i in \$(seq 10); do systemctl is-active --quiet systemd-journal-upload && exit 0; sleep 1; done; exit 1"
m=$(send)
check "  a test message reaches the collector's journal" jfind "$m" http 60
out=$(in_s "$BIN logs forward")
check "  the list shows the upload as the panel's" grep -q "journal-upload.*http://collector.test:19532.*(ctrlpanel)" <<<"$out"
check "stop the upload (remove journal)" fwd remove journal
check "  the drop-in is gone and the service is off" in_s "! test -e /etc/systemd/journal-upload.conf.d/60-ctrlpanel.conf && ! systemctl is-active --quiet systemd-journal-upload"
check "upload over https with this machine's key and certificate and the CA" fwd upload https://collector.test:19533 /etc/ctrlpanel-test-client.key /etc/ctrlpanel-test-client.pem /etc/ctrlpanel-test-ca.pem
m=$(send)
check "  a test message reaches the collector's journal over https" jfind "$m" https 60
fwd remove journal >/dev/null
check "refused: https without the key" bash -c "! docker exec $S $BIN -y logs forward upload https://collector.test:19533 >/dev/null 2>&1"

echo "e2e-logfwd $S: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
