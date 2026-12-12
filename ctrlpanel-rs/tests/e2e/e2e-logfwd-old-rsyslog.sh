#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# rsyslog before 8.2108 (AlmaLinux 8: 8.2102), which takes a TLS CA file only in global(), once:
# the first TLS forward sets it there, a second one with the same CA shares it, one with another
# CA is refused, and the forward that holds it can't be removed while another relies on it.
#
# Usage: e2e-logfwd-old-rsyslog.sh SENDER COLLECTOR BIN. SENDER: a container booted with systemd,
# with rsyslog and rsyslog-gnutls before 8.2108; BIN: the ctrlpanel binary on this host (copied
# in). COLLECTOR: as for e2e-logfwd.sh.
set -u
S=$1 C=$2 BIN=$3
pass=0 fail=0
check() { local d=$1; shift; if "$@"; then pass=$((pass + 1)); echo "  ok    $d"; else fail=$((fail + 1)); echo "  FAIL  $d"; fi; }
in_s() { docker exec "$S" bash -c "$1"; }
D=/etc/rsyslog.d/60-ctrlpanel-forward
CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$C")
echo "== $S: $(in_s 'rsyslogd -v | head -1 | cut -c1-40')"
in_s "grep -q collector.test /etc/hosts || echo '$CIP collector.test' >> /etc/hosts"
docker cp "$C:/pki/ca.pem" /tmp/lf-ca.pem && docker cp /tmp/lf-ca.pem "$S:/etc/ctrlpanel-test-ca.pem"
docker cp /tmp/lf-ca.pem "$S:/etc/ctrlpanel-test-ca2.pem"
docker cp "$BIN" "$S:/usr/local/bin/ctrlpanel"

check "add collector.test tls on rsyslog 8.2102" in_s "ctrlpanel -y logs forward add collector.test tls /etc/ctrlpanel-test-ca.pem >/dev/null 2>&1"
check "  the CA is set in global(), not on the action" in_s "grep -q 'global(DefaultNetstreamDriverCAFile=\"/etc/ctrlpanel-test-ca.pem\")' $D-collector.test.conf && ! grep -q StreamDriver.CAFile $D-collector.test.conf"
check "  rsyslog runs with it" in_s "rsyslogd -N1 >/dev/null 2>&1 && systemctl is-active --quiet rsyslog"
m=$(in_s "ctrlpanel logs forward test" | sed -n 's/^logged: //p')
got=1; for _ in $(seq 30); do docker exec "$C" grep -rqF -- "$m [tls]" /var/log/remote/ && { got=0; break; }; sleep 1; done
check "  a test message arrives over TLS" test $got -eq 0
out=$(in_s "ctrlpanel -y logs forward add other.test tls /etc/ctrlpanel-test-ca.pem" 2>&1)
check "a second TLS forward with the same CA is set up, sharing it" grep -q "as set in $D-collector.test.conf" <<<"$out"
check "  its file names no CA and the configuration checks" in_s "test -f $D-other.test.conf && ! grep -qi cafile $D-other.test.conf && rsyslogd -N1 >/dev/null 2>&1"
out=$(in_s "ctrlpanel -y logs forward add third.test tls /etc/ctrlpanel-test-ca2.pem" 2>&1)
check "one with a different CA file is refused, with the reason" bash -c "grep -q 'one CA file for every TLS forward' <<<\"\$1\" && docker exec $S test ! -e $D-third.test.conf" _ "$out"
out=$(in_s "ctrlpanel -y logs forward remove collector.test" 2>&1)
check "the forward that holds the CA can't be removed while the other relies on it" bash -c "grep -q 'remove that one first' <<<\"\$1\" && docker exec $S test -f $D-collector.test.conf" _ "$out"
check "  the other first, then it: both gone, the configuration checks" in_s "ctrlpanel -y logs forward remove other.test >/dev/null 2>&1 && ctrlpanel -y logs forward remove collector.test >/dev/null 2>&1 && test ! -e $D-other.test.conf && test ! -e $D-collector.test.conf && rsyslogd -N1 >/dev/null 2>&1"
echo "e2e-logfwd-old-rsyslog $S: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
