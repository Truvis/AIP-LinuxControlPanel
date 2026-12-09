#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Run on the Docker host: the firewall fix judged from outside the machine. Inside a container
# a connection to its own address goes over loopback, which every firewall accepts, so only
# another machine can tell whether SSH stays reachable and the rest is refused.
# For each container named on the command line (booted, with ctrlpanel in /work, sshd running,
# and ufw or firewalld installed but off): a listener on port 8080, the fix applied and kept,
# then from the host port 22 must connect and 8080 must not; after the rollback 8080 connects
# again. The container's firewall is left off.
# Usage: tests/e2e/fw_reach.sh CONTAINER...
PASS=0; FAIL=0
ok()  { echo "  ok    $*"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
# connects within 3 seconds (a dropped SYN times out, a reject fails at once)
reach() { timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
for c in "$@"; do
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$c")
  echo "== $c ($ip)"
  # a throwaway listener on 8080 for the length of the test
  docker exec -d "$c" sh -c 'exec python3 -m http.server 8080 --bind 0.0.0.0 >/dev/null 2>&1'
  sleep 2
  reach "$ip" 22 && reach "$ip" 8080 && ok "before: 22 and 8080 reachable from the host" || bad "before: not both reachable"
  docker exec "$c" sh -c 'echo keep | /work/ctrlpanel fix svc-firewall --yes' > /tmp/fw_reach_$c.txt 2>&1 && ok "fix applied and kept" || { bad "fix failed"; cat /tmp/fw_reach_$c.txt; }
  grep -q "8080/tcp" /tmp/fw_reach_$c.txt && ok "the preview named 8080 as about to be blocked" || bad "8080 not named in the preview"
  reach "$ip" 22 && ok "SSH (22) still reachable from the host" || bad "SSH blocked from the host"
  reach "$ip" 8080 && bad "8080 still reachable" || ok "8080 refused from the host"
  docker exec "$c" /work/ctrlpanel rollback latest --yes >/dev/null 2>&1 && ok "rolled back" || bad "rollback failed"
  reach "$ip" 8080 && ok "after the rollback 8080 is reachable again" || bad "8080 still blocked after the rollback"
  docker exec "$c" sh -c 'pkill -f "http.server 8080"' 2>/dev/null
done
echo; echo "RESULT: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
