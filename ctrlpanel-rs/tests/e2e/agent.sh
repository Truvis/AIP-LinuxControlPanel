#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Runs scripts dropped into /work/queue and leaves output in /work/done (test harness only).
mkdir -p /work/queue /work/done
# Poll the queue. A script is renamed before it runs, so it runs once even if the queue is
# looked at again meanwhile; each gets 15 minutes, and its exit status goes to NAME.rc next
# to its output, which is what the harness waits for.
while true; do
  for f in /work/queue/*.sh; do
    # an empty queue leaves the glob unexpanded: skip it
    [ -e "$f" ] || continue
    name=$(basename "$f" .sh)
    mv "$f" "/work/running-$name.sh"
    timeout 900 sh "/work/running-$name.sh" > "/work/done/$name.out" 2>&1
    echo $? > "/work/done/$name.rc"
    rm -f "/work/running-$name.sh"
  done
  sleep 0.3
done
