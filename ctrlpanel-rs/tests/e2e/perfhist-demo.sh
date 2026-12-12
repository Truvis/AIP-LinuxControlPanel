#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Demo data for the README's Troubleshoot › History screenshot (capture.py --only history): a
# full day of sysstat samples for yesterday, one every 10 minutes, as a small office server
# might have: busy hours with a peak after lunch, a backup writing to disk at 02:00 and a
# restart at 06:30. Each sample is real (sar's rates come from /proc/uptime and the kernel's
# counters, over the two seconds of load before it); only the time on it is yesterday's, set
# with libfaketime. Run as root where sysstat is installed and faketime is
# (apt-get install faketime). Not a test: it writes yesterday's sysstat file.
set -e
SA1=$(ls /usr/lib/sysstat/sa1 /usr/libexec/sysstat/sa1 /usr/lib64/sa/sa1 /usr/lib/sa/sa1 2>/dev/null | head -1)
DAY=$(date -d yesterday +%Y-%m-%d)
cpus=$(nproc)
burn() { # N CPU burners for S seconds
    i=0; while [ $i -lt "$1" ]; do timeout "$2" sh -c 'while :; do :; done' & i=$((i + 1)); done
}
for h in $(seq 0 23); do
    for m in 0 10 20 30 40 50; do
        hm=$(printf '%02d:%02d:00' "$h" "$m")
        # busy hours: 9 to 17, most after lunch; a little load the rest of the day
        n=0
        [ "$h" -ge 9 ] && [ "$h" -lt 17 ] && n=$((cpus / 2))
        [ "$h" -ge 13 ] && [ "$h" -lt 15 ] && n=$cpus
        [ "$h" -eq 14 ] && [ "$m" -le 20 ] && n=$((cpus * 2))
        [ $n -gt 0 ] && burn $n 2
        # the backup: 02:00 to 02:40 writes to disk
        if [ "$h" -eq 2 ] && [ "$m" -le 40 ]; then
            dd if=/dev/zero of=/var/tmp/demo-backup bs=1M count=200 oflag=direct 2>/dev/null &
        fi
        [ "$h" -eq 6 ] && [ "$m" -eq 30 ] && faketime "$DAY 06:29:30" $SA1 --boot
        sleep 2
        faketime "$DAY $hm" $SA1 1 1
        wait
    done
done
rm -f /var/tmp/demo-backup
echo "demo day $DAY written"
