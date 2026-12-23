#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Backups through ctrlpanel, as root on a machine or booted container running systemd, with
# restic and, where packaged, borgmatic, rsnapshot and a cron daemon. Every repository is local,
# under /srv/e2e-bak (no network). A restic unit and timer of the test's own: found with its
# timer off, the timer turned on (and rolled back), run, failing with a wrong password (from the
# journal, after systemd forgets the unit too), then passing again; stor-backup-health and
# Troubleshooting follow. borgmatic's packaged units with a configuration of the test's: run,
# failing with a wrong passphrase, unconfigured. Cron: a restic line run now through
# systemd-run, one with variables in braces and input run as cron would, a line cron runs found in
# cron's log, a file cron skips (Debian: a dot in the name; cronie: executable), rsnapshot's last
# snapshot, a remote destination that makes stor-backup-jobs pass. Each result is read back from
# systemd, the journal or the tool.
#   sh e2e-backups.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# a shell expression, run by this shell (so that it can use the functions below)
t() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
section() { echo; echo "== $1"; }
back() { "$CP" rollback latest --yes >/tmp/rb.out 2>&1; }
status() { "$CP" audit --json 2>/dev/null | python3 -c "import json,sys; print(next(c['status'] for c in json.load(sys.stdin)['checks'] if c['id']=='$1'))"; }
is() { [ "$(status "$1")" = "$2" ]; }
# a job's field from `ctrlpanel backups --json` (health and why included); "None" when missing
job() { "$CP" backups --json 2>/dev/null | python3 -c "import json,sys; j=next((j for j in json.load(sys.stdin)['jobs'] if j['name']=='$1'), None); print(None if j is None else j.get('$2'))"; }
has() { [ "$(job "$1" "$2")" = "$3" ]; }
# wait until a unit has stopped: up to $2 seconds (180)
settle() {
    i=0
    while [ $i -lt "${2:-180}" ]; do
        case "$(systemctl show -p ActiveState --value "$1")" in activating | active | deactivating) ;; *) return 0 ;; esac
        sleep 1
        i=$((i + 1))
    done
}
snaps() { RESTIC_PASSWORD=right restic -r "$B/restic" snapshots --json 2>/dev/null | python3 -c "import json,sys; print(len(json.load(sys.stdin)))"; }

section "setup"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
[ -d /run/systemd/system ] || { echo "systemd isn't running here"; exit 2; }
command -v restic >/dev/null || { echo "restic isn't installed"; exit 2; }
RESTIC=$(command -v restic)
B=/srv/e2e-bak
# a name of its own each run: the journal remembers a unit's runs, an earlier test's too
U=e2e-restic-$(date +%s)
debian=0; [ -e /etc/debian_version ] && debian=1
cleanup() {
    for t in /etc/systemd/system/e2e-restic-*.timer; do [ -e "$t" ] && systemctl disable --now "$(basename "$t")" >/dev/null 2>&1; done
    rm -f /etc/systemd/system/e2e-restic-*.service /etc/systemd/system/e2e-restic-*.timer /var/lib/systemd/timers/stamp-e2e-restic-*.timer /etc/e2e-restic.env /etc/e2e-restic.pw /etc/e2e-rsnapshot.conf
    rm -f /etc/cron.d/e2e-backup /etc/cron.d/e2e-cronlog /etc/cron.d/e2e.backup /etc/cron.d/e2e-skipped /etc/cron.d/e2e-remote /etc/cron.d/e2e-rsnap /etc/cron.d/e2e-vars-backup
    [ -e /etc/borgmatic/config.yaml.e2e-saved ] && mv /etc/borgmatic/config.yaml.e2e-saved /etc/borgmatic/config.yaml
    [ -e /etc/borgmatic/.e2e-made ] && rm -f /etc/borgmatic/config.yaml /etc/borgmatic/.e2e-made
    rm -rf /srv/e2e-bak /var/cache/e2e-restic
    systemctl daemon-reload
    systemctl reset-failed 'e2e-restic-*' borgmatic.service 'ctrlpanel-run-*' >/dev/null 2>&1
}
cleanup
# Debian 12's borgmatic package enables borgmatic.timer at install, with no configuration: a
# scheduled job that does nothing, which stor-backup-health rightly flags. The restic checks below
# expect their job alone, so the packaged timer is off until the borgmatic section (and turned
# back on at the end)
BORG_TIMER_ON=0
if systemctl -q is-enabled borgmatic.timer 2>/dev/null; then BORG_TIMER_ON=1; systemctl disable --now borgmatic.timer >/dev/null 2>&1; fi
mkdir -p "$B/data" && echo "the data" > "$B/data/file"
printf 'RESTIC_REPOSITORY=%s/restic\nRESTIC_PASSWORD=right\n' "$B" > /etc/e2e-restic.env
echo right > /etc/e2e-restic.pw
chmod 600 /etc/e2e-restic.env /etc/e2e-restic.pw
RESTIC_PASSWORD=right restic -q init -r "$B/restic" >/dev/null
cat > /etc/systemd/system/$U.service <<EOF
[Unit]
Description=ctrlpanel e2e: restic backup of $B/data
[Service]
Type=oneshot
EnvironmentFile=/etc/e2e-restic.env
# restic 0.19 stops without a cache directory (no \$HOME in a service)
CacheDirectory=e2e-restic
Environment=RESTIC_CACHE_DIR=/var/cache/e2e-restic
ExecStartPre=/bin/sleep 4
ExecStart=$RESTIC backup --tag e2e $B/data
EOF
cat > /etc/systemd/system/$U.timer <<EOF
[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
echo "  $(restic version | cut -d' ' -f1-2); systemd $(systemctl --version | awk 'NR==1 {print $2}'); borgmatic $(borgmatic --version 2>/dev/null || echo none); rsnapshot $(command -v rsnapshot >/dev/null && echo yes || echo none)"

section "a restic unit found, its timer off"
check "listed as $U.service, restic" has $U.service tool restic
t "its schedule, daily" "[ \"\$(job $U.service schedule)\" = '*-*-* 03:00:00' ] && [ \"\$(job $U.service every)\" = 86400 ]"
t "the repository from its EnvironmentFile, on this machine" "'$CP' backups --json | grep -q '\"target\": \"$B/restic\"'"
t "off: the timer isn't enabled" "[ \"\$(job $U.service health)\" = Off ] && job $U.service why | grep -q '$U.timer is'"
t "dpkg's own database backup isn't a backup job" "! '$CP' backups | grep -q dpkg-db-backup"
"$CP" backups enable $U --yes >/tmp/e.out 2>&1
t "enable turns the timer on" "systemctl is-enabled -q $U.timer && systemctl is-active -q $U.timer"
t "  scheduled, with its next run" "[ \"\$(job $U.service scheduled)\" = True ] && [ \"\$(job $U.service next)\" != None ]"
back
t "the rollback turns it off again" "! systemctl is-enabled -q $U.timer && ! systemctl is-active -q $U.timer"
"$CP" backups enable $U.timer --yes >/tmp/e.out 2>&1
check "  and on again (named by its timer)" systemctl is-active -q $U.timer
t "not run yet: no result" "[ \"\$(job $U.service health)\" = Unknown ] && job $U.service why | grep -q 'not run yet'"

section "run, succeed, fail, recover"
"$CP" backups run $U --yes >/tmp/r.out 2>&1
t "run starts it in the background: listed as running" "'$CP' backups | grep -q '^running *$U.service'"
t "  a second run is refused while it runs" "! '$CP' backups run $U --yes >/dev/null 2>&1"
settle $U.service
t "it ends: restic has the snapshot" "[ \"\$(snaps)\" = 1 ]"
t "ok, with the success from the journal" "[ \"\$(job $U.service health)\" = Ok ] && [ \"\$(job $U.service last_ok)\" != None ]"
check "stor-backup-health passes" is stor-backup-health pass
t "stor-backup-jobs warns: every copy stays on this machine" "[ \"\$(status stor-backup-jobs)\" = warn ] && '$CP' audit --json | grep -q 'every scheduled backup stays on this machine'"
sed -i 's/^RESTIC_PASSWORD=.*/RESTIC_PASSWORD=wrong/' /etc/e2e-restic.env
"$CP" backups run $U --yes >/tmp/r.out 2>&1
settle $U.service
t "a wrong password: failed, exit-code" "[ \"\$(job $U.service health)\" = Failing ] && [ \"\$(job $U.service fail_result)\" = exit-code ]"
t "  why says when, and the last success" "job $U.service why | grep -q 'failed .* ago (exit-code); last success'"
t "  stor-backup-health fails, naming it" "[ \"\$(status stor-backup-health)\" = fail ] && '$CP' audit --json | grep -q '$U.service: failed'"
t "  Troubleshooting names it" "'$CP' troubleshoot 1 --json 2>/dev/null | grep -q '$U.service (restic): failed'"
systemctl reset-failed $U.service
t "  still failing once systemd forgets it (the journal)" "[ \"\$(systemctl show -p ActiveState --value $U.service)\" != failed ] && [ \"\$(job $U.service health)\" = Failing ]"
sed -i 's/^RESTIC_PASSWORD=.*/RESTIC_PASSWORD=right/' /etc/e2e-restic.env
"$CP" backups run $U --yes >/tmp/r.out 2>&1
settle $U.service
t "the password fixed: ok again, two snapshots" "[ \"\$(job $U.service health)\" = Ok ] && [ \"\$(snaps)\" = 2 ]"
check "  stor-backup-health passes again" is stor-backup-health pass
"$CP" backups disable $U --yes >/tmp/d.out 2>&1
t "disable turns the timer off: off" "! systemctl is-active -q $U.timer && [ \"\$(job $U.service health)\" = Off ]"
"$CP" backups enable $U --yes >/tmp/e.out 2>&1

if command -v borgmatic >/dev/null && [ -e /usr/lib/systemd/system/borgmatic.service ]; then
    section "borgmatic"
    mkdir -p /etc/borgmatic
    if [ -e /etc/borgmatic/config.yaml ]; then mv /etc/borgmatic/config.yaml /etc/borgmatic/config.yaml.e2e-saved; else touch /etc/borgmatic/.e2e-made; fi
    # borgmatic before 1.8 (Debian 12: 1.7.7) takes only the sectioned layout, and before 1.7.10
    # repositories as plain paths; 1.8 and later the flat one (the sections are deprecated)
    if borgmatic --version 2>/dev/null | awk -F. '{exit !($1 > 1 || ($1 == 1 && $2 >= 8))}'; then
        cat > /etc/borgmatic/config.yaml <<EOF
source_directories:
    - $B/data
repositories:
    - path: $B/borg
      label: e2e
encryption_passphrase: "right horse"
keep_daily: 7
EOF
    else
        cat > /etc/borgmatic/config.yaml <<EOF
location:
    source_directories:
        - $B/data
    repositories:
        - $B/borg
storage:
    encryption_passphrase: "right horse"
retention:
    keep_daily: 7
EOF
    fi
    chmod 600 /etc/borgmatic/config.yaml
    borgmatic repo-create --encryption repokey-blake2 >/dev/null 2>&1 || borgmatic rcreate --encryption repokey-blake2 >/dev/null 2>&1 || borgmatic init --encryption repokey-blake2 >/dev/null 2>&1
    systemctl enable --now borgmatic.timer >/dev/null 2>&1
    t "listed: its configuration and repository" "[ \"\$(job borgmatic.service configs)\" = \"['/etc/borgmatic/config.yaml']\" ] && '$CP' backups --json | grep -q '\"target\": \"$B/borg\"'"
    "$CP" backups run borgmatic --yes >/tmp/r.out 2>&1
    settle borgmatic.service 240
    t "run: borg has the archive, ok" "borgmatic list 2>/dev/null | grep -q '[0-9]T[0-9]' && [ \"\$(job borgmatic.service health)\" = Ok ]"
    sed -i 's/right horse/wrong horse/' /etc/borgmatic/config.yaml
    "$CP" backups run borgmatic --yes >/tmp/r.out 2>&1
    settle borgmatic.service 240
    t "a wrong passphrase: failed" "[ \"\$(job borgmatic.service health)\" = Failing ]"
    mv /etc/borgmatic/config.yaml /etc/borgmatic/config.yaml.off
    t "no configuration: unconfigured, flagged" "'$CP' backups | grep -q '^off *borgmatic.service' && job borgmatic.service why | grep -q 'no configuration'"
    mv /etc/borgmatic/config.yaml.off /etc/borgmatic/config.yaml
    systemctl disable --now borgmatic.timer >/dev/null 2>&1
fi

section "cron"
printf '17 */6 * * * root %s -r %s/restic --password-file /etc/e2e-restic.pw backup --tag cron %s/data\n' "$RESTIC" "$B" "$B" > /etc/cron.d/e2e-backup
chmod 644 /etc/cron.d/e2e-backup
t "a cron line: restic, every 6 hours, its repository" "has /etc/cron.d/e2e-backup:1 tool restic && has /etc/cron.d/e2e-backup:1 every 21600 && '$CP' backups --json | grep -q '\"target\": \"$B/restic\"'"
t "  no record of a run" "job /etc/cron.d/e2e-backup:1 why | grep -q 'no record'"
before=$(snaps)
"$CP" backups run /etc/cron.d/e2e-backup:1 --yes >/tmp/r.out 2>&1
settle ctrlpanel-run-etc-cron-d-e2e-backup-1.service
t "run now: a transient service runs the command, restic has one more snapshot" "[ \"\$(snaps)\" = $((before + 1)) ]"
t "  its output in the journal" "journalctl -u ctrlpanel-run-etc-cron-d-e2e-backup-1 --no-pager | grep -q 'snapshot .* saved'"
# run now is what cron runs: ${...} filled in by the shell (systemd empties it otherwise), \% a %,
# the variables above the line set and only those, what follows a bare % the input. The line prints
# a path into a file, nothing else.
printf '%s\n' "E2E_OUT=\"$B/line.txt\"" 'E2E_WORD = "a $b \ c"' '30 3 1 1 * root D=/srv/e2e; { echo "${D}/x $(date +\%Y) ${E2E_WORD} [${E2E_LATER-}]"; pwd; cat; } > ${E2E_OUT}%one%two' 'E2E_LATER=no' > /etc/cron.d/e2e-vars-backup
chmod 644 /etc/cron.d/e2e-vars-backup
"$CP" backups run /etc/cron.d/e2e-vars-backup:3 --yes >/tmp/r.out 2>&1
settle ctrlpanel-run-etc-cron-d-e2e-vars-backup-3.service
printf '%s\n' "/srv/e2e/x $(date +%Y) a \$b \\ c []" "$(getent passwd root | cut -d: -f6)" one two > "$B/want.txt"
check "run now: \${...}, \\%, the crontab's variables, its home and its input as cron has them" cmp "$B/line.txt" "$B/want.txt"
t "  the variables named, their values not shown nor kept in the history" "grep -q E2E_WORD /tmp/r.out && ! grep -qF 'a \$b' /tmp/r.out && ! grep -rqF 'a \$b' /var/lib/ctrlpanel && ! ls /run/ctrlpanel-run-*.env"
if [ $debian = 1 ]; then skipped=/etc/cron.d/e2e.backup; mode=644; why="name"; else skipped=/etc/cron.d/e2e-skipped; mode=755; why="cronie"; fi
printf '0 4 * * * root %s -r %s/restic backup %s/data\n' "$RESTIC" "$B" "$B" > "$skipped"
chmod $mode "$skipped"
t "a file cron skips ($skipped, $mode): off, saying why" "has $skipped:1 scheduled False && job $skipped:1 why | grep -q '$why'"
printf '0 4 1 1 * root %s -r sftp:bk@backup.example:/srv/r backup /etc\n' "$RESTIC" > /etc/cron.d/e2e-remote
chmod 644 /etc/cron.d/e2e-remote
t "a remote repository: another machine, and stor-backup-jobs passes" "'$CP' backups | grep -q 'sftp:bk@backup.example:/srv/r (another machine)' && [ \"\$(status stor-backup-jobs)\" = pass ]"
if systemctl is-active -q cron || systemctl is-active -q crond; then
    printf '* * * * * root %s version\n' "$RESTIC" > /etc/cron.d/e2e-cronlog
    chmod 644 /etc/cron.d/e2e-cronlog
    touch /etc/cron.d
    i=0; while [ "$(job /etc/cron.d/e2e-cronlog:1 last_start)" = None ] && [ $i -lt 130 ]; do sleep 5; i=$((i + 5)); done
    t "a line cron ran: its last start from cron's log" "[ \"\$(job /etc/cron.d/e2e-cronlog:1 last_start)\" != None ] && job /etc/cron.d/e2e-cronlog:1 why | grep -q 'cron keeps no result'"
    rm -f /etc/cron.d/e2e-cronlog
fi
if command -v rsnapshot >/dev/null; then
    printf 'config_version\t1.2\nsnapshot_root\t%s/rsnap/\ncmd_rsync\t%s\nretain\talpha\t2\nbackup\t%s/data/\tlocalhost/\n' "$B" "$(command -v rsync)" "$B" > /etc/e2e-rsnapshot.conf
    # once a year (Jan 1 at 03:30): never while the test runs
    printf '30 3 1 1 * root %s -c /etc/e2e-rsnapshot.conf alpha\n' "$(command -v rsnapshot)" > /etc/cron.d/e2e-rsnap
    chmod 644 /etc/cron.d/e2e-rsnap
    t "rsnapshot: its snapshot_root, no snapshot yet" "'$CP' backups --json | grep -q '\"target\": \"$B/rsnap/\"' && has /etc/cron.d/e2e-rsnap:1 last_ok None"
    rsnapshot -c /etc/e2e-rsnapshot.conf alpha >/dev/null 2>&1
    t "  after a run: the last success is its newest snapshot's time" "[ \"\$(job /etc/cron.d/e2e-rsnap:1 last_ok)\" = \"\$(stat -c %Y $B/rsnap/alpha.0)\" ]"
fi

section "as a user"
t "the list says results need root, and still lists the jobs" "runuser -u nobody -- '$CP' backups 2>&1 | grep -q 'run as root' && runuser -u nobody -- '$CP' backups | grep -q $U.service"
t "running one needs root" "! runuser -u nobody -- '$CP' backups run $U --yes >/dev/null 2>&1"

section "clean up"
cleanup
[ $BORG_TIMER_ON = 1 ] && systemctl enable borgmatic.timer >/dev/null 2>&1
t "the test's units, cron files and repositories are gone" "! ls /etc/systemd/system/e2e-restic-* >/dev/null 2>&1 && ! [ -e $B ] && ! ls /etc/cron.d/e2e* >/dev/null 2>&1"

echo
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
