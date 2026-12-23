#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Discovered apps on a real system, as root on any supported family booted with systemd, with
# nginx, haproxy and the OpenSSH server installed and running (first run in the Ubuntu 24.04
# test container; also on Debian 12, Ubuntu 22.04, Fedora 41, AlmaLinux 9.9 and Arch): discovery,
# configuration checks, edits through a scripted "editor",
# a check that fails, a reload that fails, a new file, rollbacks, and the sshd lockout guard
# both kept and abandoned (the guard timer puts the file back after 180 s). About 4 minutes.
# The binary under test, the counters, and check NAME CONDITION (the condition is a shell
# string, evaluated and counted).
C=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; return 1; fi; }
# Two stand-in editors: sub replaces $ED_FROM with $ED_TO, add appends $ED_LINE. ctrlpanel
# runs $EDITOR on a temporary copy, so the edits happen without a person.
T=$(mktemp -d)
cat > "$T/sub" <<'EOF'
#!/bin/sh
sed -i "s|$ED_FROM|$ED_TO|" "$1"
EOF
cat > "$T/add" <<'EOF'
#!/bin/sh
printf '%s\n' "$ED_LINE" >> "$1"
EOF
chmod +x "$T/sub" "$T/add"
cp /etc/nginx/nginx.conf "$T/nginx.conf.orig"
cp /etc/ssh/sshd_config "$T/sshd_config.orig"
# Put the files back, remove the demo app and stop any guard timer left by a failed run.
cleanup() {
    cp "$T/nginx.conf.orig" /etc/nginx/nginx.conf
    cp "$T/sshd_config.orig" /etc/ssh/sshd_config
    rm -f /etc/nginx/conf.d/zz-e2e.conf /etc/systemd/system/demoapp.service
    rm -rf /etc/demoapp
    systemctl daemon-reload
    systemctl reload nginx 2>/dev/null
    for u in $(systemctl list-units --all --plain --no-legend 'ctrlpanel-keep-*' | awk '{print $1}'); do systemctl stop "$u"; done
    pkill -f "sleep 600" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT
active() { systemctl is-active --quiet "$1"; }
mkdir -p /etc/demoapp
printf 'mode=good\n' > /etc/demoapp/demoapp.conf
# A local service with no package and no check command: it starts only while its config says
# good, so a bad edit makes its restart fail.
cat > /etc/systemd/system/demoapp.service <<'EOF'
[Unit]
Description=ctrlpanel e2e demo app (starts only while its config says good)
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'grep -q good /etc/demoapp/demoapp.conf'
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now demoapp.service >/dev/null 2>&1

# nginx's shipped worker_connections (768 on Debian and Ubuntu, 1024 elsewhere), and whether
# sshd is socket-activated (Ubuntu 22.10 on)
WC=$(grep -o 'worker_connections *[0-9]*' /etc/nginx/nginx.conf | head -1)
SOCKET=no; systemctl is-enabled --quiet ssh.socket 2>/dev/null && SOCKET=yes
# behind ssh.socket the first connection starts ssh.service, which then keeps running: stop it,
# so the socket alone listens, as before anyone logged in (an earlier suite's SSH logins start it)
[ $SOCKET = yes ] && systemctl stop ssh.service 2>/dev/null
list=$($C apps)
check "nginx discovered, running, with its check" 'echo "$list" | grep -E "^nginx .*running.*check: nginx -t"'
check "haproxy discovered" 'echo "$list" | grep -q "^haproxy"'
if [ $SOCKET = yes ]; then
    check "socket-activated sshd is 'on demand'" 'echo "$list" | grep -E "^sshd .*on demand"'
else
    check "sshd discovered, running" 'echo "$list" | grep -E "^sshd .*running"'
fi
check "an unpackaged local service is an app" 'echo "$list" | grep -q "^demoapp"'
check "plumbing is left out" '! echo "$list" | grep -qE "^(systemd|dbus)"'
show=$($C apps show nginx)
check "nginx listens on port 80" 'echo "$show" | grep -q "listening: tcp 0.0.0.0:80"'
check "nginx.conf comes from the package" 'echo "$show" | grep -qE "package +/etc/nginx/nginx.conf"'
if [ -L /etc/nginx/sites-enabled/default ]; then
    check "sites-enabled link shown with its target" 'echo "$show" | grep -q "sites-enabled/default -> /etc/nginx/sites-available/default"'
fi
if [ $SOCKET = yes ]; then
    check "sshd listens through its socket" '$C apps show sshd | grep -q "ssh.socket"'
else
    check "sshd listens on port 22" '$C apps show sshd | grep -q "listening: tcp 0.0.0.0:22"'
fi
check "json parses" '$C apps --json | python3 -c "import json,sys; assert any(a[\"id\"]==\"nginx\" for a in json.load(sys.stdin))"'
check "configuration check passes" '$C apps check haproxy >/dev/null'

# a good edit: checked with nginx -t, reloaded, recorded
ED_FROM="$WC" ED_TO="worker_connections 512" EDITOR="$T/sub" $C apps edit nginx /etc/nginx/nginx.conf --yes > "$T/out" 2>&1; rc=$?
check "edit applied" '[ $rc -eq 0 ] && grep -q "worker_connections 512" /etc/nginx/nginx.conf'
check "preview showed the check and the reload" 'grep -q "nginx -t" "$T/out" && grep -q "systemctl reload nginx.service" "$T/out"'
check "nginx runs with it" 'active nginx && nginx -T 2>/dev/null | grep -q "worker_connections 512"'
# a bad edit: the check fails, nothing reloads, the file goes back
ED_FROM="events {" ED_TO="events {{" EDITOR="$T/sub" $C apps edit nginx /etc/nginx/nginx.conf --yes > "$T/out" 2>&1; rc=$?
check "bad edit refused (exit 1)" '[ $rc -eq 1 ] && grep -q "validation failed" "$T/out"'
check "bad edit undone" 'grep -q "worker_connections 512" /etc/nginx/nginx.conf && ! grep -q "events {{" /etc/nginx/nginx.conf && active nginx'
# a new file: where nginx includes conf.d (Debian, Ubuntu, the RHEL family), it is loaded. Arch's
# nginx.conf includes no conf.d and Arch has none: a file there is refused (not nginx's); with the
# directory made, it is written, and the preview says nginx won't read it
MADE=no
if ! nginx -T 2>/dev/null | grep -qE '^[[:space:]]*include[[:space:]]+(/etc/nginx/)?conf\.d/\*\.conf'; then
    if [ ! -d /etc/nginx/conf.d ]; then
        ED_LINE="gzip_comp_level 5;" EDITOR="$T/add" $C apps edit nginx /etc/nginx/conf.d/zz-e2e.conf --yes > "$T/out" 2>&1
        check "a new file outside nginx's directories is refused" 'grep -q "isn.t one of nginx.s configuration files" "$T/out" && [ ! -e /etc/nginx/conf.d/zz-e2e.conf ]'
        mkdir /etc/nginx/conf.d && MADE=yes
    fi
fi
ED_LINE="gzip_comp_level 5;" EDITOR="$T/add" $C apps edit nginx /etc/nginx/conf.d/zz-e2e.conf --yes > "$T/out" 2>&1; rc=$?
if nginx -T 2>/dev/null | grep -qE '^[[:space:]]*include[[:space:]]+(/etc/nginx/)?conf\.d/\*\.conf'; then
    check "new file created and loaded" '[ $rc -eq 0 ] && nginx -T 2>/dev/null | grep -q "gzip_comp_level 5"'
else
    check "new file in a directory nginx doesn't include: created, with a warning" '[ $rc -eq 0 ] && [ -e /etc/nginx/conf.d/zz-e2e.conf ] && grep -q "nginx won.t read /etc/nginx/conf.d/zz-e2e.conf" "$T/out"'
fi
$C rollback latest --yes > /dev/null 2>&1
check "rollback removes the new file" '[ ! -e /etc/nginx/conf.d/zz-e2e.conf ] && active nginx'
[ $MADE = yes ] && rmdir /etc/nginx/conf.d
id=$($C history --json | python3 -c 'import json,sys; print(next(r["id"] for r in json.load(sys.stdin) if r["title"]=="Edit /etc/nginx/nginx.conf" and not r.get("rolled_back")))')
$C rollback "$id" --yes > /dev/null 2>&1
check "rollback of the edit restores the file and reloads" 'grep -q "$WC" /etc/nginx/nginx.conf && nginx -T 2>/dev/null | grep -q "$WC"'
check "outside the app's files: refused" '! $C apps edit nginx /etc/passwd --yes 2>/dev/null'
check "secrets: refused" '! EDITOR=true $C apps edit sshd /etc/ssh/ssh_host_ed25519_key --yes 2>/dev/null'

# no check command: a restart that fails undoes the change
ED_FROM="mode=good" ED_TO="mode=bad" EDITOR="$T/sub" $C apps edit demoapp /etc/demoapp/demoapp.conf --yes > "$T/out" 2>&1; rc=$?
check "failing restart: exit 1, file restored, service up" '[ $rc -eq 1 ] && grep -q "mode=good" /etc/demoapp/demoapp.conf && active demoapp'
check "it said there was no check" 'grep -q "no configuration check" "$T/out"'
ED_LINE="extra=1" EDITOR="$T/add" $C apps edit demoapp /etc/demoapp/demoapp.conf --yes > /dev/null 2>&1; rc=$?
check "good edit restarts it" '[ $rc -eq 0 ] && grep -q "extra=1" /etc/demoapp/demoapp.conf && active demoapp'

# sshd: kept within the window
echo keep | ED_FROM="#MaxAuthTries 6" ED_TO="MaxAuthTries 5" EDITOR="$T/sub" $C apps edit sshd /etc/ssh/sshd_config --yes > "$T/out" 2>&1; rc=$?
check "sshd change kept" '[ $rc -eq 0 ] && grep -q "kept; the automatic revert is cancelled" "$T/out"' || sed 's/^/      /' "$T/out" | tail -12
check "sshd -T reads it" 'sshd -T 2>/dev/null | grep -qix "maxauthtries 5"'
check "no guard timer left" '[ -z "$(systemctl list-units --plain --no-legend "ctrlpanel-keep-*")" ]'
check "history says kept" '$C history | grep "Edit /etc/ssh/sshd_config" | head -1 | grep -q "confirmed"'
# sshd: the session drops before the change is kept; the guard timer undoes it
# The edit waits for keep on a pipe that stays open and silent, like a session that went
# quiet; killing it with -9 leaves only the guard timer to undo the change.
M0=$(stat -c %a /etc/ssh/sshd_config)
(sleep 600 | ED_FROM="MaxAuthTries 5" ED_TO="MaxAuthTries 4" EDITOR="$T/sub" $C apps edit sshd /etc/ssh/sshd_config --yes > "$T/out2" 2>&1) &
i=0
while [ -z "$(systemctl list-units --plain --no-legend 'ctrlpanel-keep-*.timer')" ] && [ $i -lt 60 ]; do sleep 1; i=$((i + 1)); done
sleep 2
check "guard timer armed while waiting" '[ -n "$(systemctl list-units --plain --no-legend "ctrlpanel-keep-*.timer")" ] && grep -q "MaxAuthTries 4" /etc/ssh/sshd_config'
pkill -9 -f "ctrlpanel apps edit sshd"
i=0
while grep -q "MaxAuthTries 4" /etc/ssh/sshd_config && [ $i -lt 220 ]; do sleep 2; i=$((i + 2)); done
check "after the session dropped, the timer put the file back" 'grep -q "MaxAuthTries 5" /etc/ssh/sshd_config'
# by a rename (the loop above can't catch it half written): its mode, and no copy left beside it
check "put back whole, with its mode, nothing left beside it" '[ "$(stat -c %a /etc/ssh/sshd_config)" = "$M0" ] && ! ls -A /etc/ssh | grep -q ctrlpanel-undo'
# the timer's service is still finishing when the file is back: give it a moment to unload
i=0; while [ -n "$(systemctl list-units --plain --no-legend 'ctrlpanel-keep-*.timer')" ] && [ $i -lt 15 ]; do sleep 1; i=$((i + 1)); done
check "and the guard is gone" '[ -z "$(systemctl list-units --plain --no-legend "ctrlpanel-keep-*.timer")" ]'

echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
