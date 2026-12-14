#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# App discovery against the RPM database (run as root in a booted AlmaLinux or Fedora container).
# The test images carry no server software and the package mirrors aren't reachable, so a unit
# that runs an installed program whose package has a configuration file stands in for one: vi,
# from vim-minimal, which owns /etc/virc. Checks rpm -qf (the program's package), rpm -qc (its
# configuration files), rpm -V (one changed on purpose), an edit, and its rollback.
# The binary under test, then the counters and the helpers every e2e script shares: check NAME
# CONDITION evaluates the condition (a shell string) and counts it as passed or failed.
C=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
# The real program behind /usr/bin/vi (often a link), its package and that package's first
# configuration file in /etc. Amazon Linux 2023's image (2023.12.20261204) has no vi: it is
# installed then.
[ -e /usr/bin/vi ] || dnf -y -q install vim-minimal >/dev/null 2>&1 || { echo "no vi, and vim-minimal can't be installed"; exit 1; }
prog=$(readlink -f /usr/bin/vi)
pkg=$(rpm -qf --qf '%{NAME}\n' "$prog")
conf=$(rpm -qc "$pkg" | grep -m1 '^/etc/')
[ -n "$conf" ] || { echo "$pkg has no configuration file here"; exit 1; }
cp "$conf" /tmp/conf.orig
# Put everything back however the script ends: the file, the unit, the temporary files.
cleanup() {
    cp /tmp/conf.orig "$conf"
    systemctl disable --now demorpm.service >/dev/null 2>&1
    rm -f /etc/systemd/system/demorpm.service /tmp/conf.orig /tmp/ed-add
    systemctl daemon-reload
}
trap cleanup EXIT
# A unit that runs vi --version once and stays active, so discovery sees a running service
# whose program belongs to vim-minimal.
printf '[Unit]\nDescription=stands in for a packaged service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s --version\n[Install]\nWantedBy=multi-user.target\n' "$prog" > /etc/systemd/system/demorpm.service
systemctl daemon-reload
systemctl enable --now demorpm.service >/dev/null 2>&1
# changed on purpose, for rpm -V to report
printf '# changed by the e2e test\n' >> "$conf"
echo "program $prog, package $pkg, config $conf"
list=$($C apps)
echo "$list"
check "the unit's program is traced to its package ($pkg)" 'echo "$list" | grep -qE "^$pkg .*running .*$pkg "'
show=$($C apps show "$pkg")
echo "$show"
check "rpm -V: the config file is shown as changed" 'echo "$show" | grep -qE "changed +$conf"'
check "the other config files of the package are listed" '[ "$(echo "$show" | grep -cE "(package|changed) +/etc/")" -ge 1 ]'
check "json parses" '$C apps show "$pkg" --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"app\"][\"package\"]"'
# A stand-in editor that appends a line to the file it is given, so the edit runs unattended.
printf '#!/bin/sh\nprintf "%%s\\n" "# second line from the e2e test" >> "$1"\n' > /tmp/ed-add; chmod +x /tmp/ed-add
EDITOR=/tmp/ed-add $C apps edit "$pkg" "$conf" --yes > /tmp/edit.out 2>&1; rc=$?
check "an edit is applied, and the unit restarted (no check command)" '[ $rc -eq 0 ] && grep -q "second line" "$conf" && grep -q "systemctl restart demorpm.service" /tmp/edit.out'
$C rollback latest --yes >/dev/null 2>&1
check "rollback restores the file" '! grep -q "second line" "$conf"'
# The exit status is the verdict: 0 only when nothing failed.
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
