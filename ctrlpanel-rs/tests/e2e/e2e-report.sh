#!/bin/bash
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
#
# Reports against a booted machine with known accounts, mounts and a tampered binary: the access
# review lists every account with a way in and only those, flags the dormant one and names who can
# act as root; storage lists each file system once; the process report notices an executable
# that no longer matches its package and an environment overwritten by the program's title.
# Run as root in a booted test container or VM with the OpenSSH server running:
#   bash e2e-report.sh [CTRLPANEL]
set -u
BIN=${1:-/work/ctrlpanel}
pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }
has() { if grep -qF -- "$2" <<<"$1"; then ok "$3"; else bad "$3: no '$2'"; fi; }
hasnt() { if grep -qF -- "$2" <<<"$1"; then bad "$3: '$2' found"; else ok "$3"; fi; }
row() { grep -F -- "| $2 |" <<<"$1" | head -1; }

# accounts: a person with a password and a key, a system account with a key and NOPASSWD sudo,
# one whose password sat unused since 2025, and a nologin account with nothing (left out)
id rp_alice >/dev/null 2>&1 || useradd -m -s /bin/bash rp_alice
id rp_deploy >/dev/null 2>&1 || useradd -r -m -s /bin/bash rp_deploy
id rp_old >/dev/null 2>&1 || useradd -m -s /bin/bash rp_old
id rp_svc >/dev/null 2>&1 || useradd -u 1500 -M -s /usr/sbin/nologin rp_svc
echo 'rp_alice:report-test-1' | chpasswd; echo 'rp_old:report-test-2' | chpasswd
chage -d 2025-03-01 rp_old
rm -f /tmp/rp-key /tmp/rp-key.pub; ssh-keygen -q -t ed25519 -N '' -C report@test -f /tmp/rp-key; key=$(cat /tmp/rp-key.pub); rm -f /tmp/rp-key /tmp/rp-key.pub
for u in rp_alice rp_deploy; do
  h=$(getent passwd $u | cut -d: -f6); install -d -m 700 -o $u -g $u "$h/.ssh"
  echo "$key" > "$h/.ssh/authorized_keys"; chown $u: "$h/.ssh/authorized_keys"; chmod 600 "$h/.ssh/authorized_keys"
done
echo 'rp_deploy ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/rp-deploy; chmod 440 /etc/sudoers.d/rp-deploy

u=$("$BIN" report users)
has "$(row "$u" rp_alice)" "password, SSH key (1)" "a person with a password and a key"
has "$(row "$u" rp_deploy)" "SSH key (1)" "a system account with a key is listed"
has "$(row "$u" rp_deploy)" "| system |" "and called a system account"
has "$(row "$u" rp_old)" "dormant" "a password unused since 2025 is dormant"
has "$u" "**Dormant:** " "the dormant line"
hasnt "$(sed -n '/Accounts with a way in/,/Who can act/p' <<<"$u")" "| rp_svc |" "a nologin account with nothing is left out"
r=$(sed -n '/Who can act as root/,/sudo rules as written/p' <<<"$u")
has "$(row "$r" rp_deploy)" "**no** (NOPASSWD)" "NOPASSWD sudo named in the root table"
hasnt "$r" "| root | sudo rule" "root itself is left out of the root table"

# storage: each mount point once, no bind-mounted single files
st=$("$BIN" report storage)
dups=$(grep '^| /' <<<"$st" | cut -d'|' -f2 | sort | uniq -d)
[ -z "$dups" ] && ok "each mount point once" || bad "mount points twice: $dups"
hasnt "$st" "| /etc/hosts |" "bind-mounted files left out"

# summary: what to fix first, and the time with its zone
sm=$("$BIN" report summary)
has "$sm" "### Fix first" "the summary has a fix-first list"
grep -Eq '^\| Generated \| [0-9-]+ [0-9:]+ [+-][0-9]{4}' <<<"$sm" && ok "the time carries its offset" || bad "the time has no offset"

# packages: an installed version for every pending update (dnf's check-update doesn't print it)
pk=$("$BIN" report packages)
has "$pk" "| Package lists last refreshed |" "how fresh the package lists are"
if grep -q '^| Package | Installed' <<<"$pk"; then
  n=$(sed -n '/^| Package | Installed/,$p' <<<"$pk" | grep -c '^| [^|]* | ? |')
  [ "$n" -eq 0 ] && ok "every pending update has its installed version" || bad "$n pending updates without an installed version"
else
  ok "no pending updates to show versions for"
fi

# the process report: a binary that no longer matches its package. A copy of bash with one more
# byte is bind-mounted over the packaged one while a shell runs from it (bash, unlike sleep, is a
# program of its own everywhere: coreutils-single makes sleep a script for /usr/bin/coreutils).
B=$(readlink -f "$(command -v bash)")
cp "$B" /tmp/rp-bash; printf x >> /tmp/rp-bash
mount --bind /tmp/rp-bash "$B"
"$B" -c 'while :; do sleep 1; done' & sp=$!
sleep 1
pr=$("$BIN" report process $sp)
kill $sp 2>/dev/null; wait $sp 2>/dev/null
umount "$B"; rm -f /tmp/rp-bash
has "$pr" "**differs from the package**" "a tampered executable doesn't match its package"
pr=$("$BIN" report process $$)
has "$pr" "| Matches its package | matches the package" "bash matches its package"
sshd=$(pgrep -o -x sshd)
if [ -n "$sshd" ]; then
  pr=$("$BIN" report process "$sshd")
  # sshd writes its title over its environment when the title outgrows argv; RHEL 8's sshd, started
  # with its crypto policy's long options, has the room and leaves the environment as it was
  if tr '\0' '\n' < /proc/"$sshd"/environ | grep -qv '^[A-Za-z_][A-Za-z0-9_]*='; then
    has "$pr" "aren't NAME=value" "sshd's overwritten environment is said to be"
  else
    hasnt "$pr" "aren't NAME=value" "sshd's intact environment isn't called overwritten"
  fi
fi

userdel -r rp_alice 2>/dev/null; userdel -r rp_deploy 2>/dev/null; userdel -r rp_old 2>/dev/null; userdel rp_svc 2>/dev/null
rm -f /etc/sudoers.d/rp-deploy
echo "report: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
