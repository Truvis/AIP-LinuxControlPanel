#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The checks from the CIS and STIG gap analysis (security::extra), each made to fail on purpose
# and put back: an unsigned repository, an SSH key on a no-login account, a directory others can
# write in root's PATH, an MD5 password hash, a .rhosts file, a second UID 0, a Docker socket
# everyone can use, a core_pattern helper in /tmp, an emergency shell without a password. Runs
# in a booted container (Debian, Ubuntu, Fedora, AlmaLinux, Arch) or a VM; the kernel checks
# only where the kernel is this machine's.
#   sh e2e-checks.sh [path to ctrlpanel]
CP=${1:-/work/ck/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
section() { echo; echo "== $1"; }
O=/tmp/e2e-checks; mkdir -p $O
# st ID: the check's status now
st() { $CP audit --json 2>/dev/null | python3 -c "import json,sys; print(next(c['status'] for c in json.load(sys.stdin)['checks'] if c['id']=='$1'))"; }
expect() { s=$(st "$1"); if [ "$s" = "$2" ]; then ok "$1: $2 $3"; else bad "$1: $s, expected $2 $3"; fi; }
. /etc/os-release
echo "$PRETTY_NAME, $(systemd-detect-virt 2>/dev/null)"
in_ct=0; systemd-detect-virt -cq 2>/dev/null && in_ct=1

section "package signatures"
expect upd-pkg-signatures pass "(as shipped)"
if [ -d /etc/apt ]; then
    echo 'deb [trusted=yes] http://example.invalid/ x main' > /etc/apt/sources.list.d/cpck.list
    expect upd-pkg-signatures fail "with a [trusted=yes] source"
    rm -f /etc/apt/sources.list.d/cpck.list
elif [ -d /etc/yum.repos.d ]; then
    printf '[cpck]\nname=cpck\nbaseurl=http://example.invalid/\nenabled=1\ngpgcheck=0\n' > /etc/yum.repos.d/cpck.repo
    expect upd-pkg-signatures fail "with a gpgcheck=0 repository"
    rm -f /etc/yum.repos.d/cpck.repo
elif [ -f /etc/pacman.conf ]; then
    cp /etc/pacman.conf $O/pacman.conf
    printf '\n[cpck]\nSigLevel = Never\nServer = http://example.invalid/\n' >> /etc/pacman.conf
    expect upd-pkg-signatures fail "with SigLevel = Never"
    cp $O/pacman.conf /etc/pacman.conf
fi
expect upd-pkg-signatures pass "(put back)"

section "SSH keys on a no-login account"
if command -v sshd >/dev/null 2>&1; then
    NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
    useradd -r -m -d /var/lib/cpsvc -s "$NOLOGIN" cpsvc
    mkdir -p /var/lib/cpsvc/.ssh && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE cp@test' > /var/lib/cpsvc/.ssh/authorized_keys
    expect ssh-keys-audit fail "(a plain key on cpsvc, nologin)"
    sed -i 's/^/restrict,command="\/bin\/true" /' /var/lib/cpsvc/.ssh/authorized_keys
    s=$(st ssh-keys-audit); [ "$s" != fail ] && ok "ssh-keys-audit: $s with restrict,command=" || bad "ssh-keys-audit still fails with restrict,command="
    userdel -r cpsvc 2>/dev/null
else
    echo "  (no sshd here)"
fi

section "root's PATH"
mkdir -p /opt/cpbin && chmod 777 /opt/cpbin
cp /root/.profile $O/profile 2>/dev/null || : > $O/profile
echo 'export PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/opt/cpbin' >> /root/.profile
expect acct-root-path fail "(/opt/cpbin is world-writable)"
cp $O/profile /root/.profile; [ -s /root/.profile ] || rm -f /root/.profile; rmdir /opt/cpbin

section "password hashes, trust files, unique IDs"
useradd -M cpweak && usermod -p '$1$abcdefgh$abcdefghijklmnopqrstuv' cpweak
expect acct-password-hashes fail "(an MD5 hash)"
userdel cpweak
touch /root/.rhosts
expect acct-trust-files fail "(/root/.rhosts)"
rm -f /root/.rhosts
useradd -M -o -u 0 -g 0 cproot
expect acct-unique-ids fail "(a second UID 0)"
userdel -f cproot 2>/dev/null || sed -i '/^cproot:/d' /etc/passwd /etc/shadow
expect acct-unique-ids pass "(put back)"

section "a Docker socket everyone can use"
if [ ! -e /run/docker.sock ]; then
    python3 -c "import socket,os; s=socket.socket(socket.AF_UNIX); s.bind('/run/docker.sock'); os.chmod('/run/docker.sock', 0o666)"
    expect ctr-api-exposed fail "(/run/docker.sock mode 666)"
    chmod 660 /run/docker.sock
    expect ctr-api-exposed pass "(mode 660)"
    rm -f /run/docker.sock
fi

section "the emergency shell"
if [ -d /run/systemd/system ]; then
    mkdir -p /etc/systemd/system/emergency.service.d
    printf '[Service]\nEnvironment=SYSTEMD_SULOGIN_FORCE=1\n' > /etc/systemd/system/emergency.service.d/cpck.conf
    systemctl daemon-reload
    expect boot-rescue-auth fail "(SYSTEMD_SULOGIN_FORCE=1)"
    rm -rf /etc/systemd/system/emergency.service.d; systemctl daemon-reload
fi

section "kernel helpers (this machine's kernel only)"
if [ $in_ct = 0 ]; then
    # written directly: Debian's nocloud image has no sysctl (procps)
    old=$(cat /proc/sys/kernel/core_pattern)
    echo "|/tmp/cpcore %p" > /proc/sys/kernel/core_pattern
    expect kernel-usermode-helpers fail "(core_pattern pipes to /tmp)"
    echo "$old" > /proc/sys/kernel/core_pattern
    expect kernel-usermode-helpers pass "(put back)"
    s=$(st kernel-userns); echo "  (kernel-userns: $s; kernel-cpu-mitigations: $(st kernel-cpu-mitigations); boot-secure-boot: $(st boot-secure-boot))"
else
    expect kernel-usermode-helpers na "(a container: the host's kernel)"
fi

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
