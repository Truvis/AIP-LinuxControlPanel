#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# The RHEL family's own tools through ctrlpanel, as root in a booted container with network
# access to the mirrors: the system-wide crypto policy (update-crypto-policies, installed by the
# fix where a minimal image leaves it out); auditd, not applicable in a container (the kernel's
# audit isn't namespaced); and grubby on a synthetic Boot Loader Specification layout (kernel
# parameters with byte-exact rollbacks, the default entry), where grub2-mkconfig can't probe the
# overlay root, so a menu timeout change must fail and leave /etc/default/grub as it was.
#   sh e2e-rhel-checks.sh [path to ctrlpanel]

set -u
CP=${1:-/work/ctrlpanel}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }
status() { "$CP" audit --json 2>/dev/null | python3 -c "import json,sys; print(next(c['status'] for c in json.load(sys.stdin)['checks'] if c['id']=='$1'))"; }

section "setup ($(. /etc/os-release; echo "$PRETTY_NAME"))"
update-crypto-policies --set DEFAULT >/dev/null 2>&1
dnf -y -q remove audit >/dev/null 2>&1
# minimal images (Fedora's) leave the tool out: the fix installs it, so start from there too
command -v update-crypto-policies >/dev/null || NOTOOL=1

section "crypto policy"
if [ "${NOTOOL:-0}" = 1 ]; then
    s=$(status upd-crypto-policy)
    check "without update-crypto-policies the check reads the state file ($s)" [ "$s" = pass ]
    # LEGACY, then the tool taken away again: the fix has to install it first
    dnf -y -q install crypto-policies-scripts >/dev/null 2>&1
    update-crypto-policies --set LEGACY >/dev/null 2>&1
    dnf -y -q remove crypto-policies-scripts >/dev/null 2>&1
    s=$(status upd-crypto-policy)
    check "LEGACY without the tool fails too ($s)" [ "$s" = fail ]
    "$CP" fix upd-crypto-policy --yes >/tmp/c0 2>&1
    check "its fix installs update-crypto-policies, then sets DEFAULT" sh -c "rpm -q crypto-policies-scripts && [ \"\$(update-crypto-policies --show)\" = DEFAULT ]"
    "$CP" rollback latest --yes >/dev/null 2>&1
    # on RHEL 8 the protected systemd-udev needs the tool, so dnf wouldn't remove it above: the
    # fix found it installed, and the rollback rightly leaves it
    if [ "$(rpm -E %rhel)" = 8 ]; then
        check "rollback: LEGACY again (the tool stays: systemd-udev needs it)" grep -qx LEGACY /etc/crypto-policies/state/current
    else
        check "rollback: LEGACY again, and the tool removed again" sh -c "! rpm -q crypto-policies-scripts && grep -qx LEGACY /etc/crypto-policies/state/current"
    fi
    dnf -y -q install crypto-policies-scripts >/dev/null 2>&1
fi
update-crypto-policies --set LEGACY >/dev/null 2>&1
legacy_ssh=$(cksum < /etc/crypto-policies/back-ends/openssh.config)
s=$(status upd-crypto-policy)
check "LEGACY: upd-crypto-policy fails ($s)" [ "$s" = fail ]
"$CP" fix upd-crypto-policy --yes >/tmp/c1 2>&1
check "its fix sets DEFAULT" sh -c "[ \"\$(update-crypto-policies --show)\" = DEFAULT ]"
s=$(status upd-crypto-policy)
check "then it passes ($s)" [ "$s" = pass ]
# the back ends are regenerated: RHEL 9's DEFAULT drops SHA-1 signatures (ssh-rsa); RHEL 8's
# DEFAULT still names ssh-rsa, so there the file only has to differ from LEGACY's
check "the policy files follow (OpenSSH's back end is no longer LEGACY's)" sh -c "[ \"\$(cksum < /etc/crypto-policies/back-ends/openssh.config)\" != '$legacy_ssh' ]"
if [ "$(rpm -E %rhel)" != 8 ]; then
    check "  and names no SHA-1 signatures" sh -c "! grep -qi 'ssh-rsa,' /etc/crypto-policies/back-ends/openssh.config"
fi
"$CP" rollback latest --yes >/tmp/c2 2>&1
check "rollback: LEGACY again" sh -c "[ \"\$(update-crypto-policies --show)\" = LEGACY ]"
update-crypto-policies --set DEFAULT >/dev/null 2>&1

section "auditd"
s=$(status log-auditd)
if [ -f /run/.containerenv ] || [ -f /.dockerenv ] || grep -qa container= /proc/1/environ 2>/dev/null; then
    # audit isn't namespaced: in a container the check is not applicable, and says why
    check "in a container log-auditd is not applicable ($s), the kernel's audit being the host's" [ "$s" = na ]
fi
"$CP" fix log-auditd --yes >/tmp/c3 2>&1; rc=$?
if [ "$s" = na ]; then
    check "and its fix isn't offered: nothing to do, nothing installed" sh -c "grep -q 'nothing to fix' /tmp/c3 && ! rpm -q audit"
else
    check "its fix installs, enables and starts auditd" sh -c "[ $rc = 0 ] && rpm -q audit && systemctl is-enabled -q auditd && systemctl is-active -q auditd"
    s=$(status log-auditd)
    check "then it passes ($s)" [ "$s" = pass ]
fi

section "kernel parameters and the default entry (grubby)"
dnf -y -q install grubby grub2-tools-minimal >/dev/null 2>&1
mid=$(cat /etc/machine-id); E=/boot/loader/entries
rm -rf $E /etc/kernel/cmdline /boot/grub2/grubenv; mkdir -p $E /boot/grub2 /tmp/bls
for k in 5.14.0-998.el9.x86_64 5.14.0-999.el9.x86_64; do
    touch /boot/vmlinuz-$k /boot/initramfs-$k.img
    printf '%s\n' "title Test ($k)" "version $k" "linux /vmlinuz-$k" "initrd /initramfs-$k.img" \
        "options root=/dev/sda1 ro crashkernel=1G-4G:192M console=tty0 console=ttyS0,115200 rhgb quiet" \
        "grub_users \$grub_users" "grub_arg --unrestricted" "grub_class kernel" > $E/$mid-$k.conf
done
cat > /etc/default/grub <<'EOF2'
GRUB_TIMEOUT=5
GRUB_DEFAULT=saved
GRUB_DISABLE_SUBMENU=true
GRUB_CMDLINE_LINUX="crashkernel=1G-4G:192M console=tty0 console=ttyS0,115200 rhgb quiet"
GRUB_ENABLE_BLSCFG=true
EOF2
grub2-editenv /boot/grub2/grubenv create
echo "# stand-in: grub2-mkconfig can't probe an overlay root" > /boot/grub2/grub.cfg
cp -p $E/*.conf /etc/default/grub /tmp/bls/
# byte for byte (minimal images have no cmp: diffutils isn't there)
samefile() { [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }
same() { for f in $E/*.conf; do samefile "$f" /tmp/bls/"${f##*/}" || return 1; done; samefile /etc/default/grub /tmp/bls/grub; }
args() { grubby --info=ALL 2>/dev/null | grep '^args=' | sort -u | tr -d '"' | sed 's/^args=//'; }
args_are() { [ "$(args)" = "$1" ]; }
has() { args | grep -q -- "$1"; }
tokens() { tr ' ' '\n' | sort; }
same_set() { [ "$(args | tokens)" = "$(echo "$ORIG" | tokens)" ]; }
D998=$E/$mid-5.14.0-998.el9.x86_64.conf
ORIG="ro crashkernel=1G-4G:192M console=tty0 console=ttyS0,115200 rhgb quiet"

"$CP" startup entries >/tmp/g0 2>&1
check "both kernels are listed, the newest the default" sh -c "grep -q 'Test (5.14.0-999.el9.x86_64)  (default)' /tmp/g0 && grep -q 'Test (5.14.0-998.el9.x86_64)' /tmp/g0"
"$CP" startup param remove console=tty0 --yes >/tmp/g1 2>&1
check "removing console=tty0 takes it out of every entry, console=ttyS0 stays" args_are "ro crashkernel=1G-4G:192M console=ttyS0,115200 rhgb quiet"
check "and out of the line new kernels get" sh -c "! grep -q console=tty0 /etc/kernel/cmdline && ! grep -q console=tty0 /etc/default/grub"
"$CP" rollback latest --yes >/tmp/g2 2>&1
check "rollback: every entry and /etc/default/grub byte for byte as before" same
check "and /etc/kernel/cmdline, which grubby created, is gone again" [ ! -e /etc/kernel/cmdline ]
"$CP" startup param add crashkernel=2G-64G:256M --yes >/tmp/g3 2>&1
check "a new crashkernel= value replaces the old one" sh -c "grubby --info=ALL | grep -q 'crashkernel=2G-64G:256M' && ! grubby --info=ALL | grep -q 'crashkernel=1G'"
"$CP" rollback latest --yes >/dev/null 2>&1
check "rollback: exact again" same
"$CP" startup param add console=ttyS1 --yes >/dev/null 2>&1
check "adding a console keeps the others, the new one last" has "console=tty0 console=ttyS0,115200 console=ttyS1"
"$CP" rollback latest --yes >/dev/null 2>&1
check "rollback: exact again" same
# out of order: the first change's files have changed since, so its own (token) undo stands
"$CP" startup param remove console=tty0 --yes >/dev/null 2>&1; A=$(ls -t /var/lib/ctrlpanel/changes | head -1)
"$CP" startup param add nosmt --yes >/dev/null 2>&1
"$CP" rollback "$A" --yes >/tmp/g4 2>&1
check "rolling back an earlier change out of order keeps the later one (nosmt stays)" has nosmt
check "and puts console=tty0 back before console=ttyS0, the last console= being /dev/console" has "console=tty0 console=ttyS0,115200"
"$CP" rollback latest --yes >/dev/null 2>&1
check "rolling back the later one too: the same parameters as at the start, in every entry" same_set
check "with the consoles still in order" has "console=tty0 console=ttyS0,115200"
cp -p /tmp/bls/*.conf $E/; cp -p /tmp/bls/grub /etc/default/grub; rm -f /etc/kernel/cmdline
"$CP" startup param add audit=1 --yes >/dev/null 2>&1
rm -f "$D998"   # its kernel uninstalled before the rollback
"$CP" rollback latest --yes >/tmp/g5 2>&1
check "an entry removed after the change isn't brought back by its rollback" [ ! -e "$D998" ]
check "and the remaining entry is exact" samefile $E/$mid-5.14.0-999.el9.x86_64.conf /tmp/bls/$mid-5.14.0-999.el9.x86_64.conf
cp -p /tmp/bls/${D998##*/} "$D998"
"$CP" startup default 2 --yes >/tmp/g6 2>&1; rc=$?
# grubby --set-default writes grubenv through grub2-editenv, which on Fedora 44 refuses a file on
# overlayfs ("failed to get canonical path of `overlay'") while grubby still exits 0: there the
# panel reads the default back, finds it unchanged and rolls back (grub2-editenv's own default
# file, "-", is what fails; a file elsewhere in /tmp doesn't)
if ! grub2-editenv - list 2>&1 | grep -q "canonical path"; then
    check "startup default 2 boots the older kernel by default" sh -c "[ \"\$(grubby --default-kernel)\" = /vmlinuz-5.14.0-998.el9.x86_64 ]"
    "$CP" rollback latest --yes >/dev/null 2>&1
    check "rollback: the newest again" sh -c "[ \"\$(grubby --default-kernel)\" = /vmlinuz-5.14.0-999.el9.x86_64 ]"
else
    check "startup default 2: grub2-editenv can't write here, so it fails and says why" sh -c "[ $rc = 1 ] && grep -q 'grubby --default-kernel reports' /tmp/g6"
    check "  and the default is the newest still" sh -c "[ \"\$(grubby --default-kernel)\" = /vmlinuz-5.14.0-999.el9.x86_64 ]"
fi
"$CP" startup timeout 2 --yes >/tmp/g7 2>&1; rc=$?
check "a menu timeout change fails here (grub2-mkconfig can't probe the overlay root) and says why" sh -c "[ $rc != 0 ] && grep -q 'grub2-mkconfig' /tmp/g7 && grep -q 'rolled back' /tmp/g7"
check "and /etc/default/grub is as it was" samefile /etc/default/grub /tmp/bls/grub

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
