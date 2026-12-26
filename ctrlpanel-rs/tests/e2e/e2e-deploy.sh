#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Deployment tests, as root in a test container: install.sh (install, reinstall, upgrade, a bad
# checksum, non-root, --user, --prefix, DESTDIR, --dry-run, --uninstall, --purge), then the .deb or
# the .rpm (install, files, a change recorded, remove keeps the history, purge or erase) and the
# completions as installed. The release is unpacked at /work/rel/ctrlpanel-rs, the previous
# release's binary with its SHA256SUMS at /work/rel-old/dist.
#   sh e2e-deploy.sh [deb|rpm|none]

# -u: an unset variable is an error. Not -e: a failed check must not end the run.
set -u
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }
# check DESCRIPTION COMMAND...: the command decides. Where a check needs captured output, it
# runs sh -c '... "$1" ...' _ "$out": the output arrives as $1 and is never parsed as code.
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
section() { echo; echo "== $1"; }

rel=/work/rel/ctrlpanel-rs
inst="sh $rel/packaging/install.sh"
pkg=${1:-none}
ver=$("$rel/dist/ctrlpanel-x86_64-linux-gnu" --version) || { echo "the release binary doesn't run here"; exit 1; }
echo "$(. /etc/os-release && echo "$PRETTY_NAME") (glibc $(ldd --version | awk 'NR == 1 { print $NF }')), $ver, package: $pkg"

# a user to try things as: setpriv, or coreutils chroot (AlmaLinux 10 and Fedora have no setpriv)
as_nobody() {
    if command -v setpriv >/dev/null; then setpriv --reuid=65534 --regid=65534 --clear-groups env HOME="$UHOME" "$@"
    else chroot --userspec=65534:65534 --groups=65534 / env HOME="$UHOME" "$@"
    fi
}
systemd_up() { command -v systemctl >/dev/null && [ -d /run/systemd/system ]; }
UHOME=/tmp/cp-user-home
rm -rf "$UHOME"; mkdir -p "$UHOME"; chown 65534:65534 "$UHOME"

section "install.sh"
out=$($inst --dry-run 2>&1)
check "--dry-run says what it would do" sh -c "echo \"\$1\" | grep -q 'would install /usr/local/bin/ctrlpanel'" _ "$out"
check "--dry-run installs nothing" test ! -e /usr/local/bin/ctrlpanel

out=$($inst 2>&1); rc=$?
check "installs (exit 0)" test "$rc" = 0
check "checks SHA256SUMS" sh -c "echo \"\$1\" | grep -q 'checked ctrlpanel-x86_64-linux-gnu against SHA256SUMS'" _ "$out"
check "binary in /usr/local/bin, root 0755" sh -c 'test "$(stat -c %a:%U /usr/local/bin/ctrlpanel)" = 755:root'
check "it runs: $ver" sh -c "test \"\$(/usr/local/bin/ctrlpanel --version)\" = '$ver'"
check "man page" test -s /usr/local/share/man/man1/ctrlpanel.1
check "man page matches the binary" sh -c 'test "$(/usr/local/bin/ctrlpanel manpage | sha256sum)" = "$(sha256sum < /usr/local/share/man/man1/ctrlpanel.1)"'
check "bash completion" test -s /usr/local/share/bash-completion/completions/ctrlpanel
if command -v zsh >/dev/null; then check "zsh completion on fpath" sh -c 'f=$(grep _ctrlpanel /usr/local/share/ctrlpanel/installed-files); test -s "$f" && zsh -fc "print -l \$fpath" | grep -qx "$(dirname "$f")"'; else echo "  -     no zsh here: no zsh completion, as intended"; check "no zsh file installed without zsh" sh -c '! grep -q _ctrlpanel /usr/local/share/ctrlpanel/installed-files'; fi
if command -v fish >/dev/null; then check "fish completion" test -s /etc/fish/completions/ctrlpanel.fish; else check "no fish file installed without fish" test ! -e /etc/fish/completions/ctrlpanel.fish; fi
check "the list of installed files" test -s /usr/local/share/ctrlpanel/installed-files
check "state directory /var/lib/ctrlpanel, 0700" sh -c 'test "$(stat -c %a /var/lib/ctrlpanel)" = 700'
# Call the completion function the way bash does, with COMP_LINE, COMP_WORDS and COMP_CWORD
# set as for "ctrlpanel st<Tab>", and look at COMPREPLY.
check "bash completion loads and completes" bash -c '. /usr/local/share/bash-completion/completions/ctrlpanel; COMP_LINE="ctrlpanel st"; COMP_POINT=${#COMP_LINE}; COMP_WORDS=(ctrlpanel st); COMP_CWORD=1; _ctrlpanel; test "${COMPREPLY[*]}" = startup'
if systemd_up; then check "and offers unit names" bash -c '. /usr/local/share/bash-completion/completions/ctrlpanel; COMP_LINE="ctrlpanel startup disable systemd-jou"; COMP_POINT=${#COMP_LINE}; COMP_WORDS=(ctrlpanel startup disable systemd-jou); COMP_CWORD=3; _ctrlpanel; echo "${COMPREPLY[*]}" | grep -q systemd-journald'; fi
check "and check ids for fix" bash -c '. /usr/local/share/bash-completion/completions/ctrlpanel; COMP_LINE="ctrlpanel fix ssh-root"; COMP_POINT=${#COMP_LINE}; COMP_WORDS=(ctrlpanel fix ssh-root); COMP_CWORD=2; _ctrlpanel; test "${COMPREPLY[*]}" = ssh-root-login'
if command -v zsh >/dev/null; then
    check "zsh: compinit maps ctrlpanel to _ctrlpanel" sh -c 'test "$(zsh -fc "autoload -U compinit; compinit -u -D; print \$_comps[ctrlpanel]")" = _ctrlpanel'
fi
if command -v fish >/dev/null; then
    check "fish: completes ctrlpanel st to startup" sh -c 'fish -c "complete -C \"ctrlpanel st\"" | grep -q "^startup"'
    check "fish: completes check ids for fix" sh -c 'fish -c "complete -C \"ctrlpanel fix ssh-root\"" | grep -q "^ssh-root-login"'
fi
# A fake zsh that prints a chosen $fpath, to see which site-functions folder install.sh picks.
mkdir -p /tmp/fakezsh
printf '#!/bin/sh\nprintf "%%s\\n" /gnu/store/x-zsh/share/zsh/site-functions /gnu/store/x-zsh/share/zsh/5.9/functions\n' > /tmp/fakezsh/zsh
chmod 755 /tmp/fakezsh/zsh
check "a zsh built without /usr/local/share/zsh/site-functions gets its own site-functions" sh -c "PATH=/tmp/fakezsh:\$PATH $inst --dry-run | grep -qx 'would install /gnu/store/x-zsh/share/zsh/site-functions/_ctrlpanel'"
printf '#!/bin/sh\nprintf "%%s\\n" /usr/local/share/zsh/site-functions /usr/share/zsh/site-functions /usr/share/zsh/5.9/functions\n' > /tmp/fakezsh/zsh
check "a zsh with it (as RPM distributions build it) gets /usr/local/share/zsh/site-functions" sh -c "PATH=/tmp/fakezsh:\$PATH $inst --dry-run | grep -qx 'would install /usr/local/share/zsh/site-functions/_ctrlpanel'"
rm -rf /tmp/fakezsh

out=$($inst 2>&1)
check "a second run says reinstalled" sh -c "echo \"\$1\" | grep -q 'reinstalled /usr/local/bin/ctrlpanel'" _ "$out"

out=$($inst --no-man 2>&1)
check "--no-man on a reinstall removes the man page the first run installed" sh -c "test ! -e /usr/local/share/man/man1/ctrlpanel.1 && ! grep -q ctrlpanel.1 /usr/local/share/ctrlpanel/installed-files && echo \"\$1\" | grep -q 'removed /usr/local/share/man/man1/ctrlpanel.1'" _ "$out"
$inst >/dev/null 2>&1
check "and a plain run puts it back" test -s /usr/local/share/man/man1/ctrlpanel.1

if [ -x /work/rel-old/dist/ctrlpanel-x86_64-linux-gnu ]; then
    oldbin=/work/rel-old/dist/ctrlpanel-x86_64-linux-gnu
    old=$($oldbin --version | awk '{ print $2 }')
    out=$($inst --bin $oldbin 2>&1)
    check "an older release ($old) installs and says downgraded" sh -c "/usr/local/bin/ctrlpanel --version | grep -q '$old' && echo \"\$1\" | grep -q 'downgraded /usr/local/bin/ctrlpanel: $ver -> ctrlpanel $old'" _ "$out"
    if $oldbin manpage >/dev/null 2>&1; then
        check "with the man page it prints itself (0.4.2 and later)" grep -q "ctrlpanel $old" /usr/local/share/man/man1/ctrlpanel.1
    else
        check "without the newer man page and completions, which describe another version" sh -c "test ! -e /usr/local/share/man/man1/ctrlpanel.1 && test ! -e /usr/local/share/bash-completion/completions/ctrlpanel && test \"\$(cat /usr/local/share/ctrlpanel/installed-files)\" = /usr/local/bin/ctrlpanel && echo \"\$1\" | grep -q \"doesn't print its man page\"" _ "$out"
    fi
    out=$($inst 2>&1)
    check "then the new one says upgraded $old -> ${ver#ctrlpanel }" sh -c "echo \"\$1\" | grep -q 'upgraded /usr/local/bin/ctrlpanel: ctrlpanel $old -> $ver'" _ "$out"
    check "and brings back its own man page and completions" sh -c "grep -q '$ver' /usr/local/share/man/man1/ctrlpanel.1 && test -s /usr/local/share/bash-completion/completions/ctrlpanel"
fi

$inst --uninstall >/dev/null 2>&1
# head exits after one line, so install.sh dies of SIGPIPE part way: its list must still name
# what it put down.
$inst 2>/dev/null | head -n 1 >/dev/null
check "an install cut short (its output pipe closed) lists what it put down" sh -c 'test -s /usr/local/share/ctrlpanel/installed-files && grep -qx /usr/local/bin/ctrlpanel /usr/local/share/ctrlpanel/installed-files'
$inst --uninstall >/dev/null 2>&1
check "so --uninstall still removes all of it" sh -c 'test ! -e /usr/local/bin/ctrlpanel && test ! -e /usr/local/share/man/man1/ctrlpanel.1 && test ! -e /usr/local/share/ctrlpanel'
check "and no temporary directory is left" sh -c '! ls -d /tmp/ctrlpanel-install.* >/dev/null 2>&1'
$inst >/dev/null 2>&1

# a file copied to a /tmp mounted noexec, as many hardened servers have it: not executable there,
# and no copy of it under /tmp runs either
if mount -t tmpfs -o noexec,nosuid,nodev,mode=1777 tmpfs /tmp 2>/dev/null; then
    $inst --uninstall >/dev/null 2>&1
    cp "$rel/dist/ctrlpanel-x86_64-linux-gnu" "$rel/packaging/install.sh" /tmp/
    for m in 644 755; do
        chmod $m /tmp/ctrlpanel-x86_64-linux-gnu
        out=$(sh /tmp/install.sh --bin /tmp/ctrlpanel-x86_64-linux-gnu 2>&1)
        check "/tmp mounted noexec, the binary there with mode $m: it installs" sh -c "test \"\$(/usr/local/bin/ctrlpanel --version)\" = '$ver'"
        sh /tmp/install.sh --uninstall >/dev/null 2>&1
    done
    umount /tmp
    check "and leaves no temporary directory in the home folder or /var/tmp" sh -c '! ls -d "$HOME"/.ctrlpanel-install.* /var/tmp/.ctrlpanel-install.* 2>/dev/null | grep -q .'
    $inst >/dev/null 2>&1
else
    echo "  -     /tmp mounted noexec: not tried, this container can't mount"
fi

# a full disk under the prefix
mkdir -p /opt/small
if mount -t tmpfs -o size=8m tmpfs /opt/small 2>/dev/null; then
    out=$($inst --prefix /opt/small 2>&1); rc=$?
    check "a disk that is full: it fails" test "$rc" != 0
    check "and leaves no half file there" sh -c '! find /opt/small -type f -name "*ctrlpanel-install*" | grep -q .'
    umount /opt/small
fi
rmdir /opt/small
(umask 077; $inst --prefix /opt/tight >/dev/null 2>&1)
check "with a umask of 077 the files are there for everybody" as_nobody test -r /opt/tight/share/man/man1/ctrlpanel.1
$inst --prefix /opt/tight --uninstall >/dev/null 2>&1

rm -rf /tmp/badrel; mkdir -p /tmp/badrel; cp "$rel/dist/ctrlpanel-x86_64-linux-gnu" "$rel/dist/SHA256SUMS" /tmp/badrel/
# one byte added: the binary no longer matches its SHA256SUMS line
printf 'x' >> /tmp/badrel/ctrlpanel-x86_64-linux-gnu
out=$($inst --bin /tmp/badrel/ctrlpanel-x86_64-linux-gnu 2>&1); rc=$?
check "a binary that doesn't match SHA256SUMS is refused (exit 1)" test "$rc" = 1
check "and says so" sh -c "echo \"\$1\" | grep -q \"doesn't match SHA256SUMS\"" _ "$out"
check "and the installed one stays" sh -c "test \"\$(/usr/local/bin/ctrlpanel --version)\" = '$ver'"

out=$(as_nobody sh "$rel/packaging/install.sh" 2>&1); rc=$?
check "non-root system install is refused (exit 1)" test "$rc" = 1
check "with a pointer to sudo or --user" sh -c "echo \"\$1\" | grep -q 'needs root'" _ "$out"

out=$(as_nobody sh "$rel/packaging/install.sh" --user 2>&1); rc=$?
check "--user installs as nobody (exit 0)" test "$rc" = 0
check "into ~/.local/bin, owned by the user" sh -c "test \"\$(stat -c %u $UHOME/.local/bin/ctrlpanel)\" = 65534"
check "with completions under ~/.local/share and ~/.config" sh -c "test -s $UHOME/.local/share/bash-completion/completions/ctrlpanel && test -s $UHOME/.local/share/zsh/site-functions/_ctrlpanel && test -s $UHOME/.config/fish/completions/ctrlpanel.fish"
check "and it runs, read-only" sh -c "$UHOME/.local/bin/ctrlpanel checks | grep -q ssh-root-login"
out=$(as_nobody sh "$rel/packaging/install.sh" --user --uninstall 2>&1)
check "--user --uninstall removes it all" sh -c "test ! -e $UHOME/.local/bin/ctrlpanel && test ! -e $UHOME/.config/fish/completions/ctrlpanel.fish && test ! -e $UHOME/.local/share/ctrlpanel/installed-files"

$inst --prefix /opt/cp >/dev/null 2>&1
check "--prefix /opt/cp" sh -c 'test -x /opt/cp/bin/ctrlpanel && test -s /opt/cp/share/man/man1/ctrlpanel.1'
$inst --prefix /opt/cp --uninstall >/dev/null 2>&1
check "and its --uninstall" test ! -e /opt/cp/bin/ctrlpanel

rm -rf /tmp/stage
DESTDIR=/tmp/stage $inst --prefix /usr >/dev/null 2>&1
check "DESTDIR stages under it" sh -c 'test -x /tmp/stage/usr/bin/ctrlpanel && test -s /tmp/stage/usr/share/man/man1/ctrlpanel.1 && test -s /tmp/stage/usr/share/fish/vendor_completions.d/ctrlpanel.fish'
check "and leaves /usr alone" test ! -e /usr/bin/ctrlpanel

touch /tmp/decoy-file
# a tampered list: --uninstall removes only names ctrlpanel installs, never this
echo /tmp/decoy-file >> /usr/local/share/ctrlpanel/installed-files
touch /var/lib/ctrlpanel/marker
out=$($inst --uninstall 2>&1)
check "a path in the list that isn't a ctrlpanel file is left alone" sh -c "test -e /tmp/decoy-file && echo \"\$1\" | grep -q 'skipped /tmp/decoy-file'" _ "$out"
rm -f /tmp/decoy-file
check "--uninstall removes every listed file" sh -c 'test ! -e /usr/local/bin/ctrlpanel && test ! -e /usr/local/share/man/man1/ctrlpanel.1 && test ! -e /usr/local/share/bash-completion/completions/ctrlpanel && test ! -e /usr/local/share/ctrlpanel'
check "and keeps /var/lib/ctrlpanel" test -e /var/lib/ctrlpanel/marker
out=$($inst --uninstall 2>&1)
check "a second --uninstall says it isn't installed" sh -c "echo \"\$1\" | grep -q \"isn't installed\"" _ "$out"
# stdin isn't a terminal, so there is no one to ask: without --yes it must refuse
out=$($inst --purge < /dev/null 2>&1); rc=$?
check "--purge without --yes and no terminal refuses" sh -c "test $rc = 1 && test -e /var/lib/ctrlpanel/marker"
out=$($inst --purge --yes 2>&1)
check "--purge --yes deletes /var/lib/ctrlpanel" test ! -e /var/lib/ctrlpanel

case $pkg in
deb)
    section ".deb"
    deb=$(ls "$rel"/dist/ctrlpanel_*_amd64.deb)
    check "dpkg -i" dpkg -i "$deb"
    check "status: installed" sh -c "dpkg-query -W -f='\${Status}' ctrlpanel | grep -q 'install ok installed'"
    check "/usr/bin/ctrlpanel runs" sh -c "test \"\$(/usr/bin/ctrlpanel --version)\" = '$ver'"
    check "man page (gzip -9n)" sh -c 'gzip -t /usr/share/man/man1/ctrlpanel.1.gz'
    check "bash, zsh (vendor-completions) and fish completions" sh -c 'test -s /usr/share/bash-completion/completions/ctrlpanel && test -s /usr/share/zsh/vendor-completions/_ctrlpanel && test -s /usr/share/fish/vendor_completions.d/ctrlpanel.fish'
    check "copyright, changelog, third-party licenses" sh -c 'test -s /usr/share/doc/ctrlpanel/copyright && test -s /usr/share/doc/ctrlpanel/changelog.Debian.gz && test -s /usr/share/doc/ctrlpanel/THIRD-PARTY-LICENSES.txt.gz'
    check "/var/lib/ctrlpanel, 0700" sh -c 'test "$(stat -c %a /var/lib/ctrlpanel)" = 700'
    # dpkg --verify compares the files with the package's md5sums
    check "dpkg --verify finds nothing changed" sh -c 'test -z "$(dpkg --verify ctrlpanel)"'
    if command -v zsh >/dev/null; then check "zsh: vendor-completions is on \$fpath and compinit finds _ctrlpanel" sh -c 'zsh -fc "print -l \$fpath" | grep -qx /usr/share/zsh/vendor-completions && test "$(zsh -fc "autoload -U compinit; compinit -u -D; print \$_comps[ctrlpanel]")" = _ctrlpanel'; fi
    if command -v fish >/dev/null; then check "fish: the vendor completion loads" sh -c 'fish -c "complete -C \"ctrlpanel st\"" | grep -q "^startup"'; fi
    if systemd_up; then
        printf '[Unit]\nDescription=deploy test\n[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/cpdeploy.service
        systemctl daemon-reload
        check "a change through the package's binary is recorded" sh -c '/usr/bin/ctrlpanel startup enable cpdeploy.service --yes && /usr/bin/ctrlpanel history | grep -q cpdeploy'
        check "dpkg -r removes the program" sh -c 'dpkg -r ctrlpanel && test ! -e /usr/bin/ctrlpanel'
        check "and keeps the history" sh -c 'ls /var/lib/ctrlpanel/changes | grep -q .'
        check "dpkg -P deletes it" sh -c 'dpkg -P ctrlpanel && test ! -e /var/lib/ctrlpanel'
        systemctl disable cpdeploy.service >/dev/null 2>&1; rm -f /etc/systemd/system/cpdeploy.service; systemctl daemon-reload
    else
        mkdir -p /var/lib/ctrlpanel/changes/x; touch /var/lib/ctrlpanel/changes/x/manifest.json
        check "dpkg -r removes the program" sh -c 'dpkg -r ctrlpanel && test ! -e /usr/bin/ctrlpanel'
        check "and keeps the history" test -e /var/lib/ctrlpanel/changes/x/manifest.json
        check "dpkg -P deletes it" sh -c 'dpkg -P ctrlpanel && test ! -e /var/lib/ctrlpanel'
    fi
    ;;
rpm)
    section ".rpm"
    rpmf=$(ls "$rel"/dist/ctrlpanel-*.x86_64.rpm)
    rpmv=$(rpm --version | awk '{ print $NF }')
    # RPM 6 refuses packages without a verified signature where that is enforced (Fedora 45)
    if out=$(rpm -i "$rpmf" 2>&1); then
        ok "rpm -i (RPM $rpmv installs an unsigned package)"
    else
        check "RPM $rpmv refuses the unsigned package with rpm -i (signatures enforced)" sh -c "echo \"\$1\" | grep -q 'no signature'" _ "$out"
        if command -v dnf >/dev/null; then
            check "dnf install ./file installs it (a local file skips the OpenPGP check)" sh -c "dnf -y install --disablerepo='*' '$rpmf' 2>&1 | grep -q 'skipped OpenPGP checks'"
        else
            check "rpm -i --nosignature installs it" rpm -i --nosignature "$rpmf"
        fi
    fi
    rpm_add() { rpm -i "$1" 2>/dev/null || rpm -i --nosignature "$1"; }
    check "rpm -q" rpm -q ctrlpanel
    check "/usr/bin/ctrlpanel runs" sh -c "test \"\$(/usr/bin/ctrlpanel --version)\" = '$ver'"
    check "completions and license files" sh -c 'test -s /usr/share/bash-completion/completions/ctrlpanel && test -s /usr/share/zsh/site-functions/_ctrlpanel && test -s /usr/share/fish/vendor_completions.d/ctrlpanel.fish && test -s "$(rpm -qL ctrlpanel | grep THIRD-PARTY)"'
    if grep -qs '^tsflags=.*nodocs' /etc/dnf/dnf.conf; then
        check "no man page: this image's dnf skips docs (tsflags=nodocs), and the binary still prints it" sh -c 'test ! -e /usr/share/man/man1/ctrlpanel.1.gz && /usr/bin/ctrlpanel manpage | grep -q "^.TH CTRLPANEL 1"'
    else
        check "man page" test -s /usr/share/man/man1/ctrlpanel.1.gz
    fi
    check "/var/lib/ctrlpanel, 0700" sh -c 'test "$(stat -c %a /var/lib/ctrlpanel)" = 700'
    check "rpm -V finds nothing changed" rpm -V ctrlpanel
    if systemd_up; then
        printf '[Unit]\nDescription=deploy test\n[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/cpdeploy.service
        systemctl daemon-reload
        check "a change through the package's binary is recorded" sh -c '/usr/bin/ctrlpanel startup enable cpdeploy.service --yes && /usr/bin/ctrlpanel history | grep -q cpdeploy'
        systemctl disable cpdeploy.service >/dev/null 2>&1; rm -f /etc/systemd/system/cpdeploy.service; systemctl daemon-reload
    else
        mkdir -p /var/lib/ctrlpanel/changes/x; touch /var/lib/ctrlpanel/changes/x/manifest.json
    fi
    out=$(rpm -e ctrlpanel 2>&1); rc=$?
    check "rpm -e removes the program" sh -c "test $rc = 0 && test ! -e /usr/bin/ctrlpanel"
    check "and keeps the history" sh -c 'ls /var/lib/ctrlpanel/changes | grep -q .'
    echo "        (rpm -e said: ${out:-nothing})"
    rm -rf /var/lib/ctrlpanel
    rpm_add "$rpmf" >/dev/null 2>&1
    check "with an empty history, rpm -e takes the directory too" sh -c 'rpm -e ctrlpanel && test ! -e /var/lib/ctrlpanel'

    if [ -d /work/signed ]; then
        section "signed .rpm (a throwaway test key)"
        key=/work/signed/RPM-GPG-KEY-ctrlpanel-test
        srpm=$(ls /work/signed/ctrlpanel-*.x86_64.rpm)
        check "rpmkeys --import the publisher's key" rpmkeys --import "$key"
        check "rpm -K: digests and signature OK" sh -c "rpm -K '$srpm' | grep -q 'signatures OK'"
        check "plain rpm -i installs the signed package" rpm -i "$srpm"
        check "rpm -e" rpm -e ctrlpanel
        rm -rf /var/lib/ctrlpanel
        # forget the test key: rpmkeys --delete (RPM 6), else erase its gpg-pubkey entry (RPM 4)
        id=$(rpm -q gpg-pubkey --qf '%{VERSION}-%{RELEASE} %{SUMMARY}\n' 2>/dev/null | awk '/ctrlpanel test signing/ { print $1; exit }')
        if [ -n "$id" ]; then rpm -e "gpg-pubkey-$id" >/dev/null 2>&1 || true; fi
        fpr=$(rpmkeys --list 2>/dev/null | awk '/ctrlpanel test signing/ { print $1; exit }')
        if [ -n "$fpr" ]; then rpmkeys --delete "$fpr" >/dev/null 2>&1 || true; fi
        check "the test key is gone again" sh -c '! rpm -q gpg-pubkey --qf "%{SUMMARY}\n" 2>/dev/null | grep -q "ctrlpanel test signing" && ! rpmkeys --list 2>/dev/null | grep -q "ctrlpanel test signing"'
    fi
    ;;
esac

rm -rf "$UHOME" /tmp/badrel /tmp/stage /opt/cp
echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
