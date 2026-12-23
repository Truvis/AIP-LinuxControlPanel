#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Build ctrlpanel_VERSION-REL_amd64.deb from the release binary, with dpkg-deb only.
#
#   sh packaging/deb/build-deb.sh [BINARY] [OUTDIR]
#
# BINARY defaults to dist/ctrlpanel-x86_64-linux-gnu, OUTDIR to dist. Set MAINTAINER to the
# packager ("Name <mail>"); the default is a placeholder. PKG_RELEASE (default 1) is the package's
# own revision, raised to publish the same version packaged again.
# Installs /usr/bin/ctrlpanel, the man page, the bash, zsh and fish completions and the docs.
# Removing the package keeps /var/lib/ctrlpanel (the change history); purging deletes it.

# -e: stop at the first failure; -u: unset variables are errors.
set -eu

top=$(cd "$(dirname "$0")/../.." && pwd)
bin=${1:-$top/dist/ctrlpanel-x86_64-linux-gnu}
out=${2:-$top/dist}
# .invalid is a reserved top-level domain (RFC 2606): the placeholder can't reach anyone.
maintainer=${MAINTAINER:-ctrlpanel packagers <packagers@ctrlpanel.invalid>}
# the package's revision (Debian's -N after the version)
rel=${PKG_RELEASE:-1}
command -v dpkg-deb >/dev/null || { echo "build-deb: needs dpkg-deb" >&2; exit 1; }

# The version comes from the binary itself, so the package can't claim another one.
version=$("$bin" --version | awk '{ print $2 }')
[ -n "$version" ] || { echo "build-deb: can't read the version of $bin" >&2; exit 1; }
# The package tree is built in a temporary directory, removed however the script ends.
work=$(mktemp -d "${TMPDIR:-/tmp}/ctrlpanel-deb.XXXXXX")
trap 'rm -rf "$work"' EXIT
root=$work/root

# Files: the installer stages them for prefix /usr (Debian's paths for the completions).
DESTDIR=$root sh "$top/packaging/install.sh" --bin "$bin" --prefix /usr >/dev/null
rm -rf "$root/usr/share/ctrlpanel"   # dpkg keeps its own list
# Debian's zsh reads packaged completions from vendor-completions; site-functions is for the
# administrator's own.
if [ -f "$root/usr/share/zsh/site-functions/_ctrlpanel" ]; then
    mkdir -p "$root/usr/share/zsh/vendor-completions"
    mv "$root/usr/share/zsh/site-functions/_ctrlpanel" "$root/usr/share/zsh/vendor-completions/"
    rmdir "$root/usr/share/zsh/site-functions"
fi
# Debian policy wants man pages and docs compressed with gzip -9n (-n: no name or time in the
# header, so the bytes don't depend on when it was built).
gzip -9n "$root/usr/share/man/man1/ctrlpanel.1"

doc=$root/usr/share/doc/ctrlpanel
mkdir -p "$doc"
gzip -9nc "$top/README.md" > "$doc/README.md.gz"
if [ -f "$top/dist/THIRD-PARTY-LICENSES.txt" ]; then gzip -9nc "$top/dist/THIRD-PARTY-LICENSES.txt" > "$doc/THIRD-PARTY-LICENSES.txt.gz"; fi
# The changelog needs an RFC 5322 date in English, after the maintainer and two spaces.
date=$(LC_ALL=C date -u -R)
printf 'ctrlpanel (%s-%s) unstable; urgency=medium\n\n  * Release %s.\n\n -- %s  %s\n' "$version" "$rel" "$version" "$maintainer" "$date" | gzip -9n > "$doc/changelog.Debian.gz"
{
    # The machine-readable copyright format: in the License text an empty line is written " ."
    echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Source: https://github.com/Truvis/AIP-LinuxControlPanel"
    echo "Upstream-Name: ctrlpanel"
    echo ""
    echo "Files: *"
    echo "Copyright: 2026 TRUValue Information Security"
    echo "License: MIT"
    echo ""
    echo "Files: vendor/crossterm-0.29.0/*"
    echo "Copyright: crossterm authors (with a small input-parser patch)"
    echo "License: MIT"
    echo ""
    echo "Comment: the other Rust crates compiled into the binary, with their licenses, are"
    echo " listed in /usr/share/doc/ctrlpanel/THIRD-PARTY-LICENSES.txt.gz."
    echo ""
    echo "License: MIT"
    sed -n '/^Permission/,$p' "$top/LICENSE" | sed 's/^$/./; s/^/ /'
} > "$doc/copyright"
# The modes don't depend on the builder's umask.
find "$root" -type d -exec chmod 0755 {} +
chmod 0700 "$root/var/lib/ctrlpanel"   # the state directory, root only
find "$root/usr/share" -type f -exec chmod 0644 {} +

mkdir -p "$root/DEBIAN"
# Installed-Size is in KiB, the control files not counted.
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
# Unquoted EOF: $version, $maintainer and $size are filled in.
cat > "$root/DEBIAN/control" <<EOF
Package: ctrlpanel
Version: $version-$rel
Architecture: amd64
Maintainer: $maintainer
Installed-Size: $size
Depends: libc6 (>= 2.17)
Suggests: sudo
Section: admin
Priority: optional
Homepage: https://github.com/Truvis/AIP-LinuxControlPanel
Description: Linux control panel for the terminal
 One full-screen terminal panel for processes, services, what starts at boot,
 the journal, network, storage, users, packages, a hardening audit, the kernel
 and clean-up tasks. Every change is previewed (commands and diffs), applied
 with backups, recorded and can be rolled back. The same changes are available
 as commands for scripts.
EOF
# Quoted 'EOF': the scripts are written as they stand ($1 is their own argument).
cat > "$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
# Removed, not upgraded: stop the network monitor and the metrics endpoint, if ctrlpanel was told
# to run them (units it wrote, running this binary).
if [ "$1" = remove ]; then
    for u in ctrlpanel-netmon.timer:ctrlpanel-netmon.service ctrlpanel-metrics.socket:ctrlpanel-metrics@.service; do
        grep -qs '^ExecStart=/usr/bin/ctrlpanel ' "/etc/systemd/system/${u#*:}" || continue
        if [ -d /run/systemd/system ]; then systemctl disable --now "${u%:*}" >/dev/null 2>&1 || true; fi
    done
    if grep -qs '/usr/bin/ctrlpanel net sample' /etc/cron.d/ctrlpanel-netmon; then rm -f /etc/cron.d/ctrlpanel-netmon; fi
fi
EOF
cat > "$root/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
# Purging deletes the change history and the backups it holds, and the network monitor's units
# and samples; removing keeps them.
if [ "$1" = purge ]; then
    rm -rf /var/lib/ctrlpanel /var/lib/ctrlpanel-net
    for u in ctrlpanel-netmon.timer:ctrlpanel-netmon.service ctrlpanel-metrics.socket:ctrlpanel-metrics@.service; do
        if grep -qs '^ExecStart=/usr/bin/ctrlpanel ' "/etc/systemd/system/${u#*:}"; then
            rm -f "/etc/systemd/system/${u%:*}" "/etc/systemd/system/${u#*:}"
        fi
    done
    if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
fi
EOF
chmod 0755 "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"
# DEBIAN/md5sums: checksums of the installed files, which debsums and dpkg --verify compare.
(cd "$root" && find usr -type f -exec md5sum {} + | sort -k2) > "$root/DEBIAN/md5sums"

mkdir -p "$out"
deb=$out/ctrlpanel_${version}-${rel}_amd64.deb
# --root-owner-group: every file is root's in the archive, whoever built it; -Zxz: xz.
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
echo "$deb"
