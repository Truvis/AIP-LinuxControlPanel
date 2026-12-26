# Deploying ctrlpanel

How to get ctrlpanel 0.6.6 onto one machine or a fleet, keep it current, feed its audit trail to
a SIEM, and take it off again. Every command, option and key is in [OPTIONS.md](OPTIONS.md).

![How ctrlpanel gets from a release to a host](deployment.svg)

- [Quick start](#quick-start)
- [What it needs](#what-it-needs)
- [Get and verify a release](#get-and-verify-a-release)
- [Install: pick one way](#install-pick-one-way)
- [Many machines](#many-machines)
- [What ends up on a host](#what-ends-up-on-a-host)
- [Running it safely](#running-it-safely)
- [Audit trail and SIEM](#audit-trail-and-siem)
- [Update, roll back, remove](#update-roll-back-remove)
- [Publishing a release](#publishing-a-release)
- [Publishing the package repositories](#publishing-the-package-repositories)
- [Troubleshooting](#troubleshooting)

## Quick start

From a [release](https://github.com/Truvis/AIP-LinuxControlPanel/releases), prebuilt for x86-64, in one
line ([get.sh](#getsh)):

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh) | sh
```

Or the package by hand:

```bash
# Debian, Ubuntu, Proxmox VE
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.6.6/ctrlpanel_0.6.6-1_amd64.deb
sudo apt install ./ctrlpanel_0.6.6-1_amd64.deb
```

```bash
# RHEL, AlmaLinux, Rocky, Fedora
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.6.6/ctrlpanel-0.6.6-1.x86_64.rpm
sudo dnf install ./ctrlpanel-0.6.6-1.x86_64.rpm
```

```bash
# Arch, and any other distribution: the binary, installed with its man page and completions
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.6.6/ctrlpanel-x86_64-linux-gnu
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.6.6/ctrlpanel-rs-0.6.6.tar.gz
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.6.6/SHA256SUMS
tar xzf ctrlpanel-rs-0.6.6.tar.gz
sudo sh ctrlpanel-rs/packaging/install.sh --bin ./ctrlpanel-x86_64-linux-gnu
```

Then `sudo ctrlpanel`. A system without curl can download with `wget ADDRESS`. `install.sh` checks the binary against the `SHA256SUMS` beside it; for the packages, see
[Get and verify a release](#get-and-verify-a-release).

From source, in one line on any machine (it installs what's missing, builds and installs; see
the README's [Quick start](https://github.com/Truvis/AIP-LinuxControlPanel#quick-start) and
[packaging/bootstrap.sh](../packaging/bootstrap.sh)):

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh) | sh
```

From a build of your own (`sh packaging/release.sh` fills `dist/`):

```bash
cd ctrlpanel-rs
(cd dist && sha256sum -c SHA256SUMS)          # every file in the release
sudo sh packaging/install.sh                  # binary, man page, completions under /usr/local
sudo ctrlpanel                                # the panel
```

fish: the same lines work, except `(cd dist && sha256sum -c SHA256SUMS)`, which in fish is
`cd dist; and sha256sum -c SHA256SUMS; cd ..`. macOS and Windows: not supported (ctrlpanel reads
/proc, /sys and systemd); copy the files to the Linux machine and run it there.

## What it needs

| | Needs |
|---|---|
| Machine | Linux on x86_64. Other architectures, and musl systems such as Alpine: build from source (Rust 1.88 or newer) |
| C library | glibc 2.17 or newer for the release binary (CentOS 7 era and later) |
| Rights | root (sudo) to change anything; without it the panel and most commands work read-only |
| Terminal | for the panel: a terminal on stdin and stdout and `TERM` other than `dumb`. Over SSH: `ssh -t host sudo ctrlpanel` |
| systemd | optional. Without it the views, the audit and the clean-up estimates work; units, the journal and boot entries say they aren't available |

Each feature calls the tools its system already has, and says so when one is missing:

| Feature | Tools |
|---|---|
| Services, startup, logs | systemctl, journalctl, systemd-analyze, loginctl, udevadm; systemd-run for the 180-second revert timers |
| Dashboard | hostnamectl, timedatectl, systemd-detect-virt (optional) |
| Network, firewall | ip, ss, resolvectl; nmcli, netplan, networkctl or ifup for an interface; ufw, firewall-cmd, nft or iptables |
| Network tests | curl, ping, mtr or tracepath, iperf3, iw |
| Storage | lsblk, findmnt, mount; sfdisk and mkfs, the LVM tools, mdadm, btrfs, smartctl, automount, nbd-client, iscsiadm, exportfs, and Samba's testparm and smbpasswd |
| Users | useradd, userdel, usermod, gpasswd, groupadd, groupdel, chage, passwd, faillock, ssh-keygen; sssctl and sss_cache for a directory |
| Packages | apt-get and dpkg-query, dnf and rpm, or pacman and checkupdates; unattended-upgrade |
| Hardening fixes | sshd, visudo, sysctl, modprobe, augenrules, auditctl, ssh-keygen |
| Security controls | auditctl and augenrules, fail2ban-client, aide; semanage, setsebool and audit2why (SELinux), apparmor_parser (AppArmor) |
| Performance history | sadf (sysstat) |
| Boot entries, kernel command line | grub-editenv or grub2-editenv, update-grub or grub-mkconfig, grubby, bootctl, proxmox-boot-tool |
| VMs and containers | qm, pct, ha-manager, virsh, lxc or incus, docker, podman |
| Clean-up | the package manager, paccache, journalctl, systemd-tmpfiles, docker or podman, snap, flatpak |
| Audit trail | logger (util-linux) |

`ctrlpanel pkg recommended` says which of the tools the panel gains most from are missing here and what each
adds, and `ctrlpanel pkg recommended install` installs them.

## Get and verify a release

A [release](https://github.com/Truvis/AIP-LinuxControlPanel/releases) has these files, and a build of your own puts
them in `dist/`:

| File | What |
|---|---|
| `ctrlpanel-x86_64-linux-gnu` | the binary: every crate compiled in, needs only glibc 2.17 or newer, stripped, with a build id |
| `ctrlpanel-0.6.6-x86_64-linux-gnu.tar.gz` | the binary with its man page, completions and licenses in one folder: what the Arch packages hold |
| `ctrlpanel_0.6.6-1_amd64.deb` | Debian package (`/usr/bin`, man page, completions, docs) |
| `ctrlpanel-0.6.6-1.x86_64.rpm` | RPM package, the same files |
| `ctrlpanel-rs-0.6.6.tar.gz` | the source, for the Arch PKGBUILD or your own build |
| `ctrlpanel.cdx.json` | the SBOM (CycloneDX 1.6): the 86 crates the build compiles, procedural macros included |
| `THIRD-PARTY-LICENSES.txt` | the licenses of those crates |
| `SHA256SUMS` | checksums of all of the above |
| `SHA256SUMS.asc`, `RPM-GPG-KEY-ctrlpanel` | the checksums signed with the packaging key, and that key: only in a release built with a signing key set up, which none of the published ones is so far |

Check before installing. NIST's Secure Software Development Framework asks software producers to
give acquirers a way to verify release integrity (SP 800-218, practice PS.2) [1]. SHA256SUMS is
that information. Download it into the same folder as the files you took:

```bash
sha256sum --ignore-missing -c SHA256SUMS      # each file you have must say OK
```

Unsigned, it finds a damaged or incomplete download, not a release somebody else replaced: the sums come from the
same place as the files. Where the publisher signs it, check the signature first:

```bash
gpg --import RPM-GPG-KEY-ctrlpanel && gpg --verify SHA256SUMS.asc SHA256SUMS   # a signed release
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity=releases@example.org --certificate-oidc-issuer=https://accounts.example.org
# or, for a minisign key:  minisign -Vm SHA256SUMS -p ctrlpanel.pub
grype sbom:./ctrlpanel.cdx.json                # optional: known vulnerabilities in the crates
```

`install.sh`, the Ansible playbook and the cloud-init example check SHA256SUMS themselves and
refuse a binary that doesn't match.

## Install: pick one way

| Way | For | Files go to | [Update](#update) | Remove |
|---|---|---|---|---|
| [get.sh](#getsh), one line | any distribution on x86-64 with glibc | `/usr` as a package, `/usr/local` where there is no apt or dnf, `--user` for `~/.local` | the same line | `--uninstall` (keeps the history) |
| [get.sh --run](#getsh) | a look, or one audit, without installing | nowhere: a temporary folder, deleted at the end | | |
| [install.sh](#installsh) | any distribution | `/usr/local` (or `--prefix`, or `--user` for `~/.local`) | run it again | `--uninstall` (keeps the history), `--purge` |
| [.deb](#deb-and-rpm) | Debian, Ubuntu, Proxmox VE | `/usr` | `apt install ./newer.deb` | `apt remove` (keeps), `apt purge` |
| [.rpm](#deb-and-rpm) | RHEL, AlmaLinux, Rocky, Fedora | `/usr` | `dnf install ./newer.rpm` | `dnf remove` (keeps the history) |
| [PKGBUILD](#arch-and-cachyos) | Arch, CachyOS | `/usr` | build the new one | `pacman -R ctrlpanel` |
| [the binary alone](#just-the-binary) | one-off machines, containers | anywhere | copy again | delete it |
| [from source](#from-source) | other architectures, musl | your choice | rebuild | |
| [package repository](#package-repository-apt-dnf-pacman), **not published at present** | Debian, Ubuntu, RHEL and its rebuilds, Fedora, Amazon Linux 2023, Arch | `/usr` | `apt upgrade`, `dnf upgrade`, `pacman -Syu` | the installer's `--remove` (keeps the history) |

All of them install the same three things: the binary, its man page, and completions for
bash, zsh and fish. The man page and completions are also built into the binary
(`ctrlpanel manpage`, `ctrlpanel completions bash|zsh|fish`), so they always match it.

### get.sh

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh) | sh
```

Options go after `sh -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --run              # open the panel without installing it
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --run audit --json # one command without installing
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --user             # ~/.local, just you, no root
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --local            # /usr/local, not the package
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --version X.Y.Z    # a certain release, or back to it
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --dry-run          # what it would run
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --uninstall        # remove; keep /var/lib/ctrlpanel
```

What it does, in order: refuses anything but Linux on x86_64 with glibc, and names the line that builds
from source instead; makes a temporary folder in which programs run (`/tmp`, or your home folder where
`/tmp` is mounted noexec); reads the newest version from the release's `SHA256SUMS`, and downloads
that version's file; compares its checksum and stops if it doesn't match or isn't listed; then runs
`apt-get install`, `dnf install` or [install.sh](#installsh) through sudo or doas; and checks that the
installed program says the version it should. A ctrlpanel that is there is upgraded where it is, so a
package and a copy in `/usr/local` don't end up side by side. The script does nothing before it has
arrived whole, so a download cut short changes nothing.

`--run` hands everything after it to ctrlpanel, with its exit status and its output unchanged (the
script's own lines go to standard error). Changes made that way are recorded in `/var/lib/ctrlpanel`
like any other, so they can be rolled back later, also by an installed ctrlpanel. Only what needs the
program to stay (the network monitor, opening at SSH logins) wants it installed.

`CTRLPANEL_RELEASES` takes the files from another place with the same layout, for machines that reach
only a mirror of yours: `latest/download/FILE` and `download/vX.Y.Z/FILE`. Set it for the `sh` that
runs the script: `... | CTRLPANEL_RELEASES=https://mirror.example.internal/ctrlpanel sh`.

Tested on Debian 12 and 13, Ubuntu 24.04 and 26.04, AlmaLinux 8, 9 and 10, Fedora 44 and Arch with
[tests/e2e/e2e-get.sh](../tests/e2e/e2e-get.sh): install, upgrade, back to the version before, run once, as
an ordinary user, with `/tmp` mounted noexec, and remove.

### install.sh

```bash
sudo sh packaging/install.sh                      # /usr/local, for everyone
sh packaging/install.sh --user                    # ~/.local, just you, no root
sudo sh packaging/install.sh --prefix /opt/ctrlpanel
sudo sh packaging/install.sh --dry-run            # what it would do
sudo sh packaging/install.sh --uninstall          # remove; keep /var/lib/ctrlpanel
sudo sh packaging/install.sh --purge              # remove and delete the history (asks first)
```

On RHEL, AlmaLinux and Rocky, run an install under `/usr/local` with its path, `sudo
/usr/local/bin/ctrlpanel`: `secure_path` in their `/etc/sudoers` leaves `/usr/local/bin` out, and plain `sudo
ctrlpanel` says "command not found". The .rpm goes to `/usr/bin` and has no such trouble. install.sh and
the two one-line installs name the command that works.

What it does, in order: refuses anything but Linux; finds the binary (`dist/`, or
`target/release/` after a build, or `--bin FILE`); checks it against SHA256SUMS and stops if it
doesn't match; runs it once (`--version`), from a copy elsewhere if the file isn't executable or lies
on a noexec mount, and, if that fails, shows the loader's error (a glibc
that is too old, musl, another architecture); for each file, adds it to
`PREFIX/share/ctrlpanel/installed-files` and then replaces it atomically (a copy, then a rename
in the same directory), so an install cut short can still be uninstalled; removes files an
earlier run listed that this one doesn't install (after `--no-man`, say); and creates
`/var/lib/ctrlpanel` (mode 0700) so audit rules on it can load. It reports "installed",
"reinstalled", "upgraded A -> B" or "downgraded A -> B", and warns when another `ctrlpanel`
comes first on PATH. The man page and completions come from the binary; a release older than
0.4.2 can't print them, so it is installed without them rather than with pages for another
version. `--uninstall` removes only files with ctrlpanel's names, whatever the list says.
`DESTDIR=/stage` stages the files for a package build instead. The other options are
`--no-man`, `--no-completions` and `--yes` (`--purge` without a terminal to ask on);
`--help` lists them all.

Where the completions go, and why:

| Shell | System install | `--user` | Source |
|---|---|---|---|
| bash | `/usr/local/share/bash-completion/completions/ctrlpanel` | `~/.local/share/bash-completion/completions/` | bash-completion loads a command's file on demand from the `bash-completion/completions` folder of each XDG_DATA_DIRS entry, `/usr/local/share` and `/usr/share` when XDG_DATA_DIRS is empty [2] |
| zsh | `/usr/local/share/zsh/site-functions/_ctrlpanel`, which zsh puts on `$fpath` whatever prefix it was built for (Debian, Ubuntu, Fedora, RHEL, Arch); a zsh built without it gets the first site-functions folder on its `$fpath` | `~/.local/share/zsh/site-functions/` plus a line for `~/.zshrc` | zsh's configure adds `/usr/local/share/zsh/site-functions` unless it already is the site folder or site folders are turned off (`--disable-site-fndir`), and init.c puts it first on `$fpath` [3]; Guix builds zsh without it [13]. The installer asks zsh for its `$fpath` rather than assuming |
| fish | `/etc/fish/completions/ctrlpanel.fish` | `~/.config/fish/completions/` | fish always reads `/etc/fish/completions` [4]; it reads `/usr/local/share/fish/vendor_completions.d` only when XDG_DATA_DIRS lists `/usr/local/share` (checked with fish 3.7), which SSH sessions often don't set |

### Package repository (apt, dnf, pacman)

**Not published at present:** the `truvis.github.io` addresses here answer 404 until the signing key and GitHub
Pages are [set up](#publishing-the-package-repositories). Until then install the .deb, the .rpm or the binary
from a [release](https://github.com/Truvis/AIP-LinuxControlPanel/releases).

Signed apt, dnf and pacman repositories, published on GitHub Pages by the
[release workflow](#publishing-the-package-repositories). Nothing is compiled on the machine:
the package manager installs the release binary, and updates it with everything else.

```bash
curl -fsSL https://truvis.github.io/AIP-LinuxControlPanel/install.sh | sudo sh                    # add the repository, install
curl -fsSL https://truvis.github.io/AIP-LinuxControlPanel/install.sh | sudo sh -s -- --repo-only  # add the repository only
curl -fsSL https://truvis.github.io/AIP-LinuxControlPanel/install.sh | sudo sh -s -- --remove     # remove both
```

The installer ([packaging/repo/install-repo.sh](../packaging/repo/install-repo.sh), published
with the address and the key's checksums filled in) finds apt, dnf, yum or pacman and does what
the "by hand" lines below do. It refuses a key file whose SHA-256 isn't the one it was published
with, so a key swapped on the server without the installer stops the install. Run it again at
any time: it rewrites the same files. `REPO_URL=URL` points it at another copy of the
repository (a mirror, a test server). `--remove` removes the package, the repository and its
key; `/var/lib/ctrlpanel` (the change history) stays.

What it writes, and what is checked on every update:

| Family | Repository | Key | What is verified |
|---|---|---|---|
| apt | `/etc/apt/sources.list.d/ctrlpanel.sources` (deb822, suite `stable`, component `main`, amd64) | `/etc/apt/keyrings/ctrlpanel.gpg`, named by `Signed-By` | the signed `InRelease` (or `Release` with `Release.gpg`), which carries the SHA-256 of the package lists, which carry the SHA-256 of each .deb. The key is trusted for this repository only, as Debian asks of third-party repositories (in `/etc/apt/keyrings`, `Signed-By` on the entry, never `trusted.gpg.d` or `apt-key`) [16] |
| dnf, yum | `/etc/yum.repos.d/ctrlpanel.repo` | `/etc/pki/rpm-gpg/RPM-GPG-KEY-ctrlpanel`, imported into rpm | `gpgcheck=1` (each package's signature) and `repo_gpgcheck=1` (the metadata's, `repomd.xml.asc`) [17] |
| pacman | a `[ctrlpanel]` section at the end of `/etc/pacman.conf`, `SigLevel = Required` | added with `pacman-key --add` and signed locally (`--lsign-key`) | the signatures of the database and of each package |

Two choices behind those files, both trade-offs. The dnf file says `skip_if_unavailable=1`: if
the site is down, or its metadata doesn't verify, dnf says so and carries on with the system's
own updates instead of stopping them all (nothing unsigned is installed either way); apt behaves
that way by itself. The apt `Release` carries no `Valid-Until`, the date after which clients
treat it as expired [18]: the repository is signed only when a release is built, so a date there
would expire between releases. The cost is that an old copy of the repository, served again,
still verifies: it could hold back an update, but not change a package. On Arch, the installer
syncs only its own database (a pacman configuration with nothing else in it), so installing
doesn't leave the system's other databases newer than its installed packages; a system that has
never synced at all (a fresh container) gets them all synced, as pacman refuses to install
anything while one is missing.

By hand, the same thing (the key's fingerprint is on the
[repository's page](https://truvis.github.io/AIP-LinuxControlPanel/), and the key itself is in each
signed release as `RPM-GPG-KEY-ctrlpanel`):

```bash
# Debian, Ubuntu and derivatives
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://truvis.github.io/AIP-LinuxControlPanel/ctrlpanel.gpg | sudo tee /etc/apt/keyrings/ctrlpanel.gpg >/dev/null
curl -fsSL https://truvis.github.io/AIP-LinuxControlPanel/apt/ctrlpanel.sources | sudo tee /etc/apt/sources.list.d/ctrlpanel.sources >/dev/null
sudo apt update && sudo apt install ctrlpanel
```

```bash
# Fedora, RHEL, AlmaLinux, Rocky Linux, CentOS Stream, Amazon Linux 2023
curl -fsSL https://truvis.github.io/AIP-LinuxControlPanel/rpm/ctrlpanel.repo | sudo tee /etc/yum.repos.d/ctrlpanel.repo >/dev/null
sudo dnf install ctrlpanel        # check the fingerprint dnf shows before accepting the key
```

```bash
# Arch Linux, CachyOS, EndeavourOS, Manjaro
curl -fsSLo /tmp/ctrlpanel.asc https://truvis.github.io/AIP-LinuxControlPanel/ctrlpanel.asc
sudo pacman-key --add /tmp/ctrlpanel.asc
sudo pacman-key --lsign-key FINGERPRINT
printf '\n[ctrlpanel]\nSigLevel = Required\nServer = https://truvis.github.io/AIP-LinuxControlPanel/arch/$arch\n' | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Syu ctrlpanel
```

Tested with [tests/e2e/e2e-pkgrepo.sh](../tests/e2e/e2e-pkgrepo.sh) in plain containers of all 15
distributions in the test matrix (Debian 12 and 13; Ubuntu 22.04, 24.04 and 26.04; Fedora 41 and
44; AlmaLinux 8, 9 and 10; Rocky 8; CentOS Stream 9 and 10; Amazon Linux 2023; Arch), 30 checks
each, all passing: refused without root; installed by the one line; run again; an update
published and installed by the package manager; a repository signed with another key refused
(apt: `NO_PUBKEY`; dnf 4 and 5: `repomd.xml GPG signature verification error`; pacman: `invalid
or corrupted database (PGP signature)`) with the installed version unchanged; a key file that
isn't the published one refused before anything is written; `--repo-only` then the package
manager; and `--remove`. Built with a throwaway RSA 4096 key that has a passphrase.

### .deb and .rpm

```bash
sudo apt install ./ctrlpanel_0.6.6-1_amd64.deb
sudo apt remove ctrlpanel        # keeps /var/lib/ctrlpanel (the change history and its backups)
sudo apt purge ctrlpanel         # deletes it too

sudo dnf install ./ctrlpanel-0.6.6-1.x86_64.rpm
sudo dnf remove ctrlpanel        # keeps /var/lib/ctrlpanel if it holds changes; delete it by hand
```

Install the .rpm with dnf rather than plain `rpm -i`. RPM 6 refuses a package without a verified
signature unless told otherwise [14], and Fedora 45 turns that on [15]: there `rpm -i` stops with
"does not verify: no signature", while `dnf install ./file.rpm` installs it and warns that it
skipped the OpenPGP check for a package given on the command line. AlmaLinux 9 and 10 (RPM 4.16
and 4.19) take it either way. For a fleet, sign the package and hand out the key (see
[Publishing a release](#publishing-a-release)): once a host has imported it
(`sudo rpmkeys --import RPM-GPG-KEY-ctrlpanel`), plain `rpm -i` works there too. Tested on
AlmaLinux 9, AlmaLinux 10 and Fedora 45 with a throwaway key. A .deb has nothing comparable:
dpkg ships with `no-debsig` in `/etc/dpkg/dpkg.cfg`, because Debian doesn't sign individual
packages; for a Debian-family fleet, sign the repository you serve them from, or rely on the
signed SHA256SUMS.

Both put the binary in `/usr/bin`, the man page in `/usr/share/man/man1`, bash completions in
`/usr/share/bash-completion/completions`, zsh in `/usr/share/zsh/vendor-completions` (Debian)
or `/usr/share/zsh/site-functions` (RPM), and fish in `/usr/share/fish/vendor_completions.d`.
Debian Policy keeps packages out of `/usr/local`, which belongs to the administrator (section
9.1.2) [5]; that is why install.sh and the packages use different prefixes. Don't use both on one machine:
`/usr/local/bin` comes first on PATH and would shadow the package.

Build them yourself from a binary with `sh packaging/deb/build-deb.sh` (needs dpkg-deb) and
`sh packaging/rpm/build-rpm.sh` (needs rpmbuild); set `MAINTAINER="Name <mail>"` for the .deb and
`PKG_RELEASE=N` for a package revision other than 1 (the same version packaged again). The .rpm
carries no distribution tag and an xz payload, so one file installs on every RPM distribution
here, rpm 4.14 (AlmaLinux 8) to rpm 6 (Fedora 44). To serve them from a repository of your own,
[packaging/repo/build-repos.sh](../packaging/repo/build-repos.sh) builds the same signed apt,
dnf and pacman repositories the release workflow publishes, into a folder any web server can
serve (see [Publishing the package repositories](#publishing-the-package-repositories)).

### Arch and CachyOS

The release binary installs with [install.sh](#installsh), as in [Quick start](#quick-start). The
[package repository](#package-repository-apt-dnf-pacman) and the AUR (`ctrlpanel-bin`, the same binary, and `ctrlpanel`,
built from source with the PKGBUILD below) would have it as a pacman package; neither is published at present.
To build a package from source here:

```bash
sh packaging/make-source-tarball.sh               # writes the tarball and its sum into packaging/arch
cd packaging/arch && makepkg -si
```

The PKGBUILD builds from source with your toolchain (`cargo fetch --locked`, then
`cargo build --frozen --release`, `cargo test --frozen`) and installs the same files under
`/usr`, plus the licenses of the compiled crates in `/usr/share/licenses/ctrlpanel`. fish users
on CachyOS get completions from `/usr/share/fish/vendor_completions.d`. The tarball is
reproducible, so its checksum only changes with the source; the copy of the PKGBUILD inside it
says `SKIP`, because no file can hold its own checksum. Built, tested and
installed with makepkg and pacman on Arch as an ordinary user; the unit tests are part of it.

### Just the binary

For a container, a rescue system, or a machine you won't keep it on:

```bash
scp dist/ctrlpanel-x86_64-linux-gnu host:/tmp/ctrlpanel
ssh -t host 'sudo install -m 0755 /tmp/ctrlpanel /usr/local/bin/ctrlpanel && sudo /usr/local/bin/ctrlpanel'
```

The binary carries its man page and completions:

```bash
ctrlpanel manpage | man -l -
ctrlpanel completions bash | sudo tee /usr/local/share/bash-completion/completions/ctrlpanel >/dev/null
```

```fish
ctrlpanel completions fish > ~/.config/fish/completions/ctrlpanel.fish
```

### From source

```bash
cargo build --release --locked            # Rust 1.88+; target/release/ctrlpanel
sudo sh packaging/install.sh --bin target/release/ctrlpanel
```

The crossterm dependency is vendored with a small patch (`vendor/`), so the build needs no
network beyond the other crates (or none, once they are fetched: `cargo fetch --locked`, then
`--frozen`). `sh packaging/release.sh` builds everything in the release list above.

## Many machines

Ansible, the Proxmox loop and the SSH loop below run in a folder with the release: the source archive,
which has `packaging/`, and the binary with its checksums in `dist/`. The same three files again, of the
newer version, are the [update](#update):

```bash
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.6.6/ctrlpanel-rs-0.6.6.tar.gz
tar xzf ctrlpanel-rs-0.6.6.tar.gz && cd ctrlpanel-rs && mkdir -p dist && cd dist
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.6.6/ctrlpanel-x86_64-linux-gnu
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.6.6/SHA256SUMS
cd ..
```

### Ansible

```bash
cp packaging/ansible/inventory.example.ini inventory.ini     # list your hosts
ansible-playbook -i inventory.ini packaging/ansible/ctrlpanel.yml
ansible-playbook -i inventory.ini packaging/ansible/ctrlpanel.yml -e ctrlpanel_state=absent
```

The playbook checks the binary against SHA256SUMS on the controller, refuses hosts that aren't
x86_64 Linux, skips hosts that already have this exact binary, copies the release to a staging
folder, runs `install.sh` there (which checks the checksum again), removes the staging folder and
reports the version. A second run changes nothing. `ctrlpanel_state` is `present`, `absent`
(keeps the history) or `purged`; `ctrlpanel_prefix` defaults to `/usr/local`. Tested against
localhost with ansible-core 2.22: install, a second run with no changes, removal, and install
then purge.

To use the packages instead, copy the .deb or .rpm and install it with `ansible.builtin.apt`
(`deb: /path/file.deb`) or `ansible.builtin.dnf` (`name: /path/file.rpm`).

### Proxmox VE

On the Proxmox host itself, use the .deb (Proxmox VE 8 and 9 are Debian 12 and 13, which the
package was tested on). Into LXC containers, push the binary from the host:

```bash
for id in $(pct list | awk 'NR > 1 && $2 == "running" { print $1 }'); do
  pct push "$id" dist/ctrlpanel-x86_64-linux-gnu /usr/local/bin/ctrlpanel --perms 0755
  pct exec "$id" -- /usr/local/bin/ctrlpanel --version
done
```

`pct push <vmid> <file> <destination>` takes `--perms`, `--user` and `--group` [6]. For VMs, use
Ansible or SSH. Not tested on a Proxmox host.

### cloud-init

[packaging/examples/cloud-init.yaml](../packaging/examples/cloud-init.yaml) installs it at first
boot from a web server you control: download the binary and SHA256SUMS, check the binary's line,
install, man page, completions. (A bare `sha256sum -c SHA256SUMS` would fail there, since the
other files it lists aren't downloaded.) The binary is too big to put in user data; runcmd runs
late in the first boot, like rc.local [7]. Its script was run against a local copy of the
release, with a `file://` address in place of the web server; cloud-init itself wasn't run. For
images you build (Packer, a golden template), install the package in the image instead.

### Plain SSH

Where the machines reach GitHub, the one line on each (`-t` gives sudo a terminal for its password):

```bash
for h in web01 db01; do ssh -t "$h" 'curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh'; done
```

Where they don't, send the files:

```bash
for h in web01 db01; do
  d=$(ssh "$h" mktemp -d) &&
  scp -r dist packaging "$h:$d/" &&
  ssh -t "$h" "sudo sh $d/packaging/install.sh; rm -rf $d"
done
```

`mktemp -d` makes a new directory only you can enter. A fixed name in `/tmp` could be made first by
someone else on the host, who could then change the installer before `sudo` runs it.

## What ends up on a host

| Path | From | Notes |
|---|---|---|
| `/usr/local/bin/ctrlpanel` or `/usr/bin/ctrlpanel` | install.sh, or a package | root:root 0755; not setuid |
| `.../man/man1/ctrlpanel.1` | the same | `man ctrlpanel` |
| bash, zsh and fish completions | the same | see the table above |
| `/var/lib/ctrlpanel/` | created at install, or at the first change | 0700, root only |
| `/var/lib/ctrlpanel/changes/ID/` | each change | manifest, and changed files as they were before and after (can hold secrets) |
| `/var/lib/ctrlpanel/changes.log`, `lock` | changes | JSON lines; one change at a time |
| journal entries, `SYSLOG_IDENTIFIER=ctrlpanel` | each change | see below |
| `ctrlpanel-fw-revert-*.timer`, `ctrlpanel-startup-revert-*.timer`, `ctrlpanel-keep-*.timer` | for about 180 seconds, a change to the firewall, to NAT, to a network interface or to how people log in (SSH, a directory), or a stopped SSH server or network service | gone once kept or rolled back |
| `ctrlpanel-netmon.timer` and `.service` in `/etc/systemd/system/`, or `/etc/cron.d/ctrlpanel-netmon` | only `net monitor on` | one sample a minute, into `/var/lib/ctrlpanel-net/` (0755) |
| `ctrlpanel-metrics.socket` and `ctrlpanel-metrics@.service` in `/etc/systemd/system/` | only `net monitor prometheus on` | listens on 127.0.0.1:19100 unless told otherwise |
| `/etc/ctrlpanel/` | saved profiles, `net monitor on`, `autostart on`, SMB mounts | settings; `net-alerts.conf` and `autostart.conf` among them |

When ctrlpanel isn't running, nothing of it runs: no service, no network listener, and no timer
other than a revert timer in the 180 seconds after a change that has to be kept. The exceptions
are the two you turn on yourself, the network monitor and its metrics endpoint (above).

## Running it safely

- **Over SSH**, allocate a terminal: `ssh -t` forces one, for screen-based programs such as the
  panel [8].
- **Use tmux or screen** for long changes (package upgrades) on links that drop. If the
  connection drops anyway, a change in progress finishes and is recorded before ctrlpanel exits.
- **Changes that could cut you off** (the firewall, NAT, a network interface, how people log in over
  SSH or from a directory, stopping the SSH server or networking) ask to be kept within 180 seconds,
  also with `--yes`, so a script that can't answer gets them rolled back. A transient systemd timer
  undoes them if the session is lost and the confirmation never comes.
- **Preview first**: `--dry-run` shows every command and diff; run it in CI or before a change
  window. `ctrlpanel audit --json` exits 2 on failures, so it can gate a pipeline.
- **Delegate the read-only part**: [packaging/examples/sudoers-ctrlpanel-audit](../packaging/examples/sudoers-ctrlpanel-audit)
  lets a group run `ctrlpanel audit`, `history` and `startup` as root and nothing else. sudo
  matches the listed arguments, and a command listed without arguments may be run with any [9],
  so never list the bare command for people who shouldn't change the system: `sudo ctrlpanel`
  with any change command is root. Tested: the allowed forms run, while `sudo ctrlpanel` and
  `fix` ask for a password the group doesn't have.
- **sudo resets the environment** (env_reset): the command keeps TERM, PATH, HOME and a few
  others [9], so `TERM` arrives and `NO_COLOR` doesn't unless `env_keep` lists it.

## Audit trail and SIEM

Every applied, kept, failed or rolled back change is a journal entry with
`SYSLOG_IDENTIFIER=ctrlpanel`, facility authpriv, and the fields `CTRLPANEL_EVENT` (`applied`,
`kept`, `failed`, `rolled_back`), `CTRLPANEL_CHANGE_ID`, `CTRLPANEL_ACTOR` (`name (via sudo)` or
`uid N`) and `CTRLPANEL_JSON` (the whole event). The same events are lines in
`/var/lib/ctrlpanel/changes.log`.

A change that could cut you off (see [Running it safely](#running-it-safely)) must be confirmed
within 180 seconds. Confirming logs `kept`. If the session is lost instead, a systemd timer undoes the
change without ctrlpanel, so no ctrlpanel event follows `applied`. systemd logs the timer's
service (`UNIT=ctrlpanel-fw-revert-*` when the firewall was turned on, `ctrlpanel-startup-revert-*`
for a stopped service, `ctrlpanel-keep-*` for the others), and `ctrlpanel history`
lists the change as "not confirmed: its safety timer undid it" rather than applied.

```bash
journalctl -t ctrlpanel -o json | jq -c '{t: .__REALTIME_TIMESTAMP, ev: .CTRLPANEL_EVENT, who: .CTRLPANEL_ACTOR, id: .CTRLPANEL_CHANGE_ID}'
```

To ship them, [packaging/examples/vector-ctrlpanel.yaml](../packaging/examples/vector-ctrlpanel.yaml)
reads the journal with Vector's journald source, keeping entries that match
`SYSLOG_IDENTIFIER: [ctrlpanel]` (`include_matches`), parses `CTRLPANEL_JSON` and hands the
events to a sink; swap the console sink for your SIEM's. The journald source keeps journal field
names in upper case [10], so a query looks for `CTRLPANEL_EVENT`. The
file follows Vector's documented options but wasn't run here. Any shipper that reads the
journal works the same way (rsyslog's imjournal, Fluent Bit's systemd input, the Elastic and
Splunk agents).

To see who touches ctrlpanel outside it, [packaging/examples/ctrlpanel.rules](../packaging/examples/ctrlpanel.rules)
gives auditd three rules: every execution of the binary, writes to it, and writes under
`/var/lib/ctrlpanel`. They use the syscall form auditctl recommends over `-w` watches, which
it calls slow and deprecated [11]. Loaded
with `auditctl -R` on this kernel, all three load once `/var/lib/ctrlpanel` exists; the `dir=`
rule is refused while it doesn't, which is why the installer and the packages create it.

Detections worth having: a `failed` or `rolled_back` event, an `applied` event for a guarded
change with no `kept` for the same `CTRLPANEL_CHANGE_ID` within a few minutes (the session was
lost and the timer undid it), a change outside a maintenance window, an actor that isn't an
administrator, and writes under `/var/lib/ctrlpanel` by any process other than ctrlpanel.

Three read-only commands double as host inventory for the same pipeline. `ctrlpanel preload
--json` (loader hijacks: `/etc/ld.so.preload`, `LD_PRELOAD`/`LD_AUDIT` in settings and running
programs, processes hidden from libc) and `ctrlpanel modules --json` (autoload helper, modprobe.d
install hooks, hidden or unindexed modules, unaccounted taint) exit 2 when anything is an alert;
`ctrlpanel apps --json` lists installed server software with its configuration files and whether
each differs from what the package shipped. Run them from a timer as root (other users'
processes are unreadable otherwise) and ship the JSON like the audit's. Each finding carries a
`level` (`alert`, `review`, `info`), a `kind`, where it was found and why it matters, mapped to
ATT&CK T1574.006 and T1547.006/T1014 in the matching audit checks.

## Update, roll back, remove

### Update

The same way it was installed. Only an install from a
[package repository](#package-repository-apt-dnf-pacman) is updated with the system. The change history
stays, and newer versions read records written by older ones (new fields have defaults). Every way puts the
new binary in place with a rename, so a ctrlpanel that is running keeps working while it is replaced.
`ctrlpanel --version` says what is installed.

**The one line, and most other installs.** [get.sh](#getsh) finds the package, or the copy under
`/usr/local`, and updates it where it is. That also goes for a .deb or .rpm installed by hand, for
install.sh, for a binary copied to `/usr/local/bin`, and for a build from source in `/usr/local`, which
the release then replaces:

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh
```

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --user    # installed with --user
```

**The .deb or .rpm by hand.** Download the newer file, then:

```bash
sudo apt install ./ctrlpanel_X.Y.Z-1_amd64.deb      # Debian, Ubuntu, Proxmox VE
sudo dnf install ./ctrlpanel-X.Y.Z-1.x86_64.rpm     # RHEL, AlmaLinux, Rocky, Fedora
```

**install.sh.** Unpack the newer release and run it again, with the options it had (`--user`,
`--prefix DIR`). It says "upgraded A -> B":

```bash
sudo sh ctrlpanel-rs/packaging/install.sh --bin ./ctrlpanel-x86_64-linux-gnu
```

**Just the binary.** Copy the newer one over it, as in [Just the binary](#just-the-binary). `install`
replaces the file; `cp` refuses while a ctrlpanel is running ("Text file busy").

**The line that builds from source.** The same line, with the options the install had:

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh | sh
```

**A clone you built yourself**, in `ctrlpanel-rs/`:

```bash
git pull && cargo build --release --locked && sudo sh packaging/install.sh --bin target/release/ctrlpanel
```

**The PKGBUILD**, in `ctrlpanel-rs/`. The first command takes back the checksum that
make-source-tarball.sh wrote into the file last time, which would stop `git pull`:

```bash
git checkout -- packaging/arch/PKGBUILD
git pull && sh packaging/make-source-tarball.sh && cd packaging/arch && makepkg -si
```

**Many machines.**

- Ansible: get the newer [release folder](#many-machines) and run its playbook again. Hosts that have that binary
  already are skipped.
- cloud-init: it runs once, at the first boot. Update a machine that is there with the one line, and set
  the newer version in the example for the next ones.
- Proxmox containers and SSH: run the loop again in the newer release folder, or the one line on each.

### Roll back, go back, remove

**Roll back changes** with ctrlpanel itself (`ctrlpanel rollback ID|latest`, or Security ›
history in the panel), before removing it if you want them undone. Removing ctrlpanel doesn't
undo anything it changed.

**Go back to an older ctrlpanel** by installing the older release the same way (install.sh
says "downgraded A -> B"). Releases before 0.4.2 can't print their man page and completions,
so install.sh installs them without, and removes the newer ones. Older versions can read newer
records, but only 0.4.1 and later show interrupted changes.

**Remove**: `install.sh --uninstall`, `apt remove`, `dnf remove`, `pacman -R` or the package
repository installer's `--remove` (which also removes the repository and its key) remove the
program and keep `/var/lib/ctrlpanel`, so the history and its backups survive a reinstall.
`install.sh --purge` and `apt purge` delete it as well, after which those changes can't be
rolled back (the journal entries stay). With rpm and pacman, delete it by hand:
`sudo rm -rf /var/lib/ctrlpanel`.

Every one of them stops and disables the network monitor's timer and the metrics socket first, and
deletes the monitor's cron line, if they run the copy being removed. Their unit files and the
samples in `/var/lib/ctrlpanel-net` stay, except with `install.sh --purge` and `apt purge`. With rpm
and pacman, delete those by hand too (`ctrlpanel-netmon.*` and `ctrlpanel-metrics*` in
`/etc/systemd/system`).
`/etc/ctrlpanel` always stays, and so do the hooks of `autostart on`, which do nothing while
ctrlpanel isn't installed; `ctrlpanel autostart off`, before removing it, takes them away.

## Publishing a release

For whoever builds the releases: `sh packaging/release.sh` runs the unit tests, builds the
glibc 2.17 binary with cargo-zigbuild, the .deb, the .rpm, the source tarball, the SBOM and the
license list, and writes SHA256SUMS over all of them. It refuses a binary that asks for glibc
symbols newer than 2.17 (it reads them with objdump), so a release can't quietly require the
build machine's glibc. cargo-zigbuild finds zig on PATH or as the ziglang Python package
(`pip install cargo-zigbuild ziglang`); without it, release.sh stops, unless
`CTRLPANEL_HOST_GLIBC=1` asks for a binary built against this machine's glibc, which then runs
only where glibc is at least as new.

The [release workflow](#publishing-the-package-repositories) does all of this on a tag, signs
with `sh packaging/repo/sign-release.sh KEYDIR dist` (the .rpm, then SHA256SUMS again,
SHA256SUMS.asc and the public key as RPM-GPG-KEY-ctrlpanel), publishes the release and the
package repositories. By hand, sign the same way or with your own tools. Signing the .rpm
changes its bytes, so do it first and write SHA256SUMS again:

```bash
rpmsign --addsign --define "_gpg_name KEY-FINGERPRINT" dist/ctrlpanel-0.6.6-1.x86_64.rpm
gpg --armor --export KEY-FINGERPRINT > dist/RPM-GPG-KEY-ctrlpanel            # hosts import this
(cd dist && rm -f SHA256SUMS SHA256SUMS.sigstore.json SHA256SUMS.minisig && sha256sum -- * > SHA256SUMS)
cosign sign-blob --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS     # keyless (Sigstore)
minisign -Sm dist/SHA256SUMS                                                  # or a minisign key
```

Delete the old SHA256SUMS and its signatures first: the `*` would list the old file, emptied by the
redirection, and that line would fail every check. fish: the same lines, except the
`(cd dist && ...)` one, which is
`cd dist; and rm -f SHA256SUMS SHA256SUMS.sigstore.json SHA256SUMS.minisig; and sha256sum -- * > SHA256SUMS; cd ..`.
Run them on the Linux machine that built the release.

That covers SSDF practice PS.2 (integrity information for acquirers) and part of PS.3, which asks
producers to keep and share provenance data for every component of a release, for example in an
SBOM [1]. The SBOM lists only the crates the release build compiles: cargo-cyclonedx reports
every one that Cargo.lock allows, including optional backends that never get built, and
`packaging/sbom.py` keeps the 86 that `cargo tree` says the build uses (the procedural macros
among them run during the build and leave no code of their own behind). Tools that read SBOMs or scan the
binary: cargo audit, Syft, Trivy and Grype [12].

## Publishing the package repositories

[.github/workflows/release.yml](../../.github/workflows/release.yml) publishes a release when
`main` gets a commit whose Cargo.toml version has no release and no tag yet (a version bump
merged, or the next commit after a release run that failed: the workflow tags that commit
`vX.Y.Z` itself), or when a tag `vX.Y.Z` is pushed
([packaging/repo/release-plan.sh](../packaging/repo/release-plan.sh) decides, in seconds, on
every commit to `main`). It then:

1. builds the release with `release.sh` (tests, the glibc 2.17 binary, .deb, .rpm, tarballs,
   SBOM, sums) on Ubuntu 24.04, refusing a tag that isn't Cargo.toml's version;
2. signs it with `sign-release.sh` and publishes it as a GitHub release (or adds the files to the
   release if the tag has one already);
3. downloads the .deb, .rpm and binary tarball of the newest 5 releases, builds the apt, dnf and
   pacman repositories with `build-repos.sh` (each in a container of its own family: Debian 12,
   AlmaLinux 9, Arch), signs them, and deploys the folder to GitHub Pages. With `-s`, as here,
   `build-repos.sh` takes only files that a `SHA256SUMS` signed with the same key lists, so a file
   swapped on a release page isn't signed again. An older release without that signature is left
   out; the newest one has to have it.

A commit on `main` that changes `packaging/repo/` or the workflow, without a new version, runs
step 3 alone, so the repositories always come from the current scripts. Run it by hand
(Actions, release, Run workflow) with a tag to build that release again, or with no tag to
rebuild only the repositories, after changing the key. Third-party
actions are pinned to full commit SHAs, as GitHub's hardening guide recommends [19]. GitHub's
limits are far above what this needs: a Pages site up to 1 GB with a soft 100 GB of traffic a
month, and release files up to 2 GiB each [20][21]; five releases make a site of about 100 MB.

**Set up once.** This repository has neither the key nor Pages set up at present, so its releases are unsigned and
the repositories aren't published. After doing both, put the installer's line back in front in the two READMEs,
here in [Quick start](#quick-start) and in the notes the workflow writes.

1. Make the packaging key, on a machine you trust, in a fresh keyring:

   ```bash
   export GNUPGHOME=$(mktemp -d)
   gpg --quick-gen-key "ctrlpanel packages <packages@example.org>" rsa4096 sign 5y
   gpg --armor --export-secret-keys > signing-key.asc
   gpg --fingerprint
   ```

   RSA 4096 is what the tests used, and every apt, rpm and pacman in the matrix accepted it. A
   passphrase is optional (the workflow reads it from a second secret). Keep `signing-key.asc`
   and the revocation certificate gpg wrote to `$GNUPGHOME/openpgp-revocs.d/` offline, then
   delete `$GNUPGHOME`. Hosts check every update against this key until it expires: before
   then, extend it (`gpg --quick-set-expire FINGERPRINT 5y`), update the secret, run the workflow
   again, and run the installer again on each host to give it the extended key.
2. Store it as Actions secrets (Settings, Secrets and variables, Actions), or with the GitHub CLI:

   ```bash
   gh secret set CTRLPANEL_SIGNING_KEY < signing-key.asc
   gh secret set CTRLPANEL_SIGNING_PASSPHRASE          # only if the key has one; it asks
   ```

   Optionally set the repository variable `CTRLPANEL_MAINTAINER` ("Name <mail>") for the .deb's
   Maintainer field.
3. Turn on Pages with the workflow as its source: Settings, Pages, Build and deployment, Source:
   **GitHub Actions** [22].

Without the secret a release goes out unsigned, and without Pages the last job fails; either way
the package repositories are not published. If a release was made before both were set, run the
workflow by hand with its tag: that signs the release, then builds and publishes the repositories.

**Each release:** raise the version (Cargo.toml, then what `cargo test` names: the RPM spec,
the PKGBUILD, the docs) and merge it to `main`: the workflow tags the merge `vX.Y.Z` and
publishes everything. [.github/workflows/test.yml](../../.github/workflows/test.yml) tests every pull
request and commit on `main` before that: the unit tests, clippy, the oldest Rust supported, every
command-line form, and that every script parses (`sh packaging/check-scripts.sh`, to run by hand
too). Or tag a commit yourself and push the tag:

```bash
git tag v0.6.6 && git push origin v0.6.6
```

**The AUR** needs an account of your own with an SSH key. Each run puts `PKGBUILD`, `.SRCINFO`
and `ctrlpanel.install` for `ctrlpanel-bin` (the release binary, downloaded from the GitHub release) at
`https://truvis.github.io/AIP-LinuxControlPanel/aur/ctrlpanel-bin/`. The first time, and after
each release:

```bash
git clone ssh://aur@aur.archlinux.org/ctrlpanel-bin.git && cd ctrlpanel-bin
curl -fsSLO https://truvis.github.io/AIP-LinuxControlPanel/aur/ctrlpanel-bin/PKGBUILD
curl -fsSLO https://truvis.github.io/AIP-LinuxControlPanel/aur/ctrlpanel-bin/.SRCINFO
curl -fsSLO https://truvis.github.io/AIP-LinuxControlPanel/aur/ctrlpanel-bin/ctrlpanel.install
git add PKGBUILD .SRCINFO ctrlpanel.install && git commit -m "ctrlpanel-bin $(sed -n 's/^pkgver=//p' PKGBUILD)" && git push
```

**Try it without GitHub**, with a throwaway key and any web server: build the packages, then the
site, then serve it and point the installer at it.

```bash
sh packaging/release.sh
sh packaging/repo/sign-release.sh KEYDIR dist        # KEYDIR: signing-key.asc and, if needed, passphrase
sh packaging/repo/build-repos.sh -o site -u http://HOST:8000 KEYDIR dist
(cd site && python3 -m http.server 8000)
curl -fsSL http://HOST:8000/install.sh | sudo sh      # on a test machine
```

`build-repos.sh` needs docker or podman (`CONTAINER=podman`); behind a TLS-intercepting proxy,
`EXTRA_CA=FILE` gives the containers its CA. `tests/e2e/pkgrepo_sweep.py` runs the full test
on every distribution (see [tests/e2e/README.md](../tests/e2e/README.md)).

## Troubleshooting

| Symptom | Cause, fix |
|---|---|
| `doesn't run here: it needs glibc, and this system uses musl` | Alpine or another musl system: build from source |
| `doesn't run here (... version 'GLIBC_2.39' not found ...)` | the binary was built against a newer glibc than this system has (a local build, or `CTRLPANEL_HOST_GLIBC=1`): use the release binary, or build here |
| `package ctrlpanel-0.6.6-1.x86_64 does not verify: no signature` | RPM 6 with signatures enforced (Fedora 45): `sudo dnf install ./ctrlpanel-0.6.6-1.x86_64.rpm`, or import the publisher's key; `rpm -i --nosignature` only after checking SHA256SUMS |
| no man page after installing a package | the image skips documentation (Fedora's container images set `tsflags=nodocs` in `/etc/dnf/dnf.conf`); `ctrlpanel manpage \| man -l -` works anyway |
| `ctrlpanel: ... isn't the key this script was published with` | the key on the site isn't the one the installer carries: a deployment half-way (try again in a minute), or someone changed it; don't work around it |
| the release workflow's deploy says `Tag "vX.Y.Z" is not allowed to deploy to github-pages due to environment protection rules` | a run started by pushing a tag: the `github-pages` environment lets only `main` deploy. Add the tag pattern `v*` under Settings, Environments, github-pages, Deployment branches and tags, or release by merging the version bump to `main` instead |
| apt `NO_PUBKEY`, dnf `repomd.xml GPG signature verification error` or pacman `invalid or corrupted database (PGP signature)` for ctrlpanel | the repository is signed with a key the host doesn't have (the key was replaced or extended): run the installer again, which fetches the current key, after checking its fingerprint |
| `cannot execute binary file: Exec format error` | not x86_64 (a Raspberry Pi, an ARM server): build from source |
| `the panel needs a terminal` | stdin or stdout isn't a terminal (a pipe, `ssh host cmd` without `-t`); use `ssh -t`, or the commands |
| `TERM=dumb can't show the panel` | Emacs shells, some CI consoles; use a terminal emulator, or the commands |
| every change says it needs root | run with sudo; read-only otherwise |
| `the change history is readable by root only` | `history`, `rollback` and the panel's history need sudo (the backups can hold secrets) |
| `another ctrlpanel is applying or rolling back a change right now` | wait for the other one (it holds `/var/lib/ctrlpanel/lock`); ctrlpanel waits 15 seconds before saying this |
| the panel says a change was cut off part-way | it was killed or lost power mid-change: Security › history, `u` rolls back what was done, then check the step it names |
| `ctrlpanel` runs an old version | `which -a ctrlpanel`: an install in `/usr/local/bin` shadows the package in `/usr/bin`; remove one |
| no completions in zsh | `print -l $fpath`, and run `compinit` again (or start a new shell); with `--user`, add the `fpath=` line it printed |
| no completions in bash | bash-completion isn't installed, or a user file wasn't sourced: `source <(ctrlpanel completions bash)` works anywhere |
| auditd: `Error sending add rule data request (No such file or directory)` | `/var/lib/ctrlpanel` doesn't exist yet: `sudo install -d -m 0700 /var/lib/ctrlpanel` |

## References

1. NIST SP 800-218, Secure Software Development Framework 1.1, practices PS.2 and PS.3: https://csrc.nist.gov/pubs/sp/800/218/final
2. bash-completion README, FAQ: https://github.com/scop/bash-completion/blob/main/README.md
3. zsh source, the site-functions folders (`fixed_sitefndir` in configure.ac) and the default `$fpath` (Src/init.c): https://github.com/zsh-users/zsh/blob/master/configure.ac, https://github.com/zsh-users/zsh/blob/master/Src/init.c
4. fish, writing completions (where fish looks): https://fishshell.com/docs/current/completions.html
5. Debian Policy 9.1.2, site-specific programs: https://www.debian.org/doc/debian-policy/ch-opersys.html
6. pct(1): https://pve.proxmox.com/pve-docs/pct.1.html
7. cloud-init modules, write_files and runcmd: https://docs.cloud-init.io/en/latest/reference/modules.html
8. ssh(1), option -t: https://man.openbsd.org/ssh.1
9. sudoers(5), command arguments and env_reset: https://www.sudo.ws/docs/man/sudoers.man/
10. Vector journald source: https://vector.dev/docs/reference/configuration/sources/journald/
11. auditctl(8): https://man7.org/linux/man-pages/man8/auditctl.8.html
12. cargo-auditable, tools that read dependency data: https://github.com/rust-secure-code/cargo-auditable
13. GNU Guix, zsh configure flags (`--disable-site-fndir`): https://debbugs.gnu.org/db/41/41662.html
14. RPM 6.0.0 release notes, enforcing signature checking by default: https://rpm.org/releases/6.0.0
15. Fedora change, enforcing signature checking by default (Fedora 45): https://fedoraproject.org/wiki/Changes/Enforcing_signature_checking_by_default
16. Debian wiki, Instructions to connect to a third-party repository (keyrings, Signed-By, no trusted.gpg.d or apt-key): https://wiki.debian.org/DebianRepository/UseThirdParty
17. DNF configuration reference, `repo_gpgcheck` and `skip_if_unavailable`: https://dnf.readthedocs.io/en/latest/conf_ref.html
18. Debian wiki, repository format, Date and Valid-Until: https://wiki.debian.org/DebianRepository/Format
19. GitHub, security hardening for GitHub Actions, pinning actions to a full-length commit SHA: https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions
20. GitHub Pages limits: https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits
21. About releases (file size limit): https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases
22. GitHub, configuring a publishing source for a Pages site (GitHub Actions): https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site
