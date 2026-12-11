# Deploying ctrlpanel

How to get ctrlpanel 0.6.0 onto one machine or a fleet, keep it current, feed its audit trail to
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
- [Upgrade, roll back, remove](#upgrade-roll-back-remove)
- [Publishing a release](#publishing-a-release)
- [Troubleshooting](#troubleshooting)

## Quick start

From source, in one line on any machine (it installs what's missing, builds and installs; see
the README's [Quick start](https://github.com/Truvis/AIP-LinuxControlPanel#quick-start) and
[packaging/bootstrap.sh](../packaging/bootstrap.sh)):

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh) | sh
```

From the unpacked release:

```bash
cd ctrlpanel-rs
(cd dist && sha256sum -c SHA256SUMS)          # every file in the release
sudo sh packaging/install.sh                  # binary, man page, completions under /usr/local
sudo ctrlpanel                                # the panel
```

Or with the package for your system:

```bash
sudo apt install ./dist/ctrlpanel_0.6.0-1_amd64.deb      # Debian, Ubuntu, Proxmox VE
sudo dnf install ./dist/ctrlpanel-0.6.0-1.x86_64.rpm     # RHEL, AlmaLinux, Rocky, Fedora
```

fish: the same lines work, except `(cd dist && sha256sum -c SHA256SUMS)`, which in fish is
`cd dist; and sha256sum -c SHA256SUMS; cd ..`. macOS and Windows: not supported (ctrlpanel reads
/proc, /sys and systemd); copy the release to the Linux machine and run it there.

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
| Network, firewall | ip, resolvectl; ufw, firewall-cmd or nft |
| Storage | lsblk, findmnt, mount |
| Users | usermod (lock, unlock) |
| Packages | apt-get and dpkg-query, dnf and rpm, or pacman and checkupdates; unattended-upgrade |
| Hardening fixes | sshd, visudo, sysctl, modprobe, augenrules, auditctl, ssh-keygen |
| Boot entries, kernel command line | grub-editenv or grub2-editenv, update-grub or grub-mkconfig, grubby, bootctl, proxmox-boot-tool |
| VMs and containers | qm, pct, ha-manager, virsh, lxc or incus, docker, podman |
| Clean-up | the package manager, paccache, journalctl, systemd-tmpfiles, docker or podman, snap |
| Audit trail | logger (util-linux) |

## Get and verify a release

A release is one archive with the source and a `dist/` folder:

| File | What |
|---|---|
| `ctrlpanel-x86_64-linux-gnu` | the binary: every crate compiled in, needs only glibc 2.17 or newer, stripped, with a build id |
| `ctrlpanel_0.6.0-1_amd64.deb` | Debian package (`/usr/bin`, man page, completions, docs) |
| `ctrlpanel-0.6.0-1.x86_64.rpm` | RPM package, the same files |
| `ctrlpanel-rs-0.6.0.tar.gz` | the source, for the Arch PKGBUILD or your own build |
| `ctrlpanel.cdx.json` | the SBOM (CycloneDX 1.6): the 82 crates the build compiles, procedural macros included |
| `THIRD-PARTY-LICENSES.txt` | the licenses of those crates |
| `SHA256SUMS` | checksums of all of the above |

Check before installing. NIST's Secure Software Development Framework asks software producers to
give acquirers a way to verify release integrity (SP 800-218, practice PS.2) [1]. SHA256SUMS is
that information; if the publisher also signs it, check the signature first:

```bash
cd dist
sha256sum -c SHA256SUMS                       # each line must say OK
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity=releases@example.org --certificate-oidc-issuer=https://accounts.example.org
# or, for a minisign key:  minisign -Vm SHA256SUMS -p ctrlpanel.pub
grype sbom:./ctrlpanel.cdx.json                # optional: known vulnerabilities in the crates
```

`install.sh`, the Ansible playbook and the cloud-init example check SHA256SUMS themselves and
refuse a binary that doesn't match.

## Install: pick one way

| Way | For | Files go to | Upgrade | Remove |
|---|---|---|---|---|
| [install.sh](#installsh) | any distribution | `/usr/local` (or `--prefix`, or `--user` for `~/.local`) | run it again | `--uninstall` (keeps the history), `--purge` |
| [.deb](#deb-and-rpm) | Debian, Ubuntu, Proxmox VE | `/usr` | `apt install ./newer.deb` | `apt remove` (keeps), `apt purge` |
| [.rpm](#deb-and-rpm) | RHEL, AlmaLinux, Rocky, Fedora | `/usr` | `dnf install ./newer.rpm` | `dnf remove` (keeps the history) |
| [PKGBUILD](#arch-and-cachyos) | Arch, CachyOS | `/usr` | build the new one | `pacman -R ctrlpanel` |
| [the binary alone](#just-the-binary) | one-off machines, containers | anywhere | copy again | delete it |
| [from source](#from-source) | other architectures, musl | your choice | rebuild | |

All of them install the same three things: the binary, its man page, and completions for
bash, zsh and fish. The man page and completions are also built into the binary
(`ctrlpanel manpage`, `ctrlpanel completions bash|zsh|fish`), so they always match it.

### install.sh

```bash
sudo sh packaging/install.sh                      # /usr/local, for everyone
sh packaging/install.sh --user                    # ~/.local, just you, no root
sudo sh packaging/install.sh --prefix /opt/ctrlpanel
sudo sh packaging/install.sh --dry-run            # what it would do
sudo sh packaging/install.sh --uninstall          # remove; keep /var/lib/ctrlpanel
sudo sh packaging/install.sh --purge              # remove and delete the history (asks first)
```

What it does, in order: refuses anything but Linux; finds the binary (`dist/`, or
`target/release/` after a build, or `--bin FILE`); checks it against SHA256SUMS and stops if it
doesn't match; runs it once (`--version`) and, if that fails, shows the loader's error (a glibc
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

### .deb and .rpm

```bash
sudo apt install ./dist/ctrlpanel_0.6.0-1_amd64.deb
sudo apt remove ctrlpanel        # keeps /var/lib/ctrlpanel (the change history and its backups)
sudo apt purge ctrlpanel         # deletes it too

sudo dnf install ./dist/ctrlpanel-0.6.0-1.x86_64.rpm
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
`sh packaging/rpm/build-rpm.sh` (needs rpmbuild); set `MAINTAINER="Name <mail>"` for the .deb.
To serve them from your own repository, add the .deb to an aptly or reprepro repository, or the
.rpm to a folder you index with createrepo_c, and install with plain `apt install ctrlpanel` or
`dnf install ctrlpanel`.

### Arch and CachyOS

```bash
sh packaging/make-source-tarball.sh               # writes the tarball and its sum into packaging/arch
cd packaging/arch && makepkg -si
```

The PKGBUILD builds from source with your toolchain (`cargo fetch --locked`, then
`cargo build --frozen --release`, `cargo test --frozen`) and installs the same files under
`/usr`, plus the licenses of the compiled crates in `/usr/share/licenses/ctrlpanel`. fish users
on CachyOS get completions from `/usr/share/fish/vendor_completions.d`. The tarball is
reproducible, so its checksum only changes with the source; the copy of the PKGBUILD inside it
says `SKIP`, because no file can hold its own checksum. Checked by running the PKGBUILD's
prepare, build, check and package steps the way makepkg does, on Ubuntu; not yet built with
makepkg on Arch itself.

### Just the binary

For a container, a rescue system, or a machine you won't keep it on:

```bash
scp dist/ctrlpanel-x86_64-linux-gnu host:/tmp/ctrlpanel
ssh -t host 'sudo install -m 0755 /tmp/ctrlpanel /usr/local/bin/ctrlpanel && sudo ctrlpanel'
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

```bash
for h in web01 db01; do
  scp -r dist packaging "$h":/tmp/ctrlpanel-release/ &&
  ssh -t "$h" 'sudo sh /tmp/ctrlpanel-release/packaging/install.sh && rm -rf /tmp/ctrlpanel-release'
done
```

## What ends up on a host

| Path | From | Notes |
|---|---|---|
| `/usr/local/bin/ctrlpanel` or `/usr/bin/ctrlpanel` | install.sh, or a package | root:root 0755; not setuid |
| `.../man/man1/ctrlpanel.1` | the same | `man ctrlpanel` |
| bash, zsh and fish completions | the same | see the table above |
| `/var/lib/ctrlpanel/` | created at install, or at the first change | 0700, root only |
| `/var/lib/ctrlpanel/changes/ID/` | each change | manifest and the originals of changed files (can hold secrets) |
| `/var/lib/ctrlpanel/changes.log`, `lock` | changes | JSON lines; one change at a time |
| journal entries, `SYSLOG_IDENTIFIER=ctrlpanel` | each change | see below |
| `ctrlpanel-*-revert-*.timer` | firewall or SSH-server changes, for 180 seconds | gone once kept or rolled back |

When ctrlpanel isn't running, nothing of it runs: no service, no network listener, and no timer
other than a revert timer in the 180 seconds after a firewall or SSH-server change.

## Running it safely

- **Over SSH**, allocate a terminal: `ssh -t` forces one, for screen-based programs such as the
  panel [8].
- **Use tmux or screen** for long changes (package upgrades) on links that drop. If the
  connection drops anyway, a change in progress finishes and is recorded before ctrlpanel exits.
- **Firewall and SSH-server changes** ask to be kept within 180 seconds, also with `--yes`; a
  transient systemd timer rolls them back if the confirmation never comes (for example because
  the change cut you off).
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

A firewall change, or stopping the SSH server or networking, must be confirmed within 180
seconds. Confirming logs `kept`. If the session is lost instead, a systemd timer undoes the
change without ctrlpanel, so no ctrlpanel event follows `applied`. systemd logs the timer's
service (`UNIT=ctrlpanel-fw-revert-*` or `ctrlpanel-startup-revert-*`), and `ctrlpanel history`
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
lost and the timer undid it; sshd configuration edits use `UNIT=ctrlpanel-keep-*`), a change outside a maintenance window, an actor that isn't an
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

## Upgrade, roll back, remove

**Upgrade** the same way you installed: run install.sh again (it says "upgraded A -> B"),
`apt install` or `dnf install` the newer package, or build the new PKGBUILD. The change history
stays, and newer versions read records written by older ones (new fields have defaults).
install.sh, dpkg and rpm put the new binary in place with a rename, so a ctrlpanel that is
running keeps working while it is replaced.

**Roll back changes** with ctrlpanel itself (`ctrlpanel rollback ID|latest`, or Security ›
history in the panel), before removing it if you want them undone. Removing ctrlpanel doesn't
undo anything it changed.

**Go back to an older ctrlpanel** by installing the older release the same way (install.sh
says "downgraded A -> B"). Releases before 0.4.2 can't print their man page and completions,
so install.sh installs them without, and removes the newer ones. Older versions can read newer
records, but only 0.4.1 and later show interrupted changes.

**Remove**: `install.sh --uninstall`, `apt remove`, `dnf remove` or `pacman -R` remove the
program and keep `/var/lib/ctrlpanel`, so the history and its backups survive a reinstall.
`install.sh --purge` and `apt purge` delete it as well, after which those changes can't be
rolled back (the journal entries stay). With rpm and pacman, delete it by hand:
`sudo rm -rf /var/lib/ctrlpanel`.

## Publishing a release

For whoever builds the releases: `sh packaging/release.sh` runs the unit tests, builds the
glibc 2.17 binary with cargo-zigbuild, the .deb, the .rpm, the source tarball, the SBOM and the
license list, and writes SHA256SUMS over all of them. It refuses a binary that asks for glibc
symbols newer than 2.17 (it reads them with objdump), so a release can't quietly require the
build machine's glibc. cargo-zigbuild finds zig on PATH or as the ziglang Python package
(`pip install cargo-zigbuild ziglang`); without it, release.sh stops, unless
`CTRLPANEL_HOST_GLIBC=1` asks for a binary built against this machine's glibc, which then runs
only where glibc is at least as new.

Then sign. Signing the .rpm changes its bytes, so do it first and write SHA256SUMS again:

```bash
rpmsign --addsign --define "_gpg_name KEY-FINGERPRINT" dist/ctrlpanel-0.6.0-1.x86_64.rpm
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
the 156 that Cargo.lock allows, including optional backends that never get built, and
`packaging/sbom.py` keeps the 82 that `cargo tree` says the build uses (the procedural macros
among them run during the build and leave no code of their own behind). Tools that read SBOMs or scan the
binary: cargo audit, Syft, Trivy and Grype [12].

## Troubleshooting

| Symptom | Cause, fix |
|---|---|
| `doesn't run here: it needs glibc, and this system uses musl` | Alpine or another musl system: build from source |
| `doesn't run here (... version 'GLIBC_2.39' not found ...)` | the binary was built against a newer glibc than this system has (a local build, or `CTRLPANEL_HOST_GLIBC=1`): use the release binary, or build here |
| `package ctrlpanel-0.6.0-1.x86_64 does not verify: no signature` | RPM 6 with signatures enforced (Fedora 45): `sudo dnf install ./ctrlpanel-0.6.0-1.x86_64.rpm`, or import the publisher's key; `rpm -i --nosignature` only after checking SHA256SUMS |
| no man page after installing a package | the image skips documentation (Fedora's container images set `tsflags=nodocs` in `/etc/dnf/dnf.conf`); `ctrlpanel manpage \| man -l -` works anyway |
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
