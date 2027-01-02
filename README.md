<p align="center"><img src="ctrlpanel-rs/assets/wordmark.svg" alt="ctrlpanel: AIP Linux Control Panel" width="560"></p>

# AIP Linux Control Panel

**ctrlpanel**: a Linux control panel for the terminal. It shows the system's internals in one
place and runs every change through a single engine that previews it, validates it, records it
and can roll it back.

![The Security section: 191 hardening checks with evidence, rationale and CIS/STIG references](ctrlpanel-rs/screenshots/18-security.png)

| At a glance | |
|---|---|
| **Version** | 0.7.0 |
| **Language** | Rust 2024 edition, Rust 1.88 or newer, [ratatui](https://ratatui.rs) on a patched crossterm |
| **Runs on** | Linux with systemd, tested on every release it supports: Debian 12 and 13; Ubuntu 22.04, 24.04 and 26.04; AlmaLinux 8, 9 and 10; Rocky 8; CentOS Stream 9 and 10; Fedora 41 and 44; Amazon Linux 2023; Arch. The command line also runs in containers without systemd (19 images, CentOS 7 and Debian 11 among them); on the end-of-life CentOS 7 and Stream 8 the repository catalog points the dead mirrors at vault.centos.org |
| **Footprint** | one binary of about 21 MB (7 MB to download as a .deb or .rpm); no daemon, no agent, no listening port (unless you turn on the network monitor, a systemd timer that takes one sample a minute, or its Prometheus endpoint, a systemd socket on 127.0.0.1 unless told otherwise) |
| **Privilege model** | read-only without root; changes need `sudo` |
| **License** | MIT |

The source lives in [`ctrlpanel-rs/`](ctrlpanel-rs/). This page explains why the tool exists and
how it works. The full reference (every key, command, check and limit) is
[`ctrlpanel-rs/README.md`](ctrlpanel-rs/README.md).

## Contents

- [Quick start](#quick-start)
  - [Update](#update)
  - [The package by hand](#the-package-by-hand)
  - [From source](#from-source)
- [Install step by step](#install-step-by-step)
- [Why this exists](#why-this-exists)
- [What you get](#what-you-get)
- [How it works](#how-it-works)
  - [Architecture](#architecture)
  - [The read path](#the-read-path)
  - [The write path: one change engine](#the-write-path-one-change-engine)
  - [Lockout protection](#lockout-protection)
  - [Untrusted input](#untrusted-input)
  - [The hardening audit](#the-hardening-audit)
  - [Persistence, loader hijacks and rootkit indicators](#persistence-loader-hijacks-and-rootkit-indicators)
  - [Audit trail and SIEM](#audit-trail-and-siem)
- [Screenshots](#screenshots)
- [Build and run](#build-and-run)
  - [Common commands](#common-commands)
  - [Keys](#keys)
- [Platform support](#platform-support)
- [Known limits](#known-limits)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [About](#about)

## Quick start

**One line** installs the newest release on x86-64 with glibc 2.17 or newer, which is nearly every
server and PC. Nothing is compiled:

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh) | sh
```

Then `sudo ctrlpanel`. Run the line as your normal user: it uses `sudo` only for the installing
itself (as root it needs none). It takes the .deb with apt on Debian, Ubuntu and Proxmox VE, the
.rpm with dnf on RHEL, AlmaLinux, Rocky and Fedora, and on Arch and any other distribution the
binary with its man page and completions under `/usr/local`. Each download is checked against the
release's `SHA256SUMS` before it is used. Releases aren't signed, so that finds a damaged download,
not a release somebody else replaced.

**Upgrade** with the same line. It says "installed already" when there is nothing newer, and an
install under `/usr/local` is upgraded there.

**Other ways to install.** Options go after `sh -s --`:

```bash
# try it: download, check, open the panel, and delete it again. Installs nothing
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --run
```

```bash
# the same for one command: a read-only audit
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --run audit
```

```bash
# for yourself alone, under ~/.local, without root
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --user
```

```bash
# remove it. The change history in /var/lib/ctrlpanel stays
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh | sh -s -- --uninstall
```

| You want | Way |
|---|---|
| to read the script before it runs | `curl -fsSLO https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh && less get.sh && sh get.sh` |
| a certain version, or to go back to an older one | `--version X.Y.Z` |
| `/usr/local` instead of the package | `--local` |
| to install the package yourself | [below](#the-package-by-hand) |
| ARM and other architectures, Alpine and other musl systems, or your own build | [from source](#from-source), one line too |
| a machine without internet access | download the package elsewhere and copy it over, or [just the binary](ctrlpanel-rs/docs/DEPLOY.md#just-the-binary) |
| many machines | [Ansible, cloud-init, Proxmox, SSH](ctrlpanel-rs/docs/DEPLOY.md#many-machines) |
| a pacman package | [the PKGBUILD](ctrlpanel-rs/docs/DEPLOY.md#arch-and-cachyos) |

**Ways to run it:**

| Command | What it does |
|---|---|
| `sudo ctrlpanel` | the panel, with everything |
| `ctrlpanel` | the panel without root: read-only. `y` in its Root needed box starts it again as root |
| `sudo ctrlpanel --dry-run` | the panel, where every change stops at its preview |
| `ssh -t HOST sudo ctrlpanel` | the panel on another machine; `-t` gives it a terminal |
| `sudo ctrlpanel audit`, `ctrlpanel --help` | one job in the shell, for scripts too: [Command line](ctrlpanel-rs/README.md#command-line) |
| `sudo ctrlpanel autostart on USER` | opens the panel whenever USER logs in over SSH (`autostart off` stops it) |

### Update

Update it the way you installed it. The change history in `/var/lib/ctrlpanel` stays, and a panel that
is open keeps working until you close it. `ctrlpanel --version` says what is installed; the
[releases page](https://github.com/Truvis/AIP-LinuxControlPanel/releases) names the newest.

| Installed with | Update |
|---|---|
| the one line | the same line again |
| the one line with `--user` | `curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh \| sh -s -- --user` |
| the one line with `--run` | nothing to do: it fetches the newest release each time |
| the .deb or .rpm by hand | the one line, which finds the package and updates it; or [the newer package](#the-package-by-hand) with `sudo apt install ./FILE` or `sudo dnf install ./FILE` |
| `install.sh` and the downloaded files, or the binary copied to `/usr/local/bin` | the one line, which updates it there; or the same steps with the newer files |
| the line that builds [from source](#from-source) | that line again, with the options the install had |
| a clone you built yourself | in `ctrlpanel-rs/`: `git pull && cargo build --release --locked && sudo sh packaging/install.sh --bin target/release/ctrlpanel` |
| the PKGBUILD, Ansible, cloud-init, Proxmox containers, SSH | [the commands for each](ctrlpanel-rs/docs/DEPLOY.md#update) |

### The package by hand

```bash
# Debian, Ubuntu, Proxmox VE
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.7.0/ctrlpanel_0.7.0-1_amd64.deb
sudo apt install ./ctrlpanel_0.7.0-1_amd64.deb
```

```bash
# RHEL, AlmaLinux, Rocky, Fedora
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.7.0/ctrlpanel-0.7.0-1.x86_64.rpm
sudo dnf install ./ctrlpanel-0.7.0-1.x86_64.rpm
```

```bash
# Arch, and any other distribution: the binary, installed with its man page and completions
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.7.0/ctrlpanel-x86_64-linux-gnu
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.7.0/ctrlpanel-rs-0.7.0.tar.gz
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.7.0/SHA256SUMS
tar xzf ctrlpanel-rs-0.7.0.tar.gz
sudo sh ctrlpanel-rs/packaging/install.sh --bin ./ctrlpanel-x86_64-linux-gnu
```

A system without curl can download with `wget ADDRESS`. **Upgrade** by installing the newer version
the same way; the [releases page](https://github.com/Truvis/AIP-LinuxControlPanel/releases) has every
version. To check a download, fetch the release's `SHA256SUMS` into the same folder and run
`sha256sum --ignore-missing -c SHA256SUMS`. More, and removal:
[Deploying ctrlpanel](ctrlpanel-rs/docs/DEPLOY.md#install-pick-one-way).

### From source

One line as well. It works out your distribution, installs whatever is missing (git,
curl, a C compiler, CA certificates, and Rust 1.88 or newer through rustup when the machine has
no Rust that new), clones this repository, builds ctrlpanel and installs it with its man page
and shell completions:

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh) | sh
```

Then `sudo ctrlpanel`, or on RHEL, AlmaLinux and Rocky `sudo /usr/local/bin/ctrlpanel`: their sudo
doesn't look in `/usr/local/bin` (packages install to `/usr/bin`, where it does). Run the line as your
normal user: it uses `sudo` only to install
packages and the result (as root it needs none). Options go after `sh -s --`, as in
`... | sh -s -- --user`: `--user` installs under `~/.local`, `--ref TAG` builds a branch or tag,
`--dir DIR` picks where the clone goes, `--dry-run` says what it would do and changes nothing.

**Upgrade** a ctrlpanel built this way with the same line. It finds the clone in
`~/AIP-LinuxControlPanel`, fetches the newest `main`, rebuilds, and replaces the binary, man
page and completions; install.sh says "upgraded A -> B" ("reinstalled" when the version number
hasn't moved). Give it the options the install had, or the upgrade goes somewhere else:
`| sh -s -- --user` for a `~/.local` install (otherwise a second copy lands in `/usr/local` and the
old one in `~/.local/bin` may still come first on `PATH`), and `--dir DIR` for a clone that isn't in
`~/AIP-LinuxControlPanel`, such as one made by hand in
[Install step by step](#install-step-by-step). The install prints the exact options to repeat
at its end.

To read the script before it runs:

```bash
curl -fsSLO https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh && less bootstrap.sh && sh bootstrap.sh
```

It is [`ctrlpanel-rs/packaging/bootstrap.sh`](ctrlpanel-rs/packaging/bootstrap.sh), and the
steps it takes are written out below in [Install step by step](#install-step-by-step).
Tested from bare containers (nothing installed beforehand) of Ubuntu 22.04, 24.04 (as a user
with sudo) and 26.04, Debian 12 (and run again, as an upgrade) and 13, AlmaLinux 8, 9 (with
`--user`) and 10, Fedora 44 and Arch: each one installed what it lacked, built ctrlpanel and
installed a working binary; the wget fallback ran on a Debian 12 with no curl.

## Install step by step

To build it yourself, or on an architecture releases aren't made for: clone, build, install. It takes
a few minutes, most of it the release build. Build as your normal user and install with `sudo`:
rustup puts cargo in your home directory, where root's `PATH` won't find it.

**1. Build tools and git** (one block, for your distribution):

```bash
# Debian, Ubuntu, Proxmox VE
sudo apt-get update && sudo apt-get install -y git curl build-essential
```

```bash
# RHEL, AlmaLinux, Rocky, Fedora (curl is already there)
sudo dnf install -y git gcc
```

```bash
# Arch, CachyOS
sudo pacman -S --needed git curl base-devel
```

**2. Rust 1.88 or newer.** Distribution packages are often older, so use rustup unless
`rustc --version` already says 1.88+ (with an older rustup install, run `rustup update`):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
```

```bash
. "$HOME/.cargo/env"
```

**3. Clone, build, install, run:**

```bash
git clone https://github.com/Truvis/AIP-LinuxControlPanel.git
cd AIP-LinuxControlPanel/ctrlpanel-rs
cargo build --release --locked
sudo sh packaging/install.sh --bin target/release/ctrlpanel
```

```bash
sudo ctrlpanel
```

That installs `/usr/local/bin/ctrlpanel`, the man page and bash/zsh/fish completions. Without
root, `sh packaging/install.sh --user --bin target/release/ctrlpanel` installs under `~/.local`
instead (the panel is then read-only until run with sudo).

**Without root** the panel opens read-only: what a normal account can read is shown, and what it
can't says so ("root needed: it is another user's process", "unknown without root") rather than
an error number or an empty list. Anything that changes the system opens a Root needed box, as
does a click on the read-only label in the header:
- `y` restarts the panel as root with sudo, or doas, which asks for the password in the
  terminal;
- if it refuses (a wrong password, an account it doesn't allow), the read-only panel comes back
  and says why;
- where the session has no terminal of its own (started by `su -c` or `setsid`), sudo can't ask
  for a password: the box says so, and `y` works only where none is needed;
- with neither installed, the box says to log in as root.

Every section and tab has been opened as a normal user with no screen showing a raw error.

**Other hosts:** build once and push the binary with `install.sh`, which needs nothing else from
the tree. The binary needs the target's glibc to be the build machine's or newer, so build on
the oldest distribution you run, or make a glibc 2.17 build as the releases are (see
[Build](#build)):

```bash
scp target/release/ctrlpanel packaging/install.sh admin@host:/tmp/
ssh -t admin@host 'sudo sh /tmp/install.sh --bin /tmp/ctrlpanel && rm /tmp/install.sh /tmp/ctrlpanel'
```

**Update** it with `git pull`, then build and install as above; the whole line is under
[Update](#update). **Remove** it (`--purge` also deletes the change history):

```bash
sudo sh packaging/install.sh --uninstall
```

Already root (or no `sudo` on the machine)? Leave `sudo` out of the install commands:
`sh packaging/install.sh --bin target/release/ctrlpanel`. If an install line fails, the
installed `ctrlpanel` is still the old build; `ls -l /usr/local/bin/ctrlpanel` shows when it was
installed.

## Why this exists

Administering a Linux host well means holding a lot of state in your head, and most of the
tools that change that state give you no safety net. ctrlpanel was built to close five gaps.

**1. The state is scattered.** "What starts on this machine?" is a question with more than
twenty answers: systemd units and timers, template instances, SysV scripts, cron, `@reboot`,
anacron, `at`, `rc.local`, `modules-load.d`, systemd generators, udev rules, `/etc/ld.so.preload`,
`profile.d`, `sshrc`, motd scripts, NetworkManager dispatcher and cloud-init hooks, lingering
users, desktop autostart, and VMs and containers with a restart policy. Those are the same places
MITRE ATT&CK lists under [Persistence (TA0003)](https://attack.mitre.org/tactics/TA0003/), and
each has its own file format and precedence rules. ctrlpanel reads all of them into one view, and
does the same for processes, services, sockets, mounts, accounts, packages and the kernel.

**2. Changes are fire-and-forget.** The usual workflow is edit, reload, hope. There is no
preview, no automatic undo when the new config fails validation, and no record of who changed
what. On a remote host, one bad `sshd_config` edit or a firewall enabled without the SSH port
open locks you out.

**3. Audit and remediation live in different tools.** Compliance scanners report and leave the
fixing to you; configuration management fixes, but needs an inventory, a pipeline and a
playbook. On a single host over SSH (an incident, a lab, a Proxmox node, a box you just
inherited) you want both, with the safety guarantees of configuration management.

**4. Web panels add attack surface.** A browser-based control panel is another listening
service, another session store and another authentication path on every host. ctrlpanel is a
terminal UI that runs inside the SSH session you already have. Nothing listens and nothing runs
when you are not using it, unless you turn its network monitor on, and without root it cannot
change the system.

**5. The tool has to be trustworthy on a host that may not be.** An admin tool reads text an
attacker can write all day: unit descriptions, log lines, file names, process command lines. It
must not hand that text to a shell or let it drive the terminal, and on a possibly compromised
host it should not trust libc to tell it the truth.

The design principles that follow from that:

| Principle | How ctrlpanel applies it |
|---|---|
| One path for every write | Every change, from restarting a service to a hardening fix, is a `Plan` executed by `src/engine.rs`. Nothing in the collectors (`src/sys/`) changes the system by itself. |
| Fail safe | A failed validation, verification or reload undoes the completed steps in reverse. Lockout-prone changes revert on their own unless you confirm them. |
| Least privilege | Read-only without root. Environment variable values are hidden in process details; files that look like private keys are listed but never shown or edited. |
| A clean root environment | As root, PATH is set to the standard secure list and the variables that make programs load code from elsewhere (`LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV`, `NODE_OPTIONS`...) are removed before any tool runs, so a PATH or interpreter path kept from a user by `su` or `sudo -E` can't put a planted `systemctl` or Python module in front of root (CWE-426, CWE-427); the umask is 022; settings go to root's own home, never a user's. `tests/e2e/root_env.sh` plants programs and checks none runs. |
| No link games | Modes and owners change through a file opened with `O_NOFOLLOW` (`fchmod`, `fchown`), so a symbolic link swapped in where a user can write can't redirect a change made as root (CWE-59). A system profile is loaded as root only when it and its directory are root's alone. |
| Complete audit trail | An undo manifest per change, a JSON-lines log, and a structured journal entry for every applied, kept, failed or rolled back change. |
| Defense in depth | Validate (`sshd -t`), then verify the effective value (`sshd -T`), then reload; cross-check `/proc` and loader state with direct system calls. |
| No shell lines | Commands run as argv vectors; arguments with control characters are refused. |

## What you get

Seventeen fixed sections plus one section per piece of server software found on the host. Jump
with a section's key or a click, cycle with `Tab`, move between the sidebar and the content with ← and →,
filter any list in its toolbar (or with `/`), sort by clicking a column header, `?` for the
guide to the page and its keys.
Everything on screen is clickable: tabs, rows (a double click opens one), column headers,
toggles, the hint bar's keys and every dialog button.

| Key | Section | What you see | What you can do |
|---|---|---|---|
| 1 | Dashboard | host, OS, uptime, load, CPU per core, memory, pressure stall (PSI), throughput, disks, temperatures (CPU, NVMe, SATA, thermal zones, batteries, NVIDIA GPUs, the BMC's sensors over IPMI, and SMART for drives with no sensor of their own) each judged good, warm, hot or critical against its own hardware's limits, and SMART health, pending updates, who is logged in now (terminal, address, idle time, what runs in the foreground), recent logins, failed SSH logins, failed units, hardening score, recent changes (ctrlpanel's and the package manager's), recent journal errors, disk I/O per disk with sparklines, activity (context switches, new processes, running and blocked tasks), language and time sync | set host name, time zone, NTP, language and keyboard layout; reboot or power off now or at a time (a scheduled one is cancelled by rolling it back); see whether a reboot is required and restart the services still running replaced libraries; click a line to open its section |
| 2 | Processes | CPU, memory, threads; per process: executable, cgroup, every namespace (flagged when it differs from PID 1), capabilities, seccomp, NoNewPrivs, open files, sockets. A SIGNS column flags processes that hide what they are: a user process named like a kernel thread, a program running from memory, a temporary directory or a deleted file, raw or packet sockets (BPFDoor-style backdoors). Disk I/O: which processes read and write storage now (also a click on the Dashboard's Disk I/O panel). Tree: every process under its parent for triage, with user, age, CPU, memory, listening ports, remote hosts, signs, threads, disk rates, open files and sockets; Enter for everything, including the chain of parents and the raw /proc files | TERM, KILL, HUP, freeze and resume, any signal; set priority (nice), scheduling policy, I/O class, CPU affinity, OOM adjustment and the open-files limit, each undone by the old value; open the scripts and files it refers to; "Suspicious only" |
| 3 | Services | services, timers, sockets, enablement, `systemd-analyze security` exposure score, unit file and drop-ins | start, stop, restart, enable, disable, edit the unit or an override drop-in (as `systemctl edit`), a unit's newest journal entries; saving a file a running service reads offers to restart it; set resource limits (memory, CPU, tasks, nice, open files) |
| 4 | Startup | everything that starts at boot, at login or on a schedule (see above), VMs and containers, boot time, critical chain, boot entries, kernel command line | enable or disable any item, mask, set guest boot order, default target, default boot entry, GRUB timeout, kernel parameters; create a scheduled job as a systemd timer or a cron.d entry |
| 5 | Logs | where logs go and what goes in: the journal (where it is kept, its size, every setting and where it comes from), the syslog daemon and whether it gets the journal, what is sent off the host, auditd and its rules in words, every log file with what writes it, which process has it open and how it is rotated, and which programs log how much; the journal itself, queried by boot, priority, unit, program, time and text; Forwarding: every way logs leave the machine | Enter for a file's rules and rotation; every field of a journal entry; presets for errors this boot and the previous one; Crashes: core dumps with `coredumpctl info`; Forwarding: send a copy to a collector with rsyslog (UDP, TCP or TLS) or upload the journal, a test message |
| 6 | Network | interfaces and the tool that configures each (NetworkManager, netplan, systemd-networkd, ifupdown, ifupdown2), listening sockets with owner and exposure, routes, DNS, firewall, every firewall rule by interface as OPNsense lays them out (the rules that name no interface, then each interface's, per direction in the order checked, with who made each: ctrlpanel, wg-quick's PostUp, the saved rules file, Docker, ufw, firewalld); Connections: every connection live, as it opens, moves data and closes, with its program and container, and Traffic: the same added up by program (asked from the kernel; `s` looks closer: protocols, sites, bytes of UDP and the program of the shortest ones); Tools (ping, route, DNS, TCP port); the process tree limited to processes with sockets; Forwarding: port forwards and masquerading; Diagnose: an interface checked layer by layer, and next to it a speed test, the path hop by hop, every interface side by side, a LAN test, live rates, TCP health and the past runs; the network monitor, off until you turn it on: Usage, Alerts, and Egress (which program connects where); Capture: packets with the program they belong to; where an address is (GeoIP) and who holds it (WHOIS) | set IPv4, IPv6, DNS, MTU and static routes in a form, or edit the file behind them; make a bridge or a bond; add, edit or delete firewall rules and port forwards (every interface and firewall change waits to be kept); turn the monitor on and add alert rules; save a capture as a pcap file; edit /etc/hosts; the same from the shell with `ctrlpanel net` and `ctrlpanel fw` |
| 7 | Storage | mounts, inode use, block devices, a space browser, `/etc/fstab`, LVM volume groups and volumes, swap; Disks: a map of each disk's partitions and free space; Disk health: each drive's SMART data (its own verdict, temperature, bad sectors, wear, self-tests, every attribute and log); Automount (autofs); RAID: md arrays, their members and rebuilds; Btrfs: space, error counters, scrubs and snapshots; Backups: the jobs found for restic, borg and others, and whether they succeed; Network disks (NBD and iSCSI); Shares: what is served over NFS and SMB and what is mounted from other machines | add or remove fstab entries (checked with `findmnt --verify`), mount, grow a logical volume and its file system, add a swap file; create a partition table, add, format, mount, unmount or delete partitions (typed confirmation; the old table is saved so a rollback restores it); start or abort a drive's self-test, turn SMART on, load drivetemp for live SATA temperatures; check or repair an array, take out or add a disk; scrub or balance a btrfs file system, make a snapshot; run a backup job now; connect a network disk; the same from the shell with `ctrlpanel disk`, `smart`, `pv`, `vg`, `lv`, `autofs`, `raid`, `btrfs`, `backups`, `netdisk` and `shares` |
| 8 | Users | accounts, password state, privileged groups, sudo rules, SSH keys, key pairs (each account's private keys: fingerprint, passphrase or not, permissions, where they log in here; the host keys), recent and failed logins, fail2ban bans, the login environment (limits, /etc/environment, profile.d); Directory: where accounts come from, and SSSD's domains | add, delete, lock, unlock, set groups and shell; set a password (through `passwd`, so the panel never sees it), password aging and account expiry, reset failed logins; add and remove SSH keys (never the one your session used) and fix their permissions; make a key pair (ssh-keygen asks for the passphrase, so the panel never sees it), import one by paste, copy the public key, export a copy of the private key, set its passphrase, delete it; unban an address; edit or add a limits or profile.d file; join an LDAP directory through SSSD, or leave it |
| 9 | Packages | pending updates (security flagged), installed packages, search, every repository with its signing key, a catalog of each distribution's own and common third-party repositories (CentOS Stream and CentOS 7 too, with EPEL); Recommended: tools that let the panel show more, and which are missing; Flatpak remotes and apps | refresh, upgrade (the metadata refreshed and what it will do shown first: held, phased and kept-back packages named), security-only upgrade, full upgrade (dist-upgrade, distro-sync: removals listed first), fix an interrupted install, install, remove, install a package file from this machine, hold a package at its version, turn a repository on or off, add or remove a catalog entry with its pinned key, point an end-of-life CentOS at the vault; install the recommended tools; add a Flatpak remote, install, update and remove its apps |
| 0 | Security | 191 hardening checks with evidence, rationale, risk and references; the change history; TLS certificates (from server configs, Let's Encrypt and listening ports) with expiry and chain; AppArmor and SELinux under Controls: an overview of the one in force in words, then the recent denials grouped by program with why and the narrowest fix first (a port or file label before a boolean), booleans with their descriptions, ports, file contexts, permissive domains and modules (SELinux) or profiles with the processes they confine (AppArmor), and the LSM order; Controls: auditd, AppArmor, SELinux, fail2ban and AIDE, each installed or not, with its state, and under it a sub-section each for auditd (its rules by purpose, every rule, the files it watches, sample rule sets), fail2ban and AIDE | fix one, fix a reviewed selection, roll back any change; trust or stop trusting a CA; apply a denial's fix, flip a boolean, label a port or a path, put a profile in complain or enforce, set the SELinux mode or the LSM order; install a control, add audit rule sets (the STIG set), turn fail2ban jails on and off, unban, check or update AIDE's database |
| - | Kernel | taint, LSMs, lockdown, Secure Boot, CPU mitigations, every loaded module with a verdict (ships with Linux, third-party with its package or DKMS build, no known file, odd taint, hidden, known rootkit name) and its kind (network, storage, graphics, firewall...), grouped as All, Check, Third-party and With Linux, every module that could load and what blocks it, every sysctl with its value now, its default (the kernel documentation's for common ones, else the distribution's sysctl.d) and what boot sets and from which file, cgroup tree, hardware (firmware, CPU, memory, PCI and USB devices); for each module, what uses it (a reference, a module that needs it, a device it drives, a mounted file system) and an Idle group of modules nothing uses; Rootkit scan: preload libraries, hidden processes, modules and sockets, eBPF programs, hooks, files of known rootkits and what taints the kernel | load, unload, block or unblock a module; add one with its parameters, now or at every boot; change a sysctl; turn `/etc/ld.so.preload` off; run the deep scan, which also probes every PID and port and checks the system's programs and libraries against their packages |
| = | Clean-up | what each task would free, with candidates | run any of 15 tasks with the distribution's own tool |
| + | Tuning | 82 kernel settings with the value now, the default and what each does (disk settings per disk); suggestions for this machine, each citing the software's own advice; 15 profiles (tuned's, KSPP hardening, desktop, gaming, laptop, databases, kernel defaults) and your own; System settings: 53 settings of the system's own services, each with what decides it and what every value means | change a setting now and at boot, apply suggestions or a profile as one reversible plan, save, edit and delete profiles; change a service's setting, or take it back |
| * | Containers | Docker and Podman containers and libvirt VMs: state, image, ports, restart policy, logs, settings (environment values hidden) | start, stop, restart, set a Docker restart policy, delete a stopped container |
| ! | Troubleshoot | what is wrong right now, worst first (errors, then saturation, then utilization), each with why it matters and where to look next; the USE grid from 3 s of sampling; History: what sysstat (sar) recorded, day by day (CPU, memory, load, the busiest disk, the network, charted over the day and listed, with the times the machine started) | go to the view that narrows a finding down; step through the days; turn recording on or off, set how often it samples and how many days it keeps |
| @ | Investigate | for the day something looks wrong: the steps in order; a time line of everything that happened; commands that intruders type; one file in depth; a search for known indicators; the evidence | go to each step; the ten minutes around an event; examine a file; look for pasted indicators; collect the evidence into one archive with checksums and a log of every step, and check one; export the time line for Timesketch or mactime |
| , | Settings | the panel's own settings: colour theme, symbols, animations, wide columns, the section to open at, opening on SSH logins, recommended tools, system profiles; Report: the reports written so far; About | change them; save or load a system profile; write a report of the machine or one part of it |
| | Apps | nginx, Apache, sshd, HAProxy, Docker, Postfix and 26 more, or a service you wrote: units, ports, every config file and whether it differs from the package, the effective config (`nginx -T`, `sshd -T`); Activity: what each app is doing, from its own interfaces (requests and status codes, queries and sessions, servers, the mail queue, cache hits), what that means against its limits with whose threshold each is, its CPU, memory, I/O and connections | edit a file (checked, reloaded, undone on failure), toggle sites and modules; stop a query, end a session, drain a server, hold or delete a message, lift a ban; turn on a status page as one checked, reversible change |

The editor copies, cuts, pastes and undoes with the usual Ctrl keys (copying uses the terminal's
clipboard, also over SSH). There are thirty colour themes, picked from a drop-down list in Settings:
eight light ones, two with drawn neon and starship-console backgrounds, each held to WCAG contrast,
and an Auto setting that switches between a day and a night theme by the clock. Two are colour-safe:
good, caution and bad stay apart for protanopia, deuteranopia and tritanopia (a test simulates
each with Machado, Oliveira and Fernandes's 2009 model). Terminal uses the terminal's own
sixteen colours, so the panel follows its scheme and works where 24-bit colour doesn't.

**A guide on every page.** `?` says what the page on screen is for, what to look for, what to do and
what to mind, with the page's keys below it. `ctrlpanel guide` lists the pages, and
`ctrlpanel guide security auditd` prints one of them in the shell.

**References you can open.** A manual page, an ATT&CK technique, a CVE, an RFC or a documentation
address that a box names can be opened, with a click or with Tab and Enter: read it in the panel as
text (this machine fetches it), copy the address, or open it in the browser of your desktop. Only
documentation sites open, not any address that stands in a log line.

**Settings of the system's services.** Tuning › System settings has what otherwise means editing a
dozen files: the SSH server, password aging and lockouts, the journal, lid and power key, sleep, DNS
and time, crash dumps, service time-outs, automatic updates and the encryption policy. A change is
previewed and can be rolled back like any other, and one that could lock you out waits to be kept.
From the shell it is `ctrlpanel settings`, with `show`, `set` and `default` (takes the panel's value
back).

**Investigate, for the day something looks wrong.** Start here (`@`) has the steps in the order that
loses the least: collect, look, then act. The time line is built from a dozen sources, among them
logins, sudo, accounts, packages, services, jobs, files and the kernel. A file's page has its
checksums, all its times, its package, who uses it and what starts it. The evidence archive starts
with what disappears first: connections and processes, then temporary files, logs, settings and
histories. Investigate only reads, apart from that archive and the time line's exports, and sends
nothing anywhere. Known password files, private keys and passwords on command lines stay out of the
archive unless you ask for them, but logs and shell histories go in as they are, so keep it as safe
as the machine. `ctrlpanel investigate` does the same from the shell
([details](ctrlpanel-rs/README.md#investigating-an-incident)).

**Reports.** `ctrlpanel report` (or Settings › Report in the panel) writes a Markdown snapshot of the
machine for an audit trail, a ticket or a change review. The header identifies the machine as an
asset inventory would (addresses and MACs, hardware) and stamps the time with its zone and
whether the clock is synchronized. The summary leads with what to fix first: the high-severity
failures with how to fix each, the ports other hosts can reach, pending security updates, a
reboot still owed, automatic updates off, full disks and expiring certificates. Then:
- the hardening audit, most severe first, with each check's evidence, fix command and references,
  and how the score is weighed;
- the firewall's traffic path drawn as a Mermaid diagram with each listening port's verdict
  (reaches it, blocked by a rule, blocked by the default policy);
- interfaces, routes and resolvers;
- an access review: every account with a way in (shell, password or SSH key), its password's
  age, its last login and whether it has gone dormant (45 days, CIS Controls safeguard 5.3), and
  who can act as root through sudo or a root-equivalent group;
- services; patch status (how fresh the package lists are, the last change, every pending
  update with its advisory where dnf names one);
- file systems with free space and inodes;
- certificates with what they cover, issuer, trust and key;
- modules and tuning (in a container, marked as the host's).

Each section can be written on its own (`ctrlpanel report firewall`).
For an incident, `E` on any process (Processes, Network › Processes, an app's processes, or the
button in its popup) or `ctrlpanel report process PID` writes everything about one process: its
signs with ATT&CK techniques, the chain of parents and every process it started, its network use,
privileges and namespaces, the executable's SHA-256 (read through /proc/PID/exe, so a program
deleted after it started is hashed as it runs), its owning package and whether the file still
matches it (`rpm -V`, `dpkg --verify`, `pacman -Qkk`), open files, the memory map, the
environment it started with (values only for variables such as `LD_PRELOAD` that change what it
loads; a program that wrote its title over that area, as sshd does, is said to have) and its raw
/proc files.

**Security controls, installed or not.** Security › Controls has a row for each of auditd,
AppArmor, SELinux, fail2ban and AIDE: whether it is installed and doing its job, its rules in a
few words, whether it starts at boot, and how the hardening checks about it stand. A control
that isn't installed offers its installation as the usual preview. Each has a sub-section,
nested under Controls in the sidebar tree (Security › Controls › auditd, AppArmor, SELinux,
fail2ban, AIDE), whose pages sit on a "Show" tab bar like an app's tabs; Enter on one opens it:
- **auditd**: first a summary in words: whether auditing is on, off or locked until reboot,
  whether anything is really recorded, lost records, the queue, what happens on a failure,
  whether login ids can be changed, whether early boot is covered (audit=1), rules.d files that
  hold no rules, and how the hardening checks stand. Then the loaded rules grouped by what they
  record ("Users, groups and passwords", "Refused file access", "Privileged programs run"...),
  one row per key with the files and programs it watches and when it records ("refused
  (EACCES, EPERM), by people who logged in"), each marked recording or stopped. Enter on a
  group shows its rules, each with its meaning; `L` lists every rule as `auditctl -l` prints it.
  Also: the files in /etc/audit/rules.d, and the sample rule sets audit-userspace ships, each
  with its header. Any of them can be added and loaded with augenrules, or the STIG set added in
  one go (10-base-config, 30-stig, 31-privileged, 99-finalize, as the samples' README gives it).
  Nothing is written while the rules are locked (-e 2), since augenrules itself would report
  success. Fedora's own audit.rules is the no-audit sample: its `-a task,never` stops every
  system-call rule and file watch for every process started after it (checked: a `chmod` of
  /etc/passwd leaves no record with the STIG set loaded). The summary says so in red, every
  group shows stopped, and `e` comments the line out and loads the rules. The STIG set's
  31-privileged.rules only says how to generate its rules; `p` generates them from the setuid,
  setgid and file-capability programs found (both system-call ABIs, login uid from UID_MIN).
  Where a minimized image keeps /usr/share/doc out, the samples are brought back with a dpkg
  path-include.
  **Your own rules** go to one default file, /etc/audit/rules.d/50-ctrlpanel-custom.rules, each
  with a comment above it: `n` builds one (a file or folder watched for reads, writes, runs or
  attribute changes; a program being run; system calls, one rule per ABI; by anyone, by people
  who logged in, by people acting as root, or by services; a key for `ausearch -k`), My rules
  lists them (`x` removes one with its comment, `E` edits the file), and a rule the kernel
  refuses is rolled back with the old rules loaded again.
  **ctrlpanel's sample sets**, one per kind of attack, every rule commented with what it
  catches, its ATT&CK technique, its sources and a harmless way to try it: persistence (cron,
  at, systemd, init scripts; SSH, PAM, the dynamic linker; shell start-up, MOTD, udev, module
  and package hooks), privilege escalation, credential access, defence impairment (audit, logs,
  history, chattr, SELinux and AppArmor), stealth (timestomping, ptrace injection, fileless
  runs, bind mounts over /proc), execution from /tmp, /dev/shm and web roots, discovery and
  lateral tools, command and control, container escape, kernel rootkits, impact, x86_64's
  legacy calls, io_uring, a broad tier that loads after them all (the kernel stops at the first
  matching rule, so the specific keys win), base settings and an optional lockdown (-e 2). Built
  from vendor and government reporting on Kinsing, TeamTNT, XorDDoS, BPFDoor, Symbiote, OrBit,
  Ebury, Diamorphine, Reptile, PUMAKIT, perfctl, Outlaw and Mirai-family droppers and on
  PwnKit, Dirty Pipe, Looney Tunables, CVE-2024-1086, the xz backdoor, regreSSHion and
  CVE-2022-0492, and checked against audit-userspace's samples, Neo23x0's and the STIG. A set
  goes in as a file of its own (`a`) or rule by rule into the default file (`r` picks); either
  way it is fitted to the machine first: rules naming paths or system calls it lacks (another
  distribution's places, aarch64's missing calls) are commented out with why, symbolic links
  are resolved (a watch on a link never matches), and the /root rules are copied for each home.
- **AppArmor and SELinux**: the profiles or the policy of the one the kernel enforces (the
  overview in words, the denials, booleans, ports, file contexts, modules, the LSM order); the
  other's sub-section says this kernel enforces the first.
- **fail2ban**: the jails with the addresses each bans; a jail turned on or off with a file of
  the panel's in jail.d, tested by `fail2ban-client -t` before fail2ban reloads; an address
  unbanned. Installing it turns the sshd jail on, reading the journal where there is no auth log
  (Debian 12 without rsyslog, the case of Debian bug #1037437). On the RHEL family it comes from
  EPEL, and the panel says so.
- **AIDE**: the database, the scheduled check and what it watches. A check runs in the
  background and lists what was added, removed and changed. The database can be updated to
  the system as it is, with the old one kept so a rollback puts it back.

`ctrlpanel controls` does the same from the command line.

**Open on SSH login.** Settings (or `ctrlpanel autostart on all`, or `on alice @wheel`) makes the
panel open when someone logs in over SSH: everyone, or the users and groups named. It opens only
for an interactive login with a terminal of at least 60x17, so `ssh host command`, `ssh -t host
command`, scp, sftp, rsync and scripts that ask for a terminal with no size get the plain shell.
Quitting the panel leaves the person at their shell. Each shell gets a hook it reads at login:
- sh and bash: /etc/profile.d;
- zsh: the same where its zprofile reads /etc/profile (the RHEL family, Arch), and a marked
  block in /etc/zsh/zprofile where it doesn't (Debian, Ubuntu);
- fish: /etc/fish/conf.d.

Anyone can opt out for themselves without root (`ctrlpanel autostart me off`). Tested over real
SSH logins with bash, zsh and fish on Ubuntu 24.04, Debian 12, AlmaLinux 9, Fedora 44 and Arch.

**Firewall, whatever runs it.** Having `nft` or `iptables` installed isn't a firewall: Debian and
Ubuntu install nftables with its service off (Debian's default `/etc/nftables.conf` accepts
everything), Fedora and RHEL run firewalld, Arch enables nothing. So Network › Firewall (and
`ctrlpanel fw status`) judges from the loaded rules: incoming IPv4 and IPv6 are filtered when an
input chain drops or rejects what nothing allowed. It names who is in charge (ufw, firewalld, a
hand-written nftables ruleset, iptables, or nothing), which chains drop, the rules of Docker,
libvirt, Kubernetes and fail2ban (left alone), and what needs attention: two managers at once,
legacy and nftables rules both loaded, an nftables configuration that would flush ufw's rules,
ports Docker publishes past ufw, rules that won't come back after a reboot. Rules are added,
changed and removed whichever is in charge: through ufw or firewalld; into a hand-written
nftables input chain (tagged with a `ctrlpanel:` comment, kept in `/etc/nftables.d/ctrlpanel.nft`
which the main configuration loads last, checked with `nft -c -f`); or with iptables (saved
unless other software's chains would be saved too). Network › Rules (`r` from Firewall) adds,
edits in place and deletes them, as does `ctrlpanel fw add|edit|delete`; a ufw or firewalld rule
the fields can't describe (an app profile, a routed rule, a rich rule with logging or a limit) is
edited as the tool writes it, and the tool checks it as it goes in. Each change waits to be kept.
Where nothing is in charge, `s` (or `ctrlpanel fw setup`) turns ufw or firewalld on with SSH allowed
first, or installs one; `e` edits a hand-written ruleset's file, checked but not applied on save.
`tests/e2e/firewall_matrix.py` runs each case on real rulesets in containers.

**Every connection, live.** Network › Connections shows each connection of this machine and its
containers as it opens, moves data and closes, with the program that holds it, how much and how fast,
the round trip and, with a GeoIP database, where the other end is. By itself the list only asks the kernel, once a
second: no packet is read. Closed ones stay in the list for five minutes, so the short ones can be read
too. `/` picks what you look for: `process:python3`, `state:failed`, `container:web`, or
`not is:in not dst:10.0.0.0/8 not dport:80,443`, which is what leaves a 10.x network on an odd port.
Traffic adds the list up by program.

`s` looks closer, when you ask for it and as root. It reads packets, which name the protocol (21 of them, by their
bytes rather than their port) and the site (from TLS, QUIC, HTTP and DNS) and count the bytes of UDP; and the kernel
notes which program makes each connection, so one that lasts a millisecond has its program too. The packets are taken
apart by a process that has given up every right, nothing is saved, and no password, query or path is shown. The form
says what it leaves in the logs, and it ends when nobody looks any more
([details](ctrlpanel-rs/README.md#looking-closer)).

In the shell it is `ctrlpanel net connections`, and `ctrlpanel net connections watch` writes a line as
each opens and closes; with `--json` an event with the field names of the Elastic Common Schema, for a
SIEM; `watch packets hook` looks closer. What a list may lack it says, with the reason. Without packets UDP that a
program sends without connecting its socket isn't in it ([details](ctrlpanel-rs/README.md#connections-on-the-command-line)).

**Shares, both ways.** Storage › Shares (or `ctrlpanel shares`) lists what this machine serves
and mounts, and what is risky about it:
- NFS exports from /etc/exports and /etc/exports.d, each client's access in words and whether the
  kernel exports it now. Flagged: `no_root_squash`, `insecure`, read-write to everyone, and the
  classic mistake of a space before "(", which gives the client the defaults and everyone else
  the options.
- Samba shares as `testparm` loads them, who may connect and who has a Samba password. Flagged:
  guests who can write, SMB1 allowed, users without a password.
- Other machines' NFS and SMB shares mounted here, each with whether it answers. Flagged: a
  password in /etc/fstab, and a share that doesn't answer or is stale, with whether its server's
  port (2049 or 445) answers, so a server that is down reads differently from a stuck mount.
  The check gives each mount 2 seconds on a thread of its own and runs again every 30 seconds
  while the tab is open: an NFS mount is `hard` by default, so a statvfs of one whose server is
  gone waits for ever (nfs(5)). The panel's own mount list and Dashboard don't wait for it.
  `M` reconnects one mounted from fstab (`umount -f`, then mount it again, then check it
  answers); `ctrlpanel shares` exits 2 when one doesn't answer, for a monitoring script.

`n` exports a directory (a line in /etc/exports.d/ctrlpanel.exports; `exportfs -ra` must accept
it), `s` shares one with Samba (a marked block in smb.conf, checked by `testparm`; on SELinux the
directory is labelled samba_share_t), and `p` sets a Samba password with `smbpasswd`, in the
terminal, never seen by the panel. `m` mounts another machine's share through fstab with
automount and nofail; for SMB the password is typed in the terminal and kept in a root-only
credentials file. The server is installed and started where missing. Tested in Debian 12 and
Fedora 44 VMs, server and client on real kernels.

**Logs off the machine.** Logs › Forwarding (or `ctrlpanel logs forward`) lists every way logs
leave: rsyslog and syslog-ng rules that send to another host, the journal's uploader, auditd's
remote plugin and running log-shipping agents, each with the file that sets it. `a` sends a copy
of every message to a collector with rsyslog, as one drop-in checked by `rsyslogd -N1` before
rsyslog restarts:
- TCP, the default, and TLS retry for ever and queue while the collector is down (on disk when
  rsyslog stops, up to 1 GB), so what was logged meanwhile arrives once it is back; a restart of
  rsyslog during the outage loses the one message it was retrying (tested: rsyslog 8.2302 to
  8.2312). UDP is sent or lost;
- TLS checks that the collector's certificate names it and is signed by the CA given, and the
  panel installs rsyslog's TLS driver where it is missing;
- where rsyslog doesn't read the journal, the preview says only what programs send to syslog
  will go.

`u` uploads the journal itself with systemd-journal-upload, and `t` logs a test message to look
for on the collector. Forwards the panel didn't write are shown, not touched.

**System profiles.** Settings › Export a system profile (or `ctrlpanel profile export NAME`) saves chosen
areas of a machine's configuration to a JSON file: tuning values that differ from the defaults,
the hardening checks that pass, blocked modules, package holds, service limits and firewall rules.
Loading one on another machine (`ctrlpanel profile load FILE`) brings it there as one previewed
change that rolls back as one; the firewall rules load as their own change, which waits to be kept.

**The command line.** Nearly everything in the panel is also a command. Most that list something take
`--json`, and those that change the system take `--dry-run`:

| For | Commands |
|---|---|
| security and changes | `audit`, `checks`, `fix`, `controls`, `mac`, `ca`, `history`, `rollback`, `cleanup`, `report`, `profile` |
| an incident | `investigate`, `scan`, `preload`, `modules` |
| the system | `troubleshoot`, `settings`, `tune`, `system`, `power`, `startup`, `service`, `proc`, `logs`, `container`, `apps`, `temps` |
| the network | `net`, `fw`, `shares`, `netdisk` |
| storage | `disk`, `pv`, `vg`, `lv`, `swap`, `fstab`, `autofs`, `raid`, `btrfs`, `smart`, `backups` |
| accounts and packages | `user`, `group`, `sshkey`, `ldap`, `pkg`, `flatpak` |
| the panel itself | `guide`, `autostart`, `completions`, `manpage` |

Examples are under [Common commands](#common-commands).

## How it works

### Architecture

```mermaid
flowchart LR
    subgraph Host["Linux host"]
        K["/proc, /sys, /etc<br/>systemd, journal<br/>package database"]
        T["system tools<br/>systemctl, sshd, ufw,<br/>apt / dnf / pacman, netplan ..."]
    end

    subgraph CP["ctrlpanel (one process, your SSH session)"]
        C["Collectors<br/>src/sys/*<br/>read-only"]
        V["TUI views<br/>src/views/*"]
        CLI["CLI<br/>src/main.rs"]
        P["Plan builders<br/>security, startup, apps,<br/>net, users, cleanup"]
        E["Change engine<br/>src/engine.rs"]
    end

    subgraph State["Audit state (root only)"]
        M["/var/lib/ctrlpanel/changes/ID/<br/>undo manifest + backups"]
        L["/var/lib/ctrlpanel/changes.log<br/>JSON lines"]
        J["journal<br/>SYSLOG_IDENTIFIER=ctrlpanel"]
    end

    K --> C
    T -- "argv, no shell" --> C
    C --> V
    C --> CLI
    V --> P
    CLI --> P
    P -- "Plan" --> E
    E -- "files, sysctls, argv commands" --> Host
    E --> M
    E --> L
    E --> J
    J -. "Vector, rsyslog, Fluent Bit,<br/>Elastic, Splunk agents" .-> SIEM[("SIEM")]
```

The binary is split into a read side and a write side, and only the write side can change the
host. The TUI and the CLI share the same collectors and the same plan builders, so `ctrlpanel fix
ssh-x11` and pressing `f` on that check in the panel produce the identical plan.

### The read path

Collectors in `src/sys/` read the kernel's own interfaces wherever they can: processes,
namespaces, capabilities and memory maps from `/proc`; listening sockets from `/proc/net` and
connections over netlink (so `ss` isn't needed for either); devices and modules from `/sys`. Where a
tool is the authority on effective configuration, ctrlpanel asks the tool instead of parsing its files:
`sshd -T` for SSH, `systemd-analyze security` for unit sandboxing, `modprobe --showconfig` for module
blocks, `auditctl -l` for loaded audit rules, `nginx -T` and friends for apps. When it does parse files
it follows the documented precedence, for example [sysctl.d(5)](https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html):
`/etc` beats `/run` and `/usr/lib` per file name, the last assignment wins, explicit keys beat
globs.

External commands run as argument vectors, not as shell lines, with a 30-second default time limit
(so one hung NFS mount can't freeze the panel) and a fixed locale, and their output is decoded
lossily so a Latin-1 file name can't break a view.

### The write path: one change engine

Every write the program makes is a `Plan`: a title, a source (a check id, a view, a clean-up
task), an ordered list of `Step`s, commands to run after success (reloads), risk notes for the
preview, an optional keep-or-revert guard, and the content hashes of every file it touches.

```rust
// src/engine.rs (abridged)
pub enum Step {
    Write { path, content, mode },      // atomic, keeps SELinux label and ACL
    Remove { path }, Delete { path }, Snapshot { path },
    Chmod { path, mode }, Chown { path, uid, gid },
    Sysctl { key, value },
    Run { argv, undo },                  // a command and, optionally, its inverse
    Check { argv },                      // must succeed: sshd -t, visudo -c, nginx -t
    Verify { argv, expect },             // must report the intended value: sshd -T
    Mkdir { .. }, Symlink { .. }, Unlink { .. }, Rename { .. },
    Guard { argv }, Signal { .. },
}
```

Each step kind knows how to describe itself in the preview, how to apply itself, and what to
record so a rollback can reverse it. The lifecycle:

```mermaid
flowchart TD
    A["Preview<br/>exact commands, a diff for every file,<br/>risk notes. Nothing has changed yet."] --> B{"Any file changed<br/>since the preview?"}
    B -- yes --> R1["Refuse: stale preview"]
    B -- no --> C["Take the lock<br/>/var/lib/ctrlpanel/lock"]
    C --> G0{"Guarded change?<br/>firewall, sshd, network"}
    G0 -- yes --> T["Guard step: arm a transient<br/>systemd timer that reverts<br/>the change on its own"]
    G0 -- no --> D
    T --> D["For each step: save the manifest<br/>naming the step, back up, act"]
    D --> E{"Check and Verify<br/>steps pass?"}
    E -- no --> U["Undo completed steps<br/>in reverse order"]
    E -- yes --> F["Run reloads"]
    F --> G{"Reloads OK?"}
    G -- no --> U
    G -- yes --> I["Record: applied"]
    U --> X["Record: failed"]
    I --> H{"Guarded?"}
    H -- no --> Z["Done. Roll back any time<br/>from history or the CLI"]
    H -- yes --> K["180 s countdown<br/>confirm from a NEW session"]
    K -- "k: keep it" --> I2["Stop the timer<br/>Record: kept"]
    K -- "r: roll back now" --> RB["Record: rolled_back"]
    K -- "timeout or<br/>session lost" --> U2["Timer reverts it without ctrlpanel<br/>history: undone by its safety timer"]
```

The details that make this trustworthy:

1. **Preview is exact.** The preview shows the literal argv of every command and a unified diff
   of every file. It is built from the same `Plan` that will be applied, not a separate
   description. The preview text itself is sanitized (see [Untrusted input](#untrusted-input)).
2. **Stale-preview guard.** When the preview is built, the engine hashes every file the plan
   touches. If any of them changed by the time you press `y`, apply refuses.
3. **One change at a time.** Apply and rollback hold `/var/lib/ctrlpanel/lock`. A second
   ctrlpanel waits up to 15 seconds, then refuses and changes nothing.
4. **Atomic writes.** Files are written to a temp file, fsynced, renamed over the original and the
   directory is fsynced. The SELinux label and POSIX ACL of the replaced file are kept (cron, for
   one, refuses `/etc/crontab` once it loses its `system_cron_spool_t` label).
5. **Validate, then verify.** A `Check` step proves the new config parses (`sshd -t`). A `Verify`
   step proves it took effect (`sshd -T` reports `x11forwarding no`). If an earlier include file
   overrides the value, the change is undone rather than silently doing nothing.
6. **Crash-safe record.** The undo manifest in `/var/lib/ctrlpanel/changes/<id>/` (mode 0700) is
   saved before every step, naming the step in progress. A change cut off by `kill -9` or a power
   loss shows up in the history as *interrupted* and can still be rolled back.
7. **Signals.** If the SSH session drops mid-apply (SIGHUP) the change finishes and is recorded
   before ctrlpanel exits. Ctrl-C stops between steps and undoes what was done.
8. **A rollback keeps later edits.** Where somebody edited the file since, only this change's own
   lines go and the later edits stay. Where the panel can't tell for certain what the file should
   be without those lines (one of them was edited, moved or doubled, say), it says so before you
   confirm: the old version then replaces the file, and the edited one is kept with the change. A
   later change to the same setting is named.
9. **One-way steps are marked.** What can't be undone by nature (package upgrades, clean-up
   deletions, signals, `kexec_load_disabled=1`) is flagged in the preview, and a change made only
   of that can't be "rolled back".

Here is the preview for a single SSH hardening fix. Note the drop-in file, the validate and verify
steps, the restart of the SSH service, and the warnings about what will break:

![Fix preview for ssh-x11: drop-in file, sshd -t, sshd -T, service restart, and risk notes](ctrlpanel-rs/screenshots/20-fix-preview.png)

### Lockout protection

The changes that can cut off your own session get extra guards:

- **SSH settings** go to `/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf` when `sshd_config`
  includes that directory, otherwise to a marked block at the top of `sshd_config`. Either way they
  win, because [sshd uses the first value it reads](https://man.openbsd.org/sshd_config).
- **`PermitRootLogin no`** is refused unless another account is certain to log in over SSH and to
  become root with sudo or doas. Turning password logins off is refused unless somebody who can
  become root is certain to get in with a key.
- **The last administrator stays.** Deleting, locking or expiring an account, taking away its shell
  or a group of its, or deleting a group is refused when nobody could become root afterwards. Where
  that can't be told for certain, the preview says so in red.
- **sudo's rules are read the way the sudo on this machine reads them**, sudo-rs (Ubuntu 26.04)
  included: its settings, included files, and the owner and permissions a rule file must have to
  count.
- **The firewall fix** allows SSH's port first, lists the listening ports that will be blocked,
  then starts a transient systemd timer before enabling ufw or firewalld. You have 180 seconds to
  confirm from a *new* SSH session. If you don't, or your session drops, the timer turns the
  firewall back off with no help from ctrlpanel.
- **sshd config edits** from the Apps section and **stopping SSH or networking** from Startup arm
  the same kind of timer. Changes to **interfaces, firewall rules and port forwards**, the SSH
  settings that decide who gets in, the encryption policy, and joining or leaving an LDAP directory
  wait to be kept the same way.
- **Startup refuses** to disable or mask core units (journald, logind, D-Bus, udev).
- **Bulk fixes never include** anything with lockout or breakage risk: SSH root login, the
  firewall, USB storage, IP forwarding, strict reverse-path filtering, kexec, `/dev/shm` noexec,
  world-writable files and others are fixed one at a time.
- **PAM's generated stack files are never edited directly.** Lockout, umask and an LDAP directory are
  turned on only through the distribution's own tool (pam-auth-update or authselect), and a rollback
  turns them off again. The one line the panel writes itself is `pam_wheel`'s in `/etc/pam.d/su`.

![A firewall fix waiting for confirmation, with a systemd timer as the dead man's switch](ctrlpanel-rs/screenshots/hardening/13-firewall-keep-or-roll-back.png)

### Untrusted input

- **No shell line is built from what is read.** Every external command is an argv vector, and CLI
  arguments that contain control characters are refused. The few steps that need a script (a check
  that waits, the undo of a safety timer) run one of ctrlpanel's own, with the names in it checked or
  quoted.
- **Terminal escape sanitizing.** Unit descriptions, log lines, file names, process command lines
  and the old file content shown in a diff all pass through `util::sanitize`, which replaces C0
  and C1 control characters (ESC, DEL, the single-byte CSI `0x9B`) and the Unicode bidi override
  and isolate controls (U+202A..U+202E, U+2066..U+2069) used in "Trojan Source"
  ([CVE-2021-42574](https://nvd.nist.gov/vuln/detail/CVE-2021-42574)). A hostile file name can't
  repaint the screen or make one path read as another.
- **Hardened terminal input.** crossterm 0.29.0 is vendored with two small fixes
  ([`vendor/crossterm-0.29.0.ctrlpanel.patch`](ctrlpanel-rs/vendor/crossterm-0.29.0.ctrlpanel.patch)):
  a malformed mouse or terminal report no longer swallows every key that follows, `q` included, and
  the panel ends when its terminal is gone.
- **sudoedit-style editing.** An edit in your own `$EDITOR` (F2 in the panel's editor, or
  `ctrlpanel apps edit`) opens a private copy as the user who ran sudo, reads it back without
  following links, then goes through the normal preview.
- **Secrets stay hidden.** Environment variable values are not shown; files that look like
  private keys are listed but never displayed or edited.
- **Ctrl-letter chords do nothing** outside the editor and the terminal panel, except Ctrl-C, Ctrl-W
  (closes every box) and Ctrl-U in a form, so a habitual Ctrl-D or Ctrl-Y can't act as `d` or `y`.

### The hardening audit

The audit comes first; fixing is a separate, explicit step. Each of the 191 checks reports PASS,
FAIL, WARN (correct now but not pinned for the next boot, or the reverse), INFO, N/A (with the
reason) or ERROR (couldn't tell, usually needs root). The score weights high, medium and low
severity 3:2:1, and a warning counts half.

| Area | Checks | Examples |
|---|---:|---|
| File integrity, loader and rootkit indicators | 36 | AIDE, `/etc/ld.so.preload`, `LD_PRELOAD` in settings and sudo, hidden processes, sockets and modules, eBPF, ftrace and netfilter hooks, files of known rootkits, unpackaged programs in system directories, what starts by itself |
| SSH server | 25 | root login, empty passwords, X11 and all forwarding, PAM, an access list, a banner, ciphers/MACs/KEX against CIS lists (post-quantum `mlkem768x25519` kept), host key permissions |
| Kernel | 24 | `kptr_restrict`, Yama ptrace scope, unprivileged eBPF, kexec, TIOCSTI, SysRq, `mmap_min_addr`, KSPP boot options, AppArmor or SELinux |
| Accounts and login | 22 | account lockout (pam_faillock), password quality and history, no `nullok`, sudo without a password, sudo timeout, su limited to an empty group, password aging and hashes, unique IDs, umask, `TMOUT` |
| Network stack | 15 | forwarding, ICMP redirects, source routing, reverse-path filtering, SYN cookies, IPv6 router advertisements, ARP filtering, `route_localnet`, RFC 1337 |
| File permissions | 14 | `/etc/passwd`, `/etc/shadow`, cron directories, cron and at allow lists, world-writable files, setuid inventory, system commands only root can change |
| Mounts and storage | 14 | `/tmp`, `/dev/shm`, `/var/tmp`, `/home`, `/var` and `/var/log` options, RAID and Btrfs health, backup jobs |
| Kernel modules | 11 | rare filesystems and protocols, USB storage, USBGuard, Bluetooth with no controller, autoload helper, modprobe.d hooks, hidden modules |
| Services | 10 | host firewall active, Avahi, CUPS, rpcbind, SNMP, legacy clear-text servers, time sync, NTS, a mail server on loopback only |
| Logging and audit | 9 | logs sent off the host, auditd running, auditd's disk-full actions and boot auditing, the CIS 6.2.3 audit rule groups, rules locked, persistent journal, sudo log, shell history |
| Updates | 7 | automatic security updates, pending security updates, a restart still owed, a release that still gets updates, package signatures, repository keys, crypto policy not LEGACY |
| Boot | 4 | GRUB password, `grub.cfg` permissions, Secure Boot, rescue modes ask for a password |

`ctrlpanel checks` lists them all. Most follow the CIS Benchmarks and the DISA STIGs. Where those have
nothing, a check names its own source: ANSSI-BP-028, Lynis, the KSPP, ATT&CK, the kernel's
documentation or the reports about a rootkit.

Things that make it accurate rather than noisy:

- **References are sourced, not invented.** CIS control numbers and DISA STIG IDs come from the
  [ComplianceAsCode](https://github.com/ComplianceAsCode/content) control files (CIS Ubuntu 24.04,
  CIS Debian 12, CIS RHEL 9, Ubuntu 24.04 STIG, RHEL 9 STIG) at a pinned commit, the KSPP's from its
  [recommended settings](https://kspp.github.io/Recommended_Settings). Where CIS and the STIG
  disagree, the check follows CIS and says what the STIG wants.
- **Running value vs boot value.** sysctl checks compare the live value with what
  `systemd-sysctl` will apply at boot, so "fixed until the next reboot" shows as WARN.
- **Container awareness.** Inside a container, kernel, module, audit, MAC and clock settings
  belong to the host, so those checks are N/A instead of "fixing" the wrong machine.
- **Router awareness.** IP forwarding is N/A on hosts that route for Docker, Podman, Proxmox,
  libvirt, LXD, Incus, Kubernetes, Tailscale or WireGuard.
- **Minimal fixes.** sysctl fixes write only the wrong keys to
  `/etc/sysctl.d/99-zz-ctrlpanel-hardening.conf` and warn if a later file would override them.

`ctrlpanel audit --json` emits `{host, distro, family, root, container, score, checks[]}` where each
check carries `id`, `title`, `category`, `severity`, `status`, `detail`, `items` (the evidence),
`fixable`, `bulk` and `refs` (`cac`, `cis_u24`, `cis_d12`, `cis_r9`, `stig_u24`, `stig_r9`,
`other`). It exits 2 when anything fails, so it works as a CI or golden-image gate.

### Persistence, loader hijacks and rootkit indicators

For incident responders the Startup and Kernel sections double as a live-response triage view, and
Investigate takes it from there.

- **Persistence inventory.** Startup enumerates every location listed in
  [Why this exists](#why-this-exists), including the less obvious ones that commodity tooling
  skips: systemd generators, udev `RUN` rules, `sshrc`, motd scripts, NetworkManager dispatcher
  and cloud-init hooks, lingering users, Podman quadlets and container restart policies. Together they
  cover the Linux locations behind ATT&CK's
  [T1543](https://attack.mitre.org/techniques/T1543/) (system services),
  [T1053](https://attack.mitre.org/techniques/T1053/) (scheduled jobs),
  [T1037](https://attack.mitre.org/techniques/T1037/) (boot and logon scripts) and
  [T1546](https://attack.mitre.org/techniques/T1546/) (event-triggered execution). Any listed item
  can be turned off with a recorded, reversible change.
- **Dynamic linker hijacking ([T1574.006](https://attack.mitre.org/techniques/T1574/006/)).**
  A library that hooks libc can hide itself from any program that reads through libc, this one
  included. So `/etc/ld.so.preload`, ctrlpanel's own memory map and the `/proc` listing are also
  read with direct system calls and compared against the libc view. `LD_PRELOAD` and `LD_AUDIT`
  are searched in shell profiles, unit files, `EnvironmentFile=`, sudoers and running processes.
- **Kernel modules and rootkits ([T1547.006](https://attack.mitre.org/techniques/T1547/006/),
  [T1014](https://attack.mitre.org/techniques/T1014/)).** Modules missing from `/proc/modules` or
  `/sys/module`, loaded modules without a file, module files `depmod` doesn't know, modprobe.d
  `install` and `remove` lines that run commands, a replaced autoload helper (`kernel.modprobe`),
  and taint flags nothing accounts for. A rootkit that removes itself from both lists (Diamorphine
  does) still leaves the taint.
- **Honest wording.** A rootkit that hooks system calls can hide from all of this, so the checks
  say what they compared rather than declaring the host "clean".

`ctrlpanel preload --json`, `ctrlpanel modules --json` and `ctrlpanel scan --json` (the rootkit scan)
run the same logic headless and exit 2 on an alert. Each finding carries a `level` (`alert`,
`review`, `info`), a `kind`, the location and the reason, so they can run from a systemd timer and ship to the same pipeline as the audit.

### Audit trail and SIEM

Every applied, kept, failed or rolled back change becomes a journal entry with
`SYSLOG_IDENTIFIER=ctrlpanel`, facility authpriv, and structured fields:

| Field | Values |
|---|---|
| `CTRLPANEL_EVENT` | `applied`, `kept`, `failed`, `rolled_back` |
| `CTRLPANEL_CHANGE_ID` | the change id, also the directory name under `/var/lib/ctrlpanel/changes/` |
| `CTRLPANEL_ACTOR` | `name (via sudo)` or `uid N` |
| `CTRLPANEL_JSON` | the whole event |

```bash
journalctl -t ctrlpanel -o json | jq -c '{t: .__REALTIME_TIMESTAMP, ev: .CTRLPANEL_EVENT, who: .CTRLPANEL_ACTOR, id: .CTRLPANEL_CHANGE_ID}'
```

Shipping and watching it:

- [`packaging/examples/vector-ctrlpanel.yaml`](ctrlpanel-rs/packaging/examples/vector-ctrlpanel.yaml)
  reads those entries with Vector's journald source and parses `CTRLPANEL_JSON`; swap the console
  sink for your SIEM's. Any journal shipper works the same way.
- [`packaging/examples/ctrlpanel.rules`](ctrlpanel-rs/packaging/examples/ctrlpanel.rules) gives
  auditd three syscall rules: every execution of the binary, writes to the binary, and writes
  under `/var/lib/ctrlpanel` (tampering with the change history).
- [`packaging/examples/sudoers-ctrlpanel-audit`](ctrlpanel-rs/packaging/examples/sudoers-ctrlpanel-audit)
  lets members of a `secaudit` group run the read-only `audit`, `history` and `startup` commands
  as root, and nothing else.

Detections worth building on top: any `failed` or `rolled_back` event; an `applied` event for a
guarded change with no matching `kept` for the same `CTRLPANEL_CHANGE_ID` within a few minutes
(the session was lost and the safety timer undid it); a change outside a maintenance window; an
actor who isn't an administrator; and writes under `/var/lib/ctrlpanel` by any process other than
ctrlpanel. Details in [`docs/DEPLOY.md`](ctrlpanel-rs/docs/DEPLOY.md#audit-trail-and-siem).

## Screenshots

The screenshots come from the project's test machines, with demo entries made for the capture: Ubuntu
24.04 in a container booted with systemd (web01), and Fedora 44 in QEMU (fed44) for what needs a kernel of
its own: disks, RAID, auditd and SELinux. Looking closer at connections needs one too: there web01 is a
virtual machine. They are all in
[`ctrlpanel-rs/screenshots/`](ctrlpanel-rs/screenshots/).

### Seeing the system

<table>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/01-dashboard.png" alt="Dashboard"><br><b>Dashboard.</b> Host, load, CPU, memory with PSI, disks, failed units and recent journal errors.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/02-processes.png" alt="Processes"><br><b>Processes,</b> live, with CPU, memory, threads, state, and signs of what hides itself.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/04-services.png" alt="Services"><br><b>Services.</b> State, enablement and the <code>systemd-analyze security</code> exposure score per unit.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/06-startup-at-boot.png" alt="Startup at boot"><br><b>Startup, at boot.</b> Every unit that starts at boot with this boot's start time.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/09-startup-scheduled.png" alt="Scheduled startup"><br><b>Startup, scheduled.</b> Timers and cron lines in one list, with anacron, <code>at</code> jobs and cron.daily scripts after them.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/10-startup-guests.png" alt="VMs and containers"><br><b>VMs and containers.</b> Which guests start with the host: libvirt, LXC, Docker and Podman here; Proxmox and Incus are read too.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/12-logs.png" alt="Logs"><br><b>Logs.</b> Where logs go and what goes in: the journal with every setting and where it comes from, and the syslog daemon; auditd and rotation follow below.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/13b-network-listening.png" alt="Listening sockets"><br><b>Listening sockets.</b> Owner process and whether each port is reachable from the network.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/17-kernel.png" alt="Kernel"><br><b>Kernel.</b> Taint, LSMs, lockdown, Secure Boot, mitigations, modules and sysctls.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/15-users.png" alt="Users"><br><b>Users.</b> Accounts with their password state, shell and groups; groups, sudo rules and SSH keys have tabs of their own.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/29c-troubleshoot-history.png" alt="Troubleshoot History"><br><b>Troubleshoot, History.</b> What sysstat recorded, day by day: CPU, memory, load, the busiest disk and the network, sample by sample.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/29b-troubleshoot-use.png" alt="Troubleshoot USE grid"><br><b>Troubleshoot, right now.</b> Utilization, saturation and errors per resource from 3 s of sampling.</td>
</tr>
</table>

### When something looks wrong

<table>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/33-investigate.png" alt="Investigate, Start here"><br><b>Investigate, Start here.</b> What to do in which order, on the day something looks wrong.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/33b-investigate-timeline.png" alt="Investigate, Timeline"><br><b>Investigate, Timeline.</b> What deserves a look, from a dozen sources on one line of time (a made-up incident).</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/33c-investigate-file.png" alt="One file in depth"><br><b>Investigate, Files.</b> One file in depth: what stands out first, with references that open.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/33f-investigate-evidence.png" alt="Evidence"><br><b>Investigate, Evidence.</b> The evidence in one archive, with its checksum, and what could not be collected.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/apps/13-kernel-preload.png" alt="Rootkit scan"><br><b>Kernel, Rootkit scan.</b> Preload libraries and <code>LD_PRELOAD</code> in settings and running programs (planted test artifacts).</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/apps/12-kernel-could-load.png" alt="Could load"><br><b>Kernel, Could load.</b> Every module that could load and what blocks it.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/apps/15-security-loader-checks.png" alt="Loader checks"><br><b>Loader and rootkit checks.</b> The audit's view of the same indicators.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/hardening/22-audit-json.png" alt="audit --json"><br><b><code>ctrlpanel audit --json</code>.</b> Machine-readable output for a SIEM or CI gate.</td>
</tr>
</table>

### Changing it safely

<table>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/18-security.png" alt="Security"><br><b>Security.</b> The hardening audit: 191 checks, each with what was found and why it matters.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/19-security-check.png" alt="One check"><br><b>One check.</b> What was found, why it matters, what the fix can break, and the references.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/21-bulk-preview.png" alt="Several fixes, previewed"><br><b>Several fixes at once.</b> A reviewed selection of low-risk fixes merged into one plan.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/07-startup-stop-ssh-preview.png" alt="Stopping SSH, previewed"><br><b>Stopping SSH from Startup.</b> The preview warns, and a keep timer guards the session.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/apps/04-app-nginx-edit-preview.png" alt="nginx edit, previewed"><br><b>App config edit.</b> An nginx edit previewed with its diff, <code>nginx -t</code> and reload.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/net/04-net-form-preview.png" alt="Netplan change, previewed"><br><b>Network change.</b> A netplan change previewed with its check, apply and keep timer.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/22-firewall-preview.png" alt="Firewall fix, previewed"><br><b>Turning the firewall on.</b> SSH is let in first, and a timer turns it off again unless you keep it.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/hardening/13-firewall-keep-or-roll-back.png" alt="Keep or roll back"><br><b>Keep or roll back.</b> A change that could lock you out undoes itself unless you keep it.</td>
</tr>
<tr>
<td width="50%"><img src="ctrlpanel-rs/screenshots/23-history.png" alt="Change history"><br><b>Change history.</b> Every change with its source, actor and state; Enter rolls one back.</td>
<td width="50%"><img src="ctrlpanel-rs/screenshots/hardening/17-rollback-preview.png" alt="Rollback, previewed"><br><b>Rollback, previewed.</b> Rolling back is previewed like any other change.</td>
</tr>
</table>

### Settings, tuning, controls and storage

<table>
<tr>
<td width="33%"><img src="ctrlpanel-rs/screenshots/27d-tuning-system-settings.png" alt="A system setting"><br><b>Tuning, System settings.</b> What a setting does, what each value means, whether a file sets it or the default applies, and its manual.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/27-tuning.png" alt="Tuning settings"><br><b>Tuning, Settings.</b> 82 kernel, sysfs and disk settings with their defaults and what each does. A disk setting has a row per disk, so the list is longer.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/27b-tuning-suggestions.png" alt="Tuning suggestions"><br><b>Tuning, Suggestions,</b> from what runs here (Redis, in this picture) and the hardware.</td>
</tr>
<tr>
<td width="33%"><img src="ctrlpanel-rs/screenshots/27c-tuning-profiles.png" alt="Tuning profiles"><br><b>Tuning, Profiles.</b> 15 built in, yours saved beside them.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/17e-kernel-sysctl.png" alt="sysctl"><br><b>Kernel, sysctl.</b> Now, the default, at boot, who set it, and what it does.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/24-cleanup.png" alt="Clean-up"><br><b>Clean-up.</b> 15 tasks, measured before anything runs.</td>
</tr>
<tr>
<td width="33%"><img src="ctrlpanel-rs/screenshots/32-security-controls.png" alt="Controls"><br><b>Security controls.</b> auditd, AppArmor, SELinux, fail2ban and AIDE: installed or not, and their state (Fedora 44).</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/32b-security-controls-auditd.png" alt="auditd"><br><b>auditd, by purpose.</b> What the loaded rules record, and the rule that quietly stops them all. <code>s</code> lists the sample rule sets, <code>S</code> adds the STIG set.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/32c-security-selinux.png" alt="SELinux"><br><b>SELinux.</b> SELinux in words, today's denials, and the narrowest fix first: a port label before a boolean.</td>
</tr>
<tr>
<td width="33%"><img src="ctrlpanel-rs/screenshots/15d-users-ssh-keys.png" alt="SSH keys"><br><b>Users, SSH keys.</b> A row per key with its fingerprint and options; add, remove, fix permissions.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/15j-users-key-pairs.png" alt="Key pairs"><br><b>Users, Key pairs.</b> Each account's private keys: type, fingerprint, passphrase or not, where they log in here.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/15k-users-password-aging.png" alt="Password aging"><br><b>Users, password aging</b> (<code>e</code>), prefilled from <code>/etc/shadow</code>.</td>
</tr>
<tr>
<td width="33%"><img src="ctrlpanel-rs/screenshots/14f-storage-disks.png" alt="Disks"><br><b>Disks.</b> Each disk to scale; tables, partitions and file systems, also from the shell (<code>ctrlpanel disk</code>).</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/14h-storage-raid.png" alt="RAID"><br><b>RAID.</b> md arrays and their members; check, repair, add a disk.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/14l-storage-disk-health.png" alt="Disk health"><br><b>Disk health.</b> Each drive's verdict, temperature, hours, bad sectors, wear and last self-test; Enter explains what was found.</td>
</tr>
</table>

### The network

<table>
<tr>
<td width="33%"><img src="ctrlpanel-rs/screenshots/13c-network-connections.png" alt="Connections"><br><b>Connections.</b> Each as it opens, moves data and closes, with its program, rates and round trip. Closed ones stay for five minutes, dim.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/13q-network-looking-closer.png" alt="Connections, looking closer"><br><b>Looking closer</b> (<code>s</code>). Protocol and site, by their packets. <code>!</code> is a login in the clear, <code>?</code> a guess by the port, and a program in quotes was gone before anybody could look.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/13r-network-connection-details.png" alt="One connection"><br><b>One connection</b> (Enter), in words: what it is, how each of that is known, and where it is written down.</td>
</tr>
<tr>
<td width="33%"><img src="ctrlpanel-rs/screenshots/13l-network-diagnose.png" alt="Diagnose"><br><b>Diagnose.</b> An interface checked layer by layer; the first failure is the verdict.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/13m-network-egress.png" alt="Egress"><br><b>Egress.</b> Which program connects out, to how many addresses and on which ports, with first and last seen.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/13n-network-capture.png" alt="Capture"><br><b>Capture.</b> Packets as they pass, each decoded into a line; with the program behind them further to the right.</td>
</tr>
</table>

### Going deep into a running process

Enter on a process opens everything the kernel says about it, in one scrolling popup: identity
and memory, the cgroup and every namespace compared with PID 1, seccomp and NoNewPrivs,
capabilities, its sockets, open files and the names of its environment variables, then how it
is scheduled and limited. Under the text, **Files it refers to** lists the scripts and
configuration files it names. Tab and Enter (or a click) open one on top, that file lists the
files *it* refers to (here the script's `. /etc/shop/backup.conf`), and Esc walks back one level
at a time. `p` changes the process's priority, policy, I/O class, CPUs, OOM adjustment and
open-files limit; each change is previewed and records the old value as its undo. The process here is a
demo script that runs as a test account; the second picture shows the journal's daemon.

<table>
<tr>
<td width="34%" rowspan="3"><img src="ctrlpanel-rs/screenshots/03e-process-details-full.png" alt="Every detail of one process"><br><b>Nearly all of it.</b> One process's details on a 160-row terminal.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/03-process-internals.png" alt="Process details"><br><b>The popup</b> as it opens on an ordinary terminal.</td>
<td width="33%"><img src="ctrlpanel-rs/screenshots/03b-process-linked-files.png" alt="Files it refers to"><br><b>Files it refers to,</b> with the process's actions as buttons.</td>
</tr>
<tr>
<td><img src="ctrlpanel-rs/screenshots/03c-process-linked-file-open.png" alt="A file opened from the list"><br><b>One level down.</b> The script, numbered, with what it sources; <code>e</code> edits it.</td>
<td><img src="ctrlpanel-rs/screenshots/03d-process-control.png" alt="Process control"><br><b>Process control</b> (<code>p</code>): nice, policy, I/O class, CPUs, OOM adjust, open files.</td>
</tr>
<tr>
<td><img src="ctrlpanel-rs/screenshots/02b-processes-tree.png" alt="Process tree"><br><b>The tree,</b> with who listens on what; connections and signs are further to the right.</td>
<td><img src="ctrlpanel-rs/screenshots/02d-processes-columns-scrolled.png" alt="Columns scrolled sideways"><br><b>Wide tables scroll sideways</b> by whole columns (→, Shift-wheel, the bottom bar).</td>
</tr>
</table>

### Colour themes

The first eight themes (Settings, `,`, or `T` to cycle; Neon and Starship came later), each with a process's
details open. The panel runs with `--dry-run` here.

![Eight of the thirty colour themes](ctrlpanel-rs/screenshots/themes.png)

The ten newest, on the Dashboard: Colour-safe and Colour-safe light (Okabe and Ito's hues,
checked against simulated colour blindness), Midnight (pure black for OLED screens), High
contrast light (7:1 for every colour), Desert, Arctic, Copper, Royal, Aurora and Terminal (the
terminal's own palette).

![The ten newest colour themes](ctrlpanel-rs/screenshots/themes-new.png)

<details>
<summary><b>Every screenshot</b> (click to expand)</summary>

**Sections** ([`screenshots/`](ctrlpanel-rs/screenshots/))

| | | |
|---|---|---|
| ![](ctrlpanel-rs/screenshots/01-dashboard.png) Dashboard | ![](ctrlpanel-rs/screenshots/02-processes.png) Processes | ![](ctrlpanel-rs/screenshots/02b-processes-tree.png) Process tree |
| ![](ctrlpanel-rs/screenshots/02c-processes-disk-io.png) Disk I/O by process | ![](ctrlpanel-rs/screenshots/02d-processes-columns-scrolled.png) A wide table, scrolled | ![](ctrlpanel-rs/screenshots/03-process-internals.png) Process internals |
| ![](ctrlpanel-rs/screenshots/03b-process-linked-files.png) Files it refers to | ![](ctrlpanel-rs/screenshots/03c-process-linked-file-open.png) One of them, opened | ![](ctrlpanel-rs/screenshots/03d-process-control.png) Process control |
| ![](ctrlpanel-rs/screenshots/03e-process-details-full.png) All of a process | ![](ctrlpanel-rs/screenshots/04-services.png) Services | ![](ctrlpanel-rs/screenshots/04b-services-timers.png) Timers |
| ![](ctrlpanel-rs/screenshots/04c-services-sockets.png) Sockets | ![](ctrlpanel-rs/screenshots/05-service-details.png) Service details | ![](ctrlpanel-rs/screenshots/06-startup-at-boot.png) Startup, at boot |
| ![](ctrlpanel-rs/screenshots/07-startup-stop-ssh-preview.png) Stopping SSH, preview | ![](ctrlpanel-rs/screenshots/08-startup-apps.png) Startup, apps and scripts | ![](ctrlpanel-rs/screenshots/09-startup-scheduled.png) Startup, scheduled |
| ![](ctrlpanel-rs/screenshots/09b-startup-new-job-form.png) A new job | ![](ctrlpanel-rs/screenshots/10-startup-guests.png) VMs and containers | ![](ctrlpanel-rs/screenshots/11-startup-boot.png) Startup, boot time |
| ![](ctrlpanel-rs/screenshots/12-logs.png) Logs, overview | ![](ctrlpanel-rs/screenshots/12b-logs-files.png) Log files | ![](ctrlpanel-rs/screenshots/12c-logs-rules.png) Logging rules |
| ![](ctrlpanel-rs/screenshots/12d-logs-sources.png) Log sources | ![](ctrlpanel-rs/screenshots/12e-logs-journal.png) Journal | ![](ctrlpanel-rs/screenshots/12f-logs-crashes.png) Crashes |
| ![](ctrlpanel-rs/screenshots/12g-logs-forwarding.png) Forwarding logs | ![](ctrlpanel-rs/screenshots/13-network-interfaces.png) Interfaces | ![](ctrlpanel-rs/screenshots/13b-network-listening.png) Listening sockets |
| ![](ctrlpanel-rs/screenshots/13c-network-connections.png) Connections | ![](ctrlpanel-rs/screenshots/13q-network-looking-closer.png) Connections, looking closer | ![](ctrlpanel-rs/screenshots/13r-network-connection-details.png) One connection |
| ![](ctrlpanel-rs/screenshots/13d-network-routes-dns.png) Routes and DNS | ![](ctrlpanel-rs/screenshots/13e-network-firewall.png) Firewall | ![](ctrlpanel-rs/screenshots/13f-network-rules.png) Firewall rules |
| ![](ctrlpanel-rs/screenshots/13g-network-traffic.png) Traffic by program | ![](ctrlpanel-rs/screenshots/13h-network-tools.png) Network tools | ![](ctrlpanel-rs/screenshots/13i-network-processes.png) Processes on the network |
| ![](ctrlpanel-rs/screenshots/13j-network-forwarding.png) Port forwarding | ![](ctrlpanel-rs/screenshots/13k-network-port-forward-form.png) A new port forward | ![](ctrlpanel-rs/screenshots/13l-network-diagnose.png) Diagnose |
| ![](ctrlpanel-rs/screenshots/13m-network-egress.png) Egress | ![](ctrlpanel-rs/screenshots/13n-network-capture.png) Capture | ![](ctrlpanel-rs/screenshots/13o-network-usage.png) Usage |
| ![](ctrlpanel-rs/screenshots/13p-network-alerts.png) Alerts | ![](ctrlpanel-rs/screenshots/14-storage.png) Storage, mounts | ![](ctrlpanel-rs/screenshots/14b-storage-block-devices.png) Block devices |
| ![](ctrlpanel-rs/screenshots/14c-storage-disk-usage.png) Disk usage | ![](ctrlpanel-rs/screenshots/14d-storage-fstab.png) fstab | ![](ctrlpanel-rs/screenshots/14f-storage-disks.png) Disks |
| ![](ctrlpanel-rs/screenshots/14g-storage-automount.png) Automount | ![](ctrlpanel-rs/screenshots/14h-storage-raid.png) RAID | ![](ctrlpanel-rs/screenshots/14i-storage-btrfs.png) Btrfs |
| ![](ctrlpanel-rs/screenshots/14j-storage-backups.png) Backups | ![](ctrlpanel-rs/screenshots/14k-storage-network-disks.png) Network disks | ![](ctrlpanel-rs/screenshots/14l-storage-disk-health.png) Disk health |
| ![](ctrlpanel-rs/screenshots/14m-storage-shares.png) Shares | ![](ctrlpanel-rs/screenshots/15-users.png) Accounts | ![](ctrlpanel-rs/screenshots/15b-users-groups.png) Groups |
| ![](ctrlpanel-rs/screenshots/15c-users-sudo.png) sudo rules | ![](ctrlpanel-rs/screenshots/15d-users-ssh-keys.png) SSH keys | ![](ctrlpanel-rs/screenshots/15e-users-recent-logins.png) Recent logins |
| ![](ctrlpanel-rs/screenshots/15f-users-failed-logins.png) Failed logins | ![](ctrlpanel-rs/screenshots/15g-users-login-environment.png) Login environment | ![](ctrlpanel-rs/screenshots/15h-users-directory.png) Directory |
| ![](ctrlpanel-rs/screenshots/15i-users-ldap-join-form.png) Joining LDAP | ![](ctrlpanel-rs/screenshots/15j-users-key-pairs.png) Key pairs | ![](ctrlpanel-rs/screenshots/15k-users-password-aging.png) Password aging |
| ![](ctrlpanel-rs/screenshots/16-packages.png) Updates | ![](ctrlpanel-rs/screenshots/16b-packages-installed.png) Installed packages | ![](ctrlpanel-rs/screenshots/16c-packages-search.png) Package search |
| ![](ctrlpanel-rs/screenshots/16d-packages-sources.png) Package sources | ![](ctrlpanel-rs/screenshots/16e-packages-catalog.png) Repository catalog | ![](ctrlpanel-rs/screenshots/16f-packages-recommended.png) Recommended tools |
| ![](ctrlpanel-rs/screenshots/16g-packages-flatpak.png) Flatpak | ![](ctrlpanel-rs/screenshots/17-kernel.png) Kernel | ![](ctrlpanel-rs/screenshots/17c-kernel-could-load.png) Could load |
| ![](ctrlpanel-rs/screenshots/17e-kernel-sysctl.png) sysctl | ![](ctrlpanel-rs/screenshots/17f-kernel-cgroups.png) cgroups | ![](ctrlpanel-rs/screenshots/17g-kernel-boot.png) Kernel, boot |
| ![](ctrlpanel-rs/screenshots/17h-kernel-hardware.png) Hardware | ![](ctrlpanel-rs/screenshots/18-security.png) Security checks | ![](ctrlpanel-rs/screenshots/18b-security-certificates.png) Certificates |
| ![](ctrlpanel-rs/screenshots/19-security-check.png) One check | ![](ctrlpanel-rs/screenshots/20-fix-preview.png) Fix, preview | ![](ctrlpanel-rs/screenshots/21-bulk-preview.png) Several fixes, preview |
| ![](ctrlpanel-rs/screenshots/22-firewall-preview.png) Firewall fix, preview | ![](ctrlpanel-rs/screenshots/23-history.png) Change history | ![](ctrlpanel-rs/screenshots/24-cleanup.png) Clean-up |
| ![](ctrlpanel-rs/screenshots/25-help.png) The guide to a page (<code>?</code>) | ![](ctrlpanel-rs/screenshots/26-theme-day.png) The Day theme | ![](ctrlpanel-rs/screenshots/27-tuning.png) Tuning |
| ![](ctrlpanel-rs/screenshots/27b-tuning-suggestions.png) Suggestions | ![](ctrlpanel-rs/screenshots/27c-tuning-profiles.png) Profiles | ![](ctrlpanel-rs/screenshots/27d-tuning-system-settings.png) A system setting |
| ![](ctrlpanel-rs/screenshots/28-containers.png) Containers | ![](ctrlpanel-rs/screenshots/29-troubleshoot.png) Troubleshoot | ![](ctrlpanel-rs/screenshots/29b-troubleshoot-use.png) Right now |
| ![](ctrlpanel-rs/screenshots/29c-troubleshoot-history.png) History of a day | ![](ctrlpanel-rs/screenshots/30-app.png) An app: nginx | ![](ctrlpanel-rs/screenshots/30b-app-activity.png) An app's activity |
| ![](ctrlpanel-rs/screenshots/31-settings.png) Settings | ![](ctrlpanel-rs/screenshots/31b-settings-report.png) Report | ![](ctrlpanel-rs/screenshots/31c-settings-about.png) About |
| ![](ctrlpanel-rs/screenshots/32-security-controls.png) Controls | ![](ctrlpanel-rs/screenshots/32b-security-controls-auditd.png) auditd, by purpose | ![](ctrlpanel-rs/screenshots/32c-security-selinux.png) SELinux |
| ![](ctrlpanel-rs/screenshots/32d-security-auditd-samples.png) auditd, sample rules | ![](ctrlpanel-rs/screenshots/33-investigate.png) Investigate, Start here | ![](ctrlpanel-rs/screenshots/33b-investigate-timeline.png) Time line |
| ![](ctrlpanel-rs/screenshots/33c-investigate-file.png) One file in depth | ![](ctrlpanel-rs/screenshots/33d-investigate-commands.png) Commands | ![](ctrlpanel-rs/screenshots/33e-investigate-indicators.png) Indicators |
| ![](ctrlpanel-rs/screenshots/33f-investigate-evidence.png) Evidence |  |  |

**Network, hardening and audit** ([`screenshots/hardening/`](ctrlpanel-rs/screenshots/hardening/), Ubuntu 24.04)

| | | |
|---|---|---|
| ![](ctrlpanel-rs/screenshots/hardening/01-network-interfaces.png) Interfaces | ![](ctrlpanel-rs/screenshots/hardening/02-network-listening.png) Listening | ![](ctrlpanel-rs/screenshots/hardening/03-network-connections.png) Connections |
| ![](ctrlpanel-rs/screenshots/hardening/04-network-routes-dns.png) Routes and DNS | ![](ctrlpanel-rs/screenshots/hardening/05-network-firewall-off.png) Firewall off | ![](ctrlpanel-rs/screenshots/hardening/06-security-checks.png) Checks |
| ![](ctrlpanel-rs/screenshots/hardening/07-security-problems.png) Problems only | ![](ctrlpanel-rs/screenshots/hardening/08-check-detail-network.png) Network check | ![](ctrlpanel-rs/screenshots/hardening/09-fix-preview-sysctl.png) sysctl fix preview |
| ![](ctrlpanel-rs/screenshots/hardening/10-check-detail-ssh.png) SSH check | ![](ctrlpanel-rs/screenshots/hardening/11-bulk-fix-preview.png) Bulk fix preview | ![](ctrlpanel-rs/screenshots/hardening/12-firewall-fix-preview.png) Firewall fix preview |
| ![](ctrlpanel-rs/screenshots/hardening/13-firewall-keep-or-roll-back.png) Keep or roll back | ![](ctrlpanel-rs/screenshots/hardening/14-firewall-kept.png) Firewall kept | ![](ctrlpanel-rs/screenshots/hardening/15-network-firewall-on.png) Firewall on |
| ![](ctrlpanel-rs/screenshots/hardening/16-history.png) History | ![](ctrlpanel-rs/screenshots/hardening/17-rollback-preview.png) Rollback preview | ![](ctrlpanel-rs/screenshots/hardening/18-rolled-back.png) Rolled back |
| ![](ctrlpanel-rs/screenshots/hardening/20-audit.png) `audit` | ![](ctrlpanel-rs/screenshots/hardening/21-audit-fail-only.png) `audit --fail-only` | ![](ctrlpanel-rs/screenshots/hardening/22-audit-json.png) `audit --json` |
| ![](ctrlpanel-rs/screenshots/hardening/23-history-cli.png) `history` | ![](ctrlpanel-rs/screenshots/hardening/24-journal-record.png) Journal record | ![](ctrlpanel-rs/screenshots/hardening/25-checks-markdown.png) `checks --markdown` |

**Apps, loader and modules** ([`screenshots/apps/`](ctrlpanel-rs/screenshots/apps/), Ubuntu 24.04 with nginx and HAProxy)

| | | |
|---|---|---|
| ![](ctrlpanel-rs/screenshots/apps/01-app-nginx-overview.png) nginx overview | ![](ctrlpanel-rs/screenshots/apps/02-app-nginx-config.png) nginx config files | ![](ctrlpanel-rs/screenshots/apps/03-app-nginx-file.png) A config file |
| ![](ctrlpanel-rs/screenshots/apps/04-app-nginx-edit-preview.png) Edit preview | ![](ctrlpanel-rs/screenshots/apps/05-app-nginx-edit-applied.png) Edit applied | ![](ctrlpanel-rs/screenshots/apps/06-app-nginx-effective.png) `nginx -T` |
| ![](ctrlpanel-rs/screenshots/apps/07-app-nginx-logs.png) nginx log | ![](ctrlpanel-rs/screenshots/apps/08-app-sshd-overview.png) sshd overview | ![](ctrlpanel-rs/screenshots/apps/09-app-sshd-edit-preview.png) sshd edit preview |
| ![](ctrlpanel-rs/screenshots/apps/10-app-sshd-keep-or-roll-back.png) sshd keep or roll back | ![](ctrlpanel-rs/screenshots/apps/11-app-sshd-rolled-back.png) sshd rolled back | ![](ctrlpanel-rs/screenshots/apps/12-kernel-could-load.png) Could load |
| ![](ctrlpanel-rs/screenshots/apps/13-kernel-preload.png) Rootkit scan: preload | ![](ctrlpanel-rs/screenshots/apps/14-kernel-preload-detail.png) A preload finding | ![](ctrlpanel-rs/screenshots/apps/15-security-loader-checks.png) Loader checks |
| ![](ctrlpanel-rs/screenshots/apps/16-history.png) History | ![](ctrlpanel-rs/screenshots/apps/20-apps.png) `apps` | ![](ctrlpanel-rs/screenshots/apps/21-apps-show-nginx.png) `apps show nginx` |
| ![](ctrlpanel-rs/screenshots/apps/22-apps-check.png) `apps check` | ![](ctrlpanel-rs/screenshots/apps/23-preload.png) `preload` | ![](ctrlpanel-rs/screenshots/apps/24-modules.png) `modules` |

**Network interfaces** ([`screenshots/net/`](ctrlpanel-rs/screenshots/net/), netplan, systemd-networkd and NetworkManager)

| | | |
|---|---|---|
| ![](ctrlpanel-rs/screenshots/net/01-net-interfaces.png) Interfaces | ![](ctrlpanel-rs/screenshots/net/02-net-details-netplan.png) netplan details | ![](ctrlpanel-rs/screenshots/net/03-net-form.png) The form |
| ![](ctrlpanel-rs/screenshots/net/04-net-form-preview.png) Form preview | ![](ctrlpanel-rs/screenshots/net/05-net-keep-or-roll-back.png) Keep or roll back | ![](ctrlpanel-rs/screenshots/net/06-net-kept.png) Kept |
| ![](ctrlpanel-rs/screenshots/net/07-net-details-networkmanager.png) NetworkManager details | ![](ctrlpanel-rs/screenshots/net/08-net-add-preview.png) Add an interface | ![](ctrlpanel-rs/screenshots/net/09-net-form-error.png) A refused value |
| ![](ctrlpanel-rs/screenshots/net/20-net.png) `net` | ![](ctrlpanel-rs/screenshots/net/21-net-show.png) `net show` | ![](ctrlpanel-rs/screenshots/net/22-net-set-dry-run.png) `net set --dry-run` |

**Accounts, storage, packages and firewall rules** ([`screenshots/manage/`](ctrlpanel-rs/screenshots/manage/))

| | | |
|---|---|---|
| ![](ctrlpanel-rs/screenshots/manage/01-users-new-form.png) New account form | ![](ctrlpanel-rs/screenshots/manage/02-users-new-preview.png) New account preview | ![](ctrlpanel-rs/screenshots/manage/03-storage-fstab.png) fstab |
| ![](ctrlpanel-rs/screenshots/manage/04-storage-fstab-add-preview.png) fstab add preview | ![](ctrlpanel-rs/screenshots/manage/05-packages-search.png) Package search | ![](ctrlpanel-rs/screenshots/manage/06-packages-install-preview.png) Install preview |
| ![](ctrlpanel-rs/screenshots/manage/07-network-rules.png) Firewall rules | ![](ctrlpanel-rs/screenshots/manage/08-network-rule-preview.png) Rule preview | ![](ctrlpanel-rs/screenshots/manage/20-user-add-dry-run.png) `user add --dry-run` |
| ![](ctrlpanel-rs/screenshots/manage/21-fstab.png) `fstab` | ![](ctrlpanel-rs/screenshots/manage/22-pkg-search.png) `pkg search` | ![](ctrlpanel-rs/screenshots/manage/23-fw.png) `fw` |

</details>

## Build and run

### Build

The one-line build is [From source](#from-source); every step is in
[Install step by step](#install-step-by-step). You need Rust 1.88 or newer on Linux (or in a Linux
container). By hand, with the tests:

```bash
cd ctrlpanel-rs
cargo build --release --locked
cargo test --locked
sudo sh packaging/install.sh --bin target/release/ctrlpanel
```

`install.sh` puts the binary, man page and bash/zsh/fish completions under `/usr/local` (or
`--user`). A binary built this way needs the build machine's glibc or newer; `sh
packaging/release.sh` builds a portable glibc 2.17 binary with cargo-zigbuild, plus a .deb, an
.rpm, the Arch source tarball, a CycloneDX SBOM and `SHA256SUMS`, all into `dist/`, which is not
committed: attach it to a GitHub release instead. Fleets (Ansible, cloud-init, Proxmox `pct push`),
signing, verification, upgrades and removal are in [`docs/DEPLOY.md`](ctrlpanel-rs/docs/DEPLOY.md).

![Deployment overview: get, verify, install, and what ends up on each host](ctrlpanel-rs/docs/deployment.svg)

### Common commands

How to start the panel is under [Quick start](#quick-start).

```bash
ctrlpanel audit                                  # read-only audit as a normal user (some checks report ERROR)
sudo ctrlpanel audit --fail-only                 # what fails, with evidence
sudo ctrlpanel audit --json > audit.json         # exit 2 if anything fails: a CI gate
sudo ctrlpanel fix ssh-x11 --dry-run             # preview one fix, change nothing
sudo ctrlpanel fix --failed                      # every failing check that is safe in bulk
sudo ctrlpanel history                           # every recorded change
sudo ctrlpanel rollback latest                   # undo the last one
sudo ctrlpanel startup                           # everything that starts at boot, login or on a schedule
sudo ctrlpanel tune suggest                      # tuning suggestions for what runs here
sudo ctrlpanel tune set io_scheduler:sda mq-deadline   # one setting, now and at boot
ctrlpanel settings                               # settings of SSH, passwords, journal, power, DNS, updates
ctrlpanel settings show logind.HandleLidSwitch   # one: what it does, what each value means, what sets it
sudo ctrlpanel settings set logind.HandleLidSwitch ignore   # change it, previewed and reversible
sudo ctrlpanel troubleshoot                      # what is wrong right now, worst first
sudo ctrlpanel investigate collect               # an incident: first the evidence, in one archive
sudo ctrlpanel investigate timeline 6h           # what happened in the last six hours
sudo ctrlpanel investigate file /usr/bin/ssh     # one file in depth
sudo ctrlpanel investigate sweep report.txt      # is anything here that a report names?
sudo ctrlpanel scan                              # the rootkit scan (exit 2 on an alert)
sudo ctrlpanel preload --json                    # loader hijack indicators (exit 2 on an alert)
sudo ctrlpanel modules --json                    # module indicators (exit 2 on an alert)
sudo ctrlpanel apps edit nginx /etc/nginx/nginx.conf   # edit, nginx -t, reload, undo on failure
sudo ctrlpanel net connections                   # every connection now, with its program and container
sudo ctrlpanel net connections watch             # a line as each opens and closes, until Ctrl-C
sudo ctrlpanel net connections watch packets hook   # the same with protocol and site, and the shortest ones' program
ctrlpanel checks --markdown                      # the full check catalog with references
ctrlpanel guide security auditd                  # what a page of the panel is for, and what to look for
```

Exit status: `0` done; `1` refused, failed, cancelled or rolled back; `2` something was found: a
failing check (`audit`), an alert (`preload`, `modules`, `scan`, `investigate`), a critical finding
(`troubleshoot`, `apps stats`), a failing drive (`smart`), a layer that fails (`net diagnose`), a
risk or a share that doesn't answer (`shares`), a changed file (`controls aide check`); `3`
`investigate sweep` or `investigate files` found no alert, but couldn't look at everything. Every
command and option is in [`docs/OPTIONS.md`](ctrlpanel-rs/docs/OPTIONS.md) and `man ctrlpanel`.

### Keys

The ones used most. `?` lists the keys of the page on screen, and the reference has
[all of them](ctrlpanel-rs/README.md#keys).

| Key | Action |
|---|---|
| `1`..`9`, `0`, `-`, `=`, `+`, `*`, `!`, `@` | jump to a section (or click it; `+` is Tuning, `*` Containers, `!` Troubleshoot, `@` Investigate) |
| `Tab` | next section |
| `↑` `↓` in the sidebar (where the keyboard starts; `←` returns to it) | change the section (`→` or Enter go into it; its sub-sections show under it, nested ones a step further in: click one, or `v` inside it) |
| `/` (or click the filter box) | filter the current list; Esc clears |
| `<` `>` (or click a column header) | sort by the previous, next column; a second click turns the order round |
| `Enter` (or double-click a row) | details, with a button for each of the row's actions |
| `e` where offered (or the ✎ button) | edit the configuration file behind what is shown, in the panel's editor (Ctrl-S saves to a preview, F2 opens `$EDITOR`, Esc closes); checked, reloaded, reversible. In an app: the file a `sites-enabled` link points to, and from any tab but Config the app's main configuration file |
| `F5`, `?`, `A`, `T`, `q` | read the page again, the guide to it and its keys, About, next colour theme, quit |
| `,` (or click Settings in the sidebar) | the Settings section: Settings, grouped (Look: colour theme, animations, wide columns, symbols; Start-up: the section to open at, opening on SSH logins; This machine: recommended tools, system profiles; the settings file, `~/.config/ctrlpanel/config`), where Enter changes the one selected (a toggle flips, a choice opens a box with that setting alone); Report (write any report, open the ones written before) and About |
| `y` (or click y copy) | Copy: the selected row, the whole table as filtered and sorted (tab-separated or Markdown), a text page's every line (Kernel › Hardware, say) or the screen as drawn; to the clipboard (OSC 52), to a 0600 file in the reports folder, or both. Or hand the mouse to the terminal to select as usual, until the next key |
| The header | the host line (the kernel, then the uptime, give way on a narrow terminal) and the live meters spread evenly across their row; one line where both fit (about 190 columns) |
| a click on a header meter | CPU, memory and swap open Processes, load opens Troubleshoot › Right now, disk opens Processes › Disk I/O, network opens Network › Traffic, temperature opens the Dashboard |
| `F12` (or click F12 terminal) | the terminal panel: a shell in the lower part of the window; F12 hides it, `Ctrl-]` gives the keys back to the panel, Shift-PgUp/PgDn scroll. It runs outside the change engine (no preview, no roll back), opening it is logged to the journal, and it is off in `--dry-run` |
| Security: `f`, `space`, `a`, `F` | fix one, select, select all low-risk, fix selection |
| Security: `u` | undo the last change; the Change history tab rolls back any (Enter) |
| Startup: `e`/`d`, `E`/`D`, `m`/`M` | start at boot or not (capitals also act now), mask or unmask |
| `→` `←` in a wide table (or Shift-wheel, or drag the bar on its bottom edge) | scroll its columns; `←` at the first column goes to the sidebar |
| A click in the status line | on a file it names (a saved report, say): opens it, Markdown formatted; elsewhere: copies the message. Shift+drag selects text in most terminals |
| `W` (or click Columns in the toolbar) | every column at the width of its longest value, nothing cut short (`→` brings in the ones past the edge), or fitted to the screen again; remembered |
| In a popup: `Tab`, `Enter`, `Esc` | pick a file or a reference it names, open it on top, go back one level (`q` closes them all). A reference: `r` reads it here, `y` copies its address, `o` opens it in the desktop's browser |
| Boxes on top of boxes: `Esc`, `Ctrl-W` | a box opened from another (a form from a popup, its preview from the form) sits a step down and to the right of it, the ones under it faded; `Esc`, `n` or ‹ Back returns to the box under it as you left it, `Ctrl-W` or ✕ Close all closes them all, except unsaved text in the editor |
| The bar over a table | the filter, the sort and the column widths to click, and the section's own toggles; each shows its key |
| Dashboard: `b`, `r` | reboot or power off (now or scheduled), restart what needs it |
| Processes: `p`, `z`/`c`, `s` | priority, CPUs and limits; freeze and resume; send any signal |
| Services: `u`, `o` | edit the unit file, or its override drop-in |
| Users: `p`, `e`, `F`; SSH keys: `n`, `x`, `f` | password, aging and expiry, reset failed logins; add, remove a key, fix permissions |
| Users, Key pairs: `n`, `i`, `c`, `a`, `E`, `p`, `x`, `f` | new key pair, import by paste, copy the public key, let it log in here, export a private copy, passphrase, delete, fix permissions |
| Logs › Journal: `f`, `e`, `p`, `K`, `a` | filters; errors this boot, errors in the previous boot, kernel, everything |
| Logs › Forwarding: `a`, `u`, `x`, `t` | send to a collector (rsyslog), upload the journal, remove the panel's forward, log a test message |
| Startup › Scheduled: `n` | a new job (systemd timer or cron) |
| Packages: `h` (Installed), `t`, `e` (Sources) | hold or release; a repository on or off, edit its file |
| Security › Certificates: `n`, `x`; Controls › AppArmor or SELinux: Enter, `m`, `c`, `e`; its Overview: Enter, `l`, `f`, `o`, `E`, `c` | trust or stop trusting a CA; flip a boolean, SELinux mode, AppArmor complain or enforce; a denial's why and fix, label the port or files, the boolean audit2why names, a profile's overrides |
| Storage › Volumes and swap: `e`, `n` | extend a logical volume, add a swap file |
| Storage › Shares: `n`, `s`, `m`, `p`, `x` | export over NFS, share with Samba, mount another machine's share, set a Samba password, remove the panel's |
| Storage › Shares, Mounts, Disks: `M`; `R` | reconnect a share (`umount -f`, mount again, check it answers) or remount a local file system with its fstab options; read the open tab again (Shares checks the mounts again, and does so every 30 s on its own) |
| `*` (Containers): `s`/`x`/`r`, `l`, `p`, `D` | start, stop, restart; logs; restart policy; delete a stopped one |
| Tuning › System settings: `Enter`, `i`, `x`, `c`, `a` | change a setting, its details, take the panel's value back, only the changed ones, also those this system doesn't have |
| Investigate › Timeline: `t`, `w`, `E`; Files: `f`; Indicators, Evidence: `n` | the ten minutes around an event, the window, export; examine a file by its path; a new search, a new collection |

## Platform support

| Family | Status |
|---|---|
| Debian, Ubuntu, Proxmox VE | **Tested**: Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04 booted with systemd 249 to 259, every management suite; Ubuntu 24.04 and Debian 12 in QEMU for what needs a kernel of its own (disks and LVM, RAID, AppArmor and LSMs, kernel modules, temperatures, network disks, shares, rootkit scan, troubleshooting). Proxmox's own tools are untested |
| RHEL, AlmaLinux, Rocky, CentOS Stream, Fedora, Amazon Linux | **Tested**: AlmaLinux 8, 9 and 10, Rocky 8, CentOS Stream 9 and 10, Fedora 41 and 44, Amazon Linux 2023 booted with systemd 239 to 259, every management suite (dnf 4 and dnf5, firewalld, crypto policies, grubby); Fedora 44 in QEMU with SELinux enforcing for the kernel suites |
| Arch, CachyOS | **Tested** on Arch booted with systemd 262 (pacman, arch-audit, every management suite); CachyOS is untested |
| Other Linux | views work; package and some hardening features report "unsupported" |

Linux only (it reads `/proc`, `/sys` and systemd); building for another OS is a compile error.
Only x86-64 has been built and run. The header shows "untested" on other families. With systemd
older than about version 240, some views have less detail. How the distributions were tested, and
every result, is in [tests/e2e](ctrlpanel-rs/tests/e2e/README.md#every-distribution-at-once).

### Tests

- `cargo test`: the unit tests. Five run only when asked: `real_tree` in `src/sys/modules.rs` needs
  `CTRLPANEL_KROOT` pointing at a real module tree, `conformance_files` in `src/sys/mmdb.rs` needs
  GeoIP test files, `a_folder_of_scripts` in `src/security/script.rs` needs `CTRLPANEL_SCRIPTS`,
  and `vendor_urls` in `src/sys/repocat.rs` and `print_references` in `src/refs.rs` list addresses
  for `repo_urls.py` and `ref_urls.py` to check. Whole plans run inside a temporary root directory
  with scripted command output, so apply and rollback are tested without touching the build machine.
  The [test workflow](.github/workflows/test.yml) runs them on every pull request and every commit
  to `main`.
- `src/fuzz_tests.rs`: randomized parser, reader and plan tests.
- `src/doc_tests.rs`: the man page, completions, `OPTIONS.md` and package versions checked
  against `--help` and `Cargo.toml`, and the panel's sections and the counts in the READMEs
  against the code.
- [`tests/e2e/`](ctrlpanel-rs/tests/e2e/): real changes on real systems, each checked with the
  system's own tools and rolled back: every management suite in containers booted with systemd
  on 15 distributions (`sweep.py`), the kernel suites in QEMU (`sweep_vm.py`), the command-line
  matrix (as root and as a normal user) and the panel fuzzer in 19 images where systemd isn't running
  (`compat.sh`), panel tests driven through a terminal emulator, interruption tests (`kill -9`,
  SIGHUP, Ctrl-C mid-change), the deployment tests, and the screenshot capture scripts.

## Known limits

The short version; the full list is in
[`ctrlpanel-rs/README.md`](ctrlpanel-rs/README.md#blind-spots-and-limits).

- **PAM**: password history and `nullok` are reported, not changed. Where pam-auth-update or
  authselect doesn't manage the stack, you get guidance instead of a fix.
- **sshd `Match` blocks** aren't evaluated for each connection. A check names a block that loosens a
  setting and warns; a fix doesn't change the block.
- **Syscall-hooking kernel rootkits** can hide from every check here; the loader and module views,
  the process signs and the Startup marks raise the cost of hiding, they don't prove absence. A
  kernel rootkit answers every read of /proc and /sys; the trustworthy check is from outside
  (trusted boot media, a memory image), and prevention (Secure Boot, module signing, lockdown)
  is what stops it.
- **Containers**: kernel, module, audit and clock checks are N/A, so audit the host separately.
- **One-way operations**: package upgrades and clean-ups can't be rolled back; a package rollback
  reinstalls the current repository version, not necessarily the one removed.
- **A dropped SSH session** leaves the terminal window reporting mouse clicks (the panel can't
  turn that off once the connection is gone), so the next shell in that window may print
  sequences like `0;34;12M` on a click or scroll. Run `reset` (or open a new window).
- **Firewall**: rules are managed in ufw, firewalld, nftables and iptables, but turning a firewall
  on means ufw or firewalld. In a ruleset written by hand, only the rules ctrlpanel added can be
  changed in the form; the rest is edited in its file.
- **Connections**: unless it looks closer (`s`), the list has no protocols and names, and UDP only where a program
  connected its socket; what is sent without that has no other end the kernel could name (Listening shows the socket).
  ICMP is never in it: Capture shows it.
- **VLANs and Wi-Fi** aren't in the network form: they are edited in the file behind the interface.
- **Never run for real**: Proxmox's `qm`, `pct` and `proxmox-boot-tool`, update-grub and bootctl. What
  uses them follows their documentation and is unit-tested only. The other tests ran in containers and
  in QEMU, under an enforcing SELinux policy too, but not on bare metal or production servers.

## Repository layout

```text
.
├── README.md                  this overview
├── LICENSE                    MIT
└── ctrlpanel-rs/              the project
    ├── Cargo.toml, Cargo.lock
    ├── README.md              the full reference (compiled into the doc tests; keep it there)
    ├── src/
    │   ├── main.rs            CLI and entry point
    │   ├── app.rs, ui.rs      TUI shell, dialogs, keep-or-revert, theme, tables
    │   ├── views/             one file per section
    │   ├── engine.rs          plans, preview and diff, apply with backups, rollback, audit log, lock
    │   ├── engine/edits.rs    a rollback that keeps later edits
    │   ├── security/          the 191 checks, their fixes, and tests
    │   ├── sys/               read-only collectors and plan builders (startup/, forensics/, apps, preload, modules ...)
    │   ├── guide.rs, refs.rs  the guide to every page (its text is docs/GUIDE.md), the references that open
    │   ├── investigate.rs, settings_cmd.rs, report.rs, sysprofile.rs
    │   │                      the investigate, settings, report and profile commands
    │   ├── cleanup.rs, editor.rs, distro.rs, fsys.rs, util.rs
    │   └── doc_tests.rs, fuzz_tests.rs
    ├── tests/e2e/             end-to-end tests in containers and QEMU, and screenshot capture
    ├── assets/                the logo: logo.svg, wordmark.svg, logo-64 to -512.png
    ├── docs/                  DEPLOY.md, GUIDE.md, OPTIONS.md, COVERAGE.md, UI-STANDARD.md, deployment.svg,
    │                          and what draws it and the logo
    ├── packaging/             get.sh, bootstrap.sh, install.sh, release.sh, man page, completions, deb/, rpm/,
    │                          arch/, repo/ (apt, dnf and pacman repositories), ansible/, examples/ (auditd,
    │                          sudoers, Vector, cloud-init), SBOM
    ├── screenshots/           every section, plus apps/, hardening/, manage/, net/
    └── vendor/                crossterm 0.29.0 with two small fixes, and the patch
```

## Documentation

| Document | What it covers |
|---|---|
| [`ctrlpanel-rs/README.md`](ctrlpanel-rs/README.md) | the full reference: every section, command, key, check (with CIS/STIG IDs), clean-up task, test and limit |
| [`ctrlpanel-rs/docs/DEPLOY.md`](ctrlpanel-rs/docs/DEPLOY.md) | install, packages, Ansible, Proxmox, cloud-init, verifying a release, audit trail and SIEM, upgrade and removal |
| [`ctrlpanel-rs/docs/OPTIONS.md`](ctrlpanel-rs/docs/OPTIONS.md) | every command, option, key and file |
| [`ctrlpanel-rs/docs/GUIDE.md`](ctrlpanel-rs/docs/GUIDE.md) | what each page is for, what to look for, what to do and what to mind, with references; the text behind `?` and `ctrlpanel guide` |
| [`ctrlpanel-rs/docs/COVERAGE.md`](ctrlpanel-rs/docs/COVERAGE.md) | common administration tasks (the RHCSA exam's study points, and more), where the panel does each, and what it doesn't do |
| [`ctrlpanel-rs/tests/e2e/README.md`](ctrlpanel-rs/tests/e2e/README.md) | running the end-to-end tests and capturing screenshots |
| `man ctrlpanel` | the manual page (`ctrlpanel manpage \| man -l -` before installing) |

## About

**AIP Linux Control Panel** (`ctrlpanel`) is a product of **TRUValue Information Security**.

| | |
|---|---|
| **Website** | <https://truv.is> |
| **Contact** | <truvis.thornton@truv.is> |
| **GitHub** | <https://github.com/Truvis/AIP-LinuxControlPanel> |
| **Issues and requests** | <https://github.com/Truvis/AIP-LinuxControlPanel/issues> |
| **Full reference** | [`ctrlpanel-rs/README.md`](ctrlpanel-rs/README.md) |

In the panel, press `A` or click the mark at the top left for Settings › About (version,
copyright, website, contact, GitHub, and where the panel keeps what it writes). `ctrlpanel --help`
ends with the same details, and `man ctrlpanel` has them under AUTHORS, REPORTING BUGS and COPYRIGHT.

### Copyright and license

Copyright (c) 2026 TRUValue Information Security. Released under the MIT License: see [`LICENSE`](LICENSE) and
[`ctrlpanel-rs/LICENSE`](ctrlpanel-rs/LICENSE). crossterm, vendored under
`ctrlpanel-rs/vendor/`, keeps its own MIT license; the licenses of every crate compiled into a
release are in its `THIRD-PARTY-LICENSES.txt`.
