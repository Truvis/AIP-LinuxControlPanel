<p align="center"><img src="assets/wordmark.svg" alt="ctrlpanel: AIP Linux Control Panel" width="560"></p>

# ctrlpanel

A Linux control panel for the terminal, in Rust and ratatui. It shows the system's internals
in plain views (processes down to namespaces and capabilities, services and their sandboxing
score, everything that starts at boot or on a schedule, the journal, sockets, mounts, accounts,
packages, kernel parameters) and runs four kinds of work through one change engine: everyday
administration, startup changes, a hardening audit with fixes, and disk clean-ups.

![Security view](screenshots/18-security.png)

Every change is previewed (exact commands, a diff for every file), backed up, validated,
recorded and, where the system allows, reversible. No shell line is built from what is read; untrusted text
(unit descriptions, log lines, file names, old file content in previews) is stripped of
terminal escape sequences before it is drawn.

- **Install and deploy**: [docs/DEPLOY.md](docs/DEPLOY.md), with a diagram: install.sh, the
  .deb and .rpm, Arch, Ansible, Proxmox, cloud-init, verifying a release, the audit trail in a
  SIEM, upgrades and removal.
- **Every command, option, key and file**: [docs/OPTIONS.md](docs/OPTIONS.md), and the manual
  page (`man ctrlpanel` once installed, or `ctrlpanel manpage | man -l -`).
- **What each page is for**, what to look for and what to mind, with references:
  [docs/GUIDE.md](docs/GUIDE.md), the same text as the Help box (`?`) and `ctrlpanel guide`.
- **How boxes, keys and words are meant to look**: [docs/UI-STANDARD.md](docs/UI-STANDARD.md).

## Quick start

One line installs the newest release on x86-64 with glibc 2.17 or newer: the .deb with apt, the .rpm
with dnf, and on Arch and any other distribution the binary under `/usr/local`. Nothing is compiled,
and each download is checked against the release's `SHA256SUMS` first. Run it as your normal user (it
uses `sudo` only for the installing itself):

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/get.sh) | sh
```

Then `sudo ctrlpanel`. **Upgrade** with the same line. It says "installed already" when there is nothing newer, and an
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

`--version X.Y.Z` takes a certain release (also to go back to an older one), `--local` installs under
`/usr/local` instead of the package, `--dry-run` says what it would run. The script is
[packaging/get.sh](packaging/get.sh). The packages by hand:

```bash
# Debian, Ubuntu, Proxmox VE
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.7.1/ctrlpanel_0.7.1-1_amd64.deb
sudo apt install ./ctrlpanel_0.7.1-1_amd64.deb
```

```bash
# RHEL, AlmaLinux, Rocky, Fedora
curl -fLO https://github.com/Truvis/AIP-LinuxControlPanel/releases/download/v0.7.1/ctrlpanel-0.7.1-1.x86_64.rpm
sudo dnf install ./ctrlpanel-0.7.1-1.x86_64.rpm
```

The update for each way to install is in [docs/DEPLOY.md, Update](docs/DEPLOY.md#update). Releases aren't
signed; `SHA256SUMS` in each has the checksums. Arch, fleets, machines without internet
access, verifying and removal: [docs/DEPLOY.md](docs/DEPLOY.md).

From source, in one line: it works out the distribution, installs whatever is missing (git, curl, a C compiler,
CA certificates, Rust 1.88 or newer through rustup), clones the repository, builds ctrlpanel and
installs it with its man page and completions. Run it as your normal user (it uses `sudo` only
for packages and the install):

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh) | sh
```

Options go after `sh -s --` (`--user`, `--ref TAG`, `--dir DIR`, `--dry-run`); to read it first,
`curl -fsSLO https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh && less bootstrap.sh && sh bootstrap.sh`. The script is
[packaging/bootstrap.sh](packaging/bootstrap.sh); the manual steps are in
[Install step by step](https://github.com/Truvis/AIP-LinuxControlPanel#install-step-by-step).

**Upgrade** a ctrlpanel built this way with the same line: it updates the clone in
`~/AIP-LinuxControlPanel` to the newest `main`, rebuilds and replaces the binary, man page and
completions (install.sh says "upgraded A -> B"; the change history stays):

```bash
(curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh || wget -qO- https://raw.githubusercontent.com/Truvis/AIP-LinuxControlPanel/main/ctrlpanel-rs/packaging/bootstrap.sh) | sh
```

Repeat the install's options: `| sh -s -- --user` for a `~/.local` install, `--dir DIR` for a
clone somewhere else. The install prints them at its end.

## Sections

| Key | Section | What you see | What you can do |
|---|---|---|---|
| 1 | Dashboard | host, OS, uptime, load, CPU per core, memory and swap, pressure stall (PSI), network throughput, disks, temperatures from hwmon and the thermal zones (CPU, NVMe, SATA through drivetemp, ACPI and ARM zones), batteries, NVIDIA GPUs (nvidia-smi), the BMC's sensors (ipmitool) and SMART for drives with no sensor of their own, each good, warm, hot or critical against the limits its own hardware gives (coretemp's TjMax, NVMe's thresholds, a drive's SCT limits, trip points, a battery's charging limit, a GPU's slowdown and shutdown points, the BMC's thresholds; `c` shows every limit and where it comes from, and what would read more sensors) and SMART health (with smartctl, as root; a drive's line opens Storage › Disk health), pending updates and security updates, who is logged in now (terminal, where from, idle time and the command in the foreground of each terminal), recent logins (last), failed SSH logins in the last day, failed units, hardening score, recent changes (ctrlpanel's own and the package manager's log), recent journal errors, disk I/O per disk (reads and writes per second with sparklines, the busiest disk), activity (context switches and new processes per second, running and blocked tasks), language, keyboard layout and time synchronization | set host name, time zone, NTP, language and keyboard layout (`l`); `s` shows the time sources and offset (chrony or timesyncd); reboot or power off now or at a time; a click on a summary line or a change opens its section |
| 2 | Processes | CPU, memory, threads, state; Enter shows executable, cgroup, every namespace (marked when it differs from PID 1), effective capabilities, seccomp, NoNewPrivs, open files, sockets (TCP, UDP and unix, with paths), environment variable names (values hidden). The SIGNS column flags what hides what it is: a user process named like a kernel thread (ATT&CK T1036.004; real kernel threads carry PF_KTHREAD), a program running from memory (memfd, T1620), from /tmp, /var/tmp or /dev/shm, or deleted since it started with nothing in its place (T1070.004), and raw or packet sockets that see traffic without a listening port (T1205.002, the BPFDoor technique; DHCP clients, tcpdump and the like are noted, not flagged), also where only a thread with files of its own has one, or (since Linux 6.14) an io_uring. Tree, the second tab, is a view for triage: every process under its parent with user, age, CPU, memory, the ports it listens on, the hosts it talks to, its signs, threads, disk reads and writes per second, open files and sockets, state and command line; branches fold, and Enter shows everything about one, including the chain of parents up to PID 1 and its raw /proc files. Disk I/O, the third tab (or `d`, or a click on the Dashboard's Disk I/O panel): the processes reading and writing storage now, busiest first, with their totals (`a`: everything since each started) | TERM, KILL, HUP, freeze and resume, any signal; priority, scheduling, I/O class, CPU affinity, OOM adjustment and open-files limit (`p`); `f` (or "Suspicious only") shows just the flagged ones |
| 3 | Services | services, timers, sockets; state, enablement, `systemd-analyze security` exposure score; Enter shows properties, the worst sandboxing gaps, the unit file and drop-ins | start, stop, restart, enable, disable, show the unit's newest journal entries, edit the unit or an override drop-in, set resource limits (memory, CPU quota, tasks, nice, open files) as a drop-in (`L`) |
| 4 | Startup | units that start at boot with this boot's start time (hand-wired links, template instances and SysV scripts too), VMs and containers that start with the host (Proxmox, libvirt, LXC, Incus, Docker, Podman, quadlets), desktop autostart apps, rc.local, kernel modules loaded at boot, generators, login scripts, sshrc, motd scripts, udev rules, /etc/ld.so.preload, network and cloud-init hooks, lingering users, user units, systemd timers, cron (including `@reboot`), anacron, at jobs, cron.daily and friends, boot time, critical chain, boot loader, boot entries and kernel command line; items whose command runs from a temporary or unusual hidden directory, downloads and runs something (curl or wget piped to a shell), decodes base64 or looks like a reverse shell are marked ⚠, with the reasons in their details (systemd units' ExecStart lines aren't judged yet) | start at boot or not (optionally now too), mask, turn any listed item on or off, start a VM or container at boot and set its order, default target, default boot entry, GRUB menu timeout, kernel parameters |
| 5 | Logs | where logs go and what is logged. Overview: the journal (where it really is, its size, every journald.conf setting with the file that sets it or its default), the syslog daemon and whether it receives the journal (imjournal, or ForwardToSyslog with imuxsock), what leaves the host, auditd and logrotate. Files: every log file under /var/log (and any other `.log` file a process has open) with its size, rotated copies, last write, what writes it (the rsyslog or syslog-ng rule, auditd, or the program that keeps it), which process has it open, and what goes in, in words. Rules: every routing rule (rsyslog selectors, property and `if` filters, syslog-ng log paths, journald's outputs, audit rules) in words. Sources: which programs wrote to the journal this boot, how much, how severe, and which files their entries reach. Journal: the journal itself, by boot, priority, unit, program, time and text. Crashes: core dumps recorded by systemd-coredump (program, signal, user, time, size) | Enter: a file's rules and rotation, a rule, a program's facilities and destinations, a crash's `coredumpctl info` |
| 6 | Network | every firewall rule by interface, OPNsense-style: a chip per interface (all interfaces first), the rules to this server, passing through and from it in the order the kernel checks them, a jumped-to chain's rules under the jump, a verdict map as one rule for each element, IPv4 and IPv6 copies once, hits, and who made each (ctrlpanel, wg-quick's PostUp lines, the saved rules file, Docker, ufw, firewalld, fail2ban), the effective default per direction; a new rule on an interface's tab is for that interface; the numbered list of the rules added to the firewall in charge; interfaces and the tool that configures each one (NetworkManager, netplan, systemd-networkd, ifupdown, ifupdown2) with its IPv4 and IPv6 settings, static routes and file, bridges and bonds with their members, listening sockets with owning process and whether they're reachable from the network, routes, DNS, firewall status; Connections: every connection of this machine and its containers, live, as it opens, moves data and closes, with its program, container, rates, round trip and segments sent again, asked from the kernel over netlink (sock_diag(7); no packet is read unless `s` [looks closer](#looking-closer): protocols, sites, the bytes of UDP, the program of the shortest ones); Enter says everything about one in words, `/` picks them with the words of [`net connections filter`](#connections-on-the-command-line); Traffic: the same list added up by program (in and out per second, totals, TCP connections, UDP sockets, the remote each talks to most); Enter opens the process popup, `o` shows the program's connections; Tools: ping, route lookup, DNS lookup and a TCP port test; Processes: the process tree (see Processes) limited to processes with sockets; Forwarding: port forwards, masquerading and IPv4 forwarding through the firewall in charge, other NAT rules left alone; Diagnose (see [Network diagnosis](#network-diagnosis)): an interface checked layer by layer with the first failure as the verdict, a speed test, the path hop by hop, every interface side by side, a LAN test, live rates with errors and drops, TCP health per connection, and the history of runs; Usage and Alerts (see [Network monitoring](#network-monitoring)): each interface's traffic minute by minute for days, and alert rules checked every minute whether the panel is open or not; Egress: which program connects out, and where to; Capture (see [Packet capture](#packet-capture)): packets live or from a file, each decoded into a line with its program | edit /etc/hosts (`h`); create a bridge or a bond of interfaces, or remove one; add or take away a port forward (to a port here or another machine) or masquerading, turn IPv4 forwarding on or off; set an interface's method, addresses, gateway, DNS, MTU, IPv6 and static routes in a form, edit the file behind it, configure an unconfigured interface, remove a configuration, bring it up or down; add or delete a firewall rule (every interface and firewall change waits to be kept); turn monitoring on or off, add, change or remove an alert rule |
| 7 | Storage | mounts with usage, inode use and options; block devices; a "what uses the space" browser that stays on one filesystem; /etc/fstab with what is mounted; LVM and swap; Disks: a map of each disk (partitions and free space drawn to scale) with its partition table, file systems, labels and what uses them; Disk health: each drive's SMART data, worst first (its own verdict, temperature, power-on time, bad sectors, wear, the last self-test; Enter shows every attribute, the NVMe health log and the self-test log, and what each finding means; a spun-down drive isn't woken); Automount: autofs's mount points and the shares in their maps; RAID: md arrays, their members, rebuilds and checks, and what watches them; Btrfs: space as btrfs allocates it, device error counters, scrubs, snapshots; Backups: the backup jobs found (systemd timers, cron), their last success or failure, where they write, and whether they are overdue; Network disks: NBD devices and iSCSI targets, their disks, mounts and whether they connect at boot; Shares: what this machine serves over NFS and SMB, and the NFS and SMB shares mounted from other machines | add an fstab entry (checked with `findmnt --verify`), remove one, edit the file, mount or unmount, swap on or off, extend a logical volume, add a swap file; create a partition table (GPT or MBR; refused on a disk used whole by a file system, LUKS, LVM or RAID), add, format, mount, unmount or delete a partition; start a short or long self-test, abort it, turn SMART on, wake and read a sleeping drive, load drivetemp now and at boot; start or stop an array's check, take a member out, add a disk, record the arrays in mdadm.conf, start mdadm's monitor; scrub or balance a btrfs file system, make or delete a read-only snapshot, reset its error counters; run a backup job now, turn its timer on or off, read its log; connect an NBD export (nbd-client, /etc/nbdtab, at boot through nbd@.service) or log in to an iSCSI target (discovery, then the login, node.startup automatic), connect or log in again now as configured, or disconnect or log out for now (both keep the configuration), disconnect or log out and forget it (not while mounted), turn either on or off at boot; export a directory over NFS or share it with Samba, mount another machine's share, set a Samba password, remove a share the panel made. Destructive steps need the device's name typed, refuse disks in use, and save the partition table first (`sfdisk --dump`), so a rollback restores it; formatting is one-way (old signatures are wiped first). The same disk, SMART and LVM changes run from the shell: `ctrlpanel disk`, `smart`, `pv`, `vg`, `lv` |
| 8 | Users | accounts with password state, privileged groups and why they matter, sudo rules, SSH authorized keys; Key pairs: the private keys in each ~/.ssh (found by content) with type and size, fingerprint, whether a passphrase protects them, where they log in here and what is wrong (permissions ssh refuses, DSA, short RSA), and this server's host keys with their known_hosts lines and SSHFP records; recent logins, failed SSH logins by source and fail2ban's bans; Login environment: limits.conf and limits.d, /etc/environment and profile.d; Directory: where accounts come from (nsswitch.conf), SSSD's domains with their server, base, TLS and certificate checking, the PAM wiring (authselect, pam_sss, home directories at first login), nslcd | add an account (optionally an admin), delete one (its home stays), set its groups or shell, lock, unlock; add or delete a group; set a password, aging and expiry; add and remove SSH keys; make a key pair (ssh-keygen asks for the passphrase in the terminal, as the account, so the panel never sees it), import one by pasting the private key (never shown, only its hash in the history), copy the public key, let it log in here, export a copy of the private key, set its passphrase, delete it; unban an address; edit or add a login environment file; join an LDAP directory through SSSD (packages, sssd.conf, NSS and PAM, home directories; waits to be kept after a directory user logs in), leave it, look a user up, clear SSSD's cache |
| 9 | Packages | pending updates (security ones flagged, how old the package lists are, and why any won't be in an upgrade: held, phasing, kept back), installed packages, a package search, the repositories configured, a catalog of the distribution's repositories (on by default or not, what each holds: Debian, Ubuntu, Fedora, RHEL, AlmaLinux, Rocky, CentOS Stream 8 to 10 and CentOS 7, Arch) and common third-party ones (EPEL, RPM Fusion, ELRepo, vendors' repositories), recommended tools that let the panel show more, Flatpak remotes, apps and runtimes | refresh metadata, upgrade all, security updates only, install or remove a package (previewed with the package manager's dry run), hold a package at its version, install a recommended tool; turn a repository on or off, add or remove a third-party one with its fingerprint-checked key; point an end-of-life CentOS (7, Stream 8) at vault.centos.org; add or delete a Flatpak remote, browse what it offers, install, remove and update apps |
| 0 | Security | 191 hardening checks with evidence, rationale, risk and references; the change history; TLS certificates (from server configs, Let's Encrypt and listening ports) with expiry and chain; AppArmor and SELinux under Controls: an overview of the one in force in words, then the recent denials grouped by program with why and the narrowest fix first (a port or file label before a boolean), booleans with their descriptions, ports, file contexts, permissive domains and modules (SELinux) or profiles with the processes they confine (AppArmor), and the LSM order; Controls: auditd, AppArmor, SELinux, fail2ban and AIDE, each installed or not, with its state, and under it a sub-section each for auditd (its rules by purpose, every rule, the files it watches, sample rule sets), fail2ban and AIDE | fix one, fix a reviewed selection, roll back any change; trust or stop trusting a CA; apply a denial's fix, flip a boolean, label a port or a path, put a profile in complain or enforce, set the SELinux mode or the LSM order; install a control, add audit rule sets (the STIG set), turn fail2ban jails on and off, unban, check or update AIDE's database |
| - | Kernel | version, command line, taint, LSMs, lockdown, Secure Boot, CPU vulnerability mitigations, loaded modules with a verdict each, their kind and what uses them (in use, drives a device, loaded on demand, idle), grouped as All, Check, Third-party, With Linux and Idle (ships with Linux; third-party, with the package or DKMS build its file came from; no known file; odd taint on a kernel module; hidden; a known LKM rootkit's name), every module that could load and what blocks it (modprobe.d, command line, autoload helper), preload libraries and LD_PRELOAD in settings and running programs, hidden processes and modules; Rootkit scan: hidden processes and sockets, eBPF programs and ftrace hooks that hide, files of known rootkits, trojaned tools (S: a deep scan against the package database); every sysctl with its value now, its default (the kernel documentation's for common ones, else the distribution's sysctl.d) and what boot sets and from which file, cgroup v2 tree, boot time; Hardware: maker and model, firmware, CPU, memory, PCI and USB devices | block or unblock a module, turn /etc/ld.so.preload off |
| = | Clean-up | what each task would free and the candidates | run any of 15 tasks with the distribution's own tool |
| + | Tuning | 82 kernel settings in groups (memory, limits, network, security, crashes, CPU, disks; a disk setting has a row per disk), each with the value now, the kernel's documented default, the value upstream systemd sets, the value at boot, what it does and where it is documented; suggestions for this machine that fire only on evidence (Redis, PostgreSQL, MongoDB by version, Elasticsearch, OpenSearch, Kubernetes, IDEs, games, a laptop, a server, a nearly full connection tracking table, a spinning disk without a scheduler or an NVMe disk with bfq, zswap in front of zram), each citing the software's own advice and never lowering a limit; 15 profiles: tuned's own (throughput-performance, latency-performance, network-latency, network-throughput, virtual-guest, balanced, powersave, hpc-compute, postgresql, mssql; the one `tuned-adm recommend` would pick is starred), hardened-kspp, desktop-responsive, gaming, laptop-battery, kernel-defaults, and any saved in `/etc/ctrlpanel/profiles`; System settings: 53 settings of the system's own services (SSH server, passwords and lockouts, journal, lid and power key, sleep, DNS and time, crash dumps, time-outs, automatic updates, encryption policy), each with its value, the file that decides it, the default and what every value means | change a setting (now, and at boot through sysctl.d, a tmpfiles.d `w` line, or a udev rule for disk settings), apply one suggestion or all, apply a profile as one previewed, reversible plan, save the current values as a profile, edit or delete a saved one; change a service's setting in a drop-in of the panel's own that wins, and take it back |
| * | Containers | Docker and Podman containers and libvirt VMs: state, image, ports, restart policy, logs, settings (environment values hidden) | start, stop, restart, set a Docker restart policy, delete a stopped container |
| ! | Troubleshoot | what is wrong right now, worst first: errors (OOM kills, I/O errors, hung tasks, lockups, oopses, memory errors, failed units with why, full or read-only file systems), then saturation (memory, I/O and CPU pressure, swapping, disk queues, listen-queue drops, retransmits, CPU throttling, file and thread limits), each with why it matters and where to look next; Right now: the USE grid (utilization, saturation, errors per resource) from 3 s of sampling; History: what sysstat (sar) recorded, day by day, charted and listed, with restarts | Enter goes to the view that narrows it down; `i` why; `r` read again; History: `[` `]` another day, Enter a sample, `e` recording on or off, `n` how often, `d` days kept |
| @ | Investigate | for the day something looks wrong: what to do in which order; a time line of logins, sudo, accounts, packages, services, jobs, files, kernel events and the panel's own changes, with what deserves a look and why (ATT&CK technique); the commands in the shell histories that intruders type; files that deserve a look, and one file in depth (content, checksums, all four times, package, who uses it, what starts it, telling text inside); a search for the indicators of a report; the evidence archives | go to each step; the ten minutes around an event; examine a file; look for pasted indicators; collect the evidence into one archive with checksums and a log of every step, and check one; export the time line for Timesketch or mactime |
| , | Settings | the panel's own settings (colour theme, animations, wide columns, symbols, the section to open at, opening on SSH logins), the recommended tools that are missing, the saved system profiles; Report: every report and the ones written before; About: the version, and where the panel keeps what it writes | change a setting, install the recommended tools, export or load a system profile; write a report, open or read one again |
| (below) | one section per app | installed server software found from what systemd runs (nginx, Apache, sshd, HAProxy, Docker, Postfix, a service you wrote...): units, ports, every configuration file and whether it differs from what the package shipped, the configuration as the program reads it (`nginx -T`, `sshd -T`, `apache2ctl -S`...), its log | edit a file in your editor (checked with the app's own test, reloaded, undone if either fails; sshd changes wait for confirmation), add or remove a file, turn a site or module on or off, check, reload |

### Screenshots

Every section and most tabs are in [screenshots/](screenshots/), captured by
`tests/e2e/capture.py` in a booted Ubuntu 24.04 test container (hostname web01) with demo data:
two accounts, an SSH key, cron and backup jobs, an autofs map, ufw rules, and failed SSH logins
made for real against its own sshd. Disks, RAID, Btrfs, Network disks, auditd and SELinux need a
kernel of their own, so those come from a Fedora 44 VM with a RAID 1 array, its btrfs root and a
snapshot, an NBD export, an iSCSI target and SELinux enforcing. Connections as it looks closer comes from web01
as a virtual machine, for the same reason (`tests/e2e/capture-closer.sh`). A few highlights:

<table>
<tr>
<td width="50%"><img src="screenshots/01-dashboard.png" alt="Dashboard"><br><sub>Dashboard: CPU per core, memory, pressure, network, disks, updates, the hardening score, recent changes and errors</sub></td>
<td width="50%"><img src="screenshots/03-process-internals.png" alt="A process's internals"><br><sub>Processes: one process down to namespaces, capabilities, seccomp and sockets</sub></td>
</tr>
<tr>
<td><img src="screenshots/06-startup-at-boot.png" alt="Startup, at boot"><br><sub>Startup: everything that starts at boot, with this boot's start times</sub></td>
<td><img src="screenshots/13j-network-forwarding.png" alt="Network forwarding"><br><sub>Network › Forwarding: port forwards and masquerading through the firewall in charge</sub></td>
</tr>
<tr>
<td><img src="screenshots/13q-network-looking-closer.png" alt="Network, Connections looking closer"><br><sub>Network › Connections after <code>s</code>: protocol and site by their packets; <code>!</code> is a login in the clear, <code>?</code> a guess by the port, quotes a program that was gone before anybody could look</sub></td>
<td><img src="screenshots/13r-network-connection-details.png" alt="One connection"><br><sub>Enter on one of them: what it is in words, and how each of that is known</sub></td>
</tr>
<tr>
<td><img src="screenshots/14h-storage-raid.png" alt="Storage, RAID"><br><sub>Storage › RAID: md arrays and their members; check, repair, add a disk (Fedora 44 VM)</sub></td>
<td><img src="screenshots/14k-storage-network-disks.png" alt="Storage, network disks"><br><sub>Storage › Network disks: NBD and iSCSI, their disks and whether they connect at boot (Fedora 44 VM)</sub></td>
</tr>
<tr>
<td><img src="screenshots/15i-users-ldap-join-form.png" alt="Joining an LDAP directory"><br><sub>Users › Directory: joining an LDAP directory through SSSD</sub></td>
<td><img src="screenshots/16e-packages-catalog.png" alt="Repository catalog"><br><sub>Packages › Catalog: the distribution's repositories and common third-party ones</sub></td>
</tr>
<tr>
<td><img src="screenshots/apps/13-kernel-preload.png" alt="Rootkit scan"><br><sub>Kernel › Rootkit scan: loader hijacks, hidden processes and sockets, eBPF, ftrace hooks (two planted findings)</sub></td>
<td><img src="screenshots/29-troubleshoot.png" alt="Troubleshoot"><br><sub>Troubleshoot: what is wrong right now, worst first</sub></td>
</tr>
<tr>
<td><img src="screenshots/27-tuning.png" alt="Tuning"><br><sub>Tuning: kernel settings with their defaults and what each does</sub></td>
<td><img src="screenshots/30-app.png" alt="An app section"><br><sub>An app's own section (nginx): units, ports, configuration files, logs, processes</sub></td>
</tr>
<tr>
<td><img src="screenshots/33b-investigate-timeline.png" alt="Investigate, Timeline"><br><sub>Investigate › Timeline: what deserves a look, from a dozen sources on one line of time (a made-up incident)</sub></td>
<td><img src="screenshots/33c-investigate-file.png" alt="Investigate, one file"><br><sub>Investigate › Files: one file in depth, what stands out first, with references that open</sub></td>
</tr>
<tr>
<td><img src="screenshots/33-investigate.png" alt="Investigate"><br><sub>Investigate: what to do when something looks wrong, in the order that loses the least</sub></td>
<td><img src="screenshots/27d-tuning-system-settings.png" alt="Tuning, System settings"><br><sub>Tuning › System settings: what a setting does, what each value means, whether a file sets it</sub></td>
</tr>
<tr>
<td><img src="screenshots/29c-troubleshoot-history.png" alt="Troubleshoot History"><br><sub>Troubleshoot › History: what sysstat recorded, day by day, sample by sample</sub></td>
<td><img src="screenshots/14f-storage-disks.png" alt="Storage, Disks"><br><sub>Storage › Disks: each disk drawn to scale, its table, file systems and what uses them (Fedora 44 VM)</sub></td>
</tr>
<tr>
<td><img src="screenshots/32c-security-selinux.png" alt="Controls, SELinux"><br><sub>Security › Controls › SELinux: SELinux in words, today's denials and the narrowest fix first (Fedora 44 VM)</sub></td>
<td><img src="screenshots/32b-security-controls-auditd.png" alt="auditd"><br><sub>Security › Controls › auditd: what the loaded rules record, by purpose, and what stops them (Fedora 44 VM)</sub></td>
</tr>
<tr>
<td><img src="screenshots/13l-network-diagnose.png" alt="Network, Diagnose"><br><sub>Network › Diagnose: an interface checked layer by layer; the first failure is the verdict</sub></td>
<td><img src="screenshots/14l-storage-disk-health.png" alt="Storage, Disk health"><br><sub>Storage › Disk health: each drive's verdict, temperature, hours, bad sectors, wear and last self-test (Fedora 44 VM)</sub></td>
</tr>
<tr>
<td><img src="screenshots/15j-users-key-pairs.png" alt="Users, Key pairs"><br><sub>Users › Key pairs: each account's private keys, with a passphrase or not, and where they log in here</sub></td>
<td><img src="screenshots/33f-investigate-evidence.png" alt="Investigate, Evidence"><br><sub>Investigate › Evidence: the evidence in one archive, with its checksum, and what could not be collected</sub></td>
</tr>
</table>

Captures of particular flows are in
[screenshots/hardening/](screenshots/hardening/) (five Network tabs, check details with their
CIS and STIG references, a firewall fix from preview to the keep-or-roll-back countdown, the
output of `audit`, `history` and the journal), [screenshots/apps/](screenshots/apps/) (nginx's
configuration edited, previewed with `nginx -t` and applied, an sshd edit waiting to be kept,
the loader and module views), [screenshots/net/](screenshots/net/) (the interface form and a
netplan change kept) and [screenshots/manage/](screenshots/manage/) (the new-account form,
fstab, a package install preview).

## How changes work

A change is a plan of steps. The engine runs it like this:

1. **Preview.** You see the exact commands, a diff for every file, and notes on what could break.
   Nothing has changed yet.
2. **Apply.** Each step backs up what it touches before acting. Files are written atomically
   (temp file, fsync, rename, fsync the directory), keeping the SELinux label and POSIX ACL of
   the file they replace: cron, for one, refuses `/etc/crontab` when it loses its
   `system_cron_spool_t` label. Validation steps such as `sshd -t` and `visudo -c` must pass.
   Verification steps must see the intended effective value, for example `sshd -T` reporting
   `x11forwarding no`. Reloads run last. If any step fails, the steps already done are undone in
   reverse order; a command cut short by a signal or the time limit has its undo run too, since
   it may have done part of its work.
3. **Record.** The undo manifest goes to `/var/lib/ctrlpanel/changes/<id>/` (mode 0700). It is
   saved before every step, naming the step in progress, so a change cut off part-way (the
   process killed, the machine losing power) shows up in the history as *interrupted* and can
   still be rolled back; the panel says so when it starts. One line goes to `changes.log` (JSON
   lines). An entry goes to the journal with a readable message and structured fields:
   `journalctl -t ctrlpanel CTRLPANEL_EVENT=applied -o json`. Confirming a guarded change (the
   firewall, a stopped SSH server) logs `kept`; one whose session was lost before it was
   confirmed is listed as undone by its safety timer, not as applied.
4. **Roll back** any time from Security › history (`z`) or with `ctrlpanel rollback <id|latest>`.
   File backups are restored, modes, owners and sysctls reset, undo commands run, and reloads run
   again. A file edited since keeps the later edits, and only this change's own lines go, if it is certain
   what the file should be without them; if it isn't (one of them was edited, moved or doubled, or an edit
   stands inside a block or a section that the change brought, for example), the preview says so,
   the backup replaces the file and the edited version is kept with the change. Steps that
   are one-way by nature are marked in the preview, and a change made only of such steps can't be "rolled back":
   package upgrades, clean-up deletions, signals, and `kexec_load_disabled=1`.

Lockout protection:

- **SSH** settings go to `/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf` when
  `sshd_config` includes that directory, otherwise to a marked block at the top of
  `sshd_config`. Either way they win, because sshd uses the first value it reads.
- `sshd -t` must pass, then `sshd -T` must report each new value. If an earlier file overrides
  a value, the change is undone rather than silently doing nothing.
- sshd is then reloaded, except while its socket listens (socket activation): there it is
  restarted, because a reloaded sshd re-executes, tries to bind the port the socket holds and
  exits (seen on Debian 12 with ssh.socket enabled). The socket keeps the port and open
  sessions stay. The same goes for SSH edits in the Apps section.
- `PermitRootLogin no` is refused unless another account is certain to log in and become root: a
  rule in sudoers (or doas.conf) lets it run any command as root, not one monitoring command; it
  has the password sudo asks for, or the rule asks for none; and the SSH server lets it in, by
  AllowUsers and the like and the Match blocks about it, with a key that gives it a shell, or
  with a password while password logins are on. A key counts only where sshd would use it (no
  limit by address or date, a kind and size it takes, a file and folders others can't change), and
  the account only where nothing stops it afterwards: an expired password, a missing shell, PAM's
  account rules. What isn't resolved (a rule by an alias or a netgroup, or for one host, that
  `sudo -l -U` doesn't explain either, whether it can answer a second factor) doesn't count, and
  the refusal says what stands in the way. Membership in wheel or sudo counts only where the
  rules grant that group: Arch ships its `%wheel` line commented out.
  Adding an admin account says the same in its preview.
- The **firewall** fix starts a transient systemd timer before enabling ufw or firewalld. You get
  180 seconds to confirm. If you don't, or your session drops, the timer turns the firewall off
  by itself. SSH's ports are allowed first, and the preview lists the listening ports that will
  be blocked. With firewalld, SSH is allowed in whichever zone is the default (an administrator's
  `drop` zone gets the ssh service). With ufw, a deny or reject rule of yours on an SSH port makes
  the fix refuse: `ufw allow` would replace that rule (and the rollback lose it), or a narrower
  deny would stay ahead of the allow. firewalld must answer `firewall-cmd --state` before you are
  asked to confirm: `systemctl enable --now` returns while it is still loading its rules, so a
  confirmation could otherwise come before the firewall is enforcing (and a stop that early
  leaves its rules loaded with no daemon on AlmaLinux 9's firewalld 1.3.4, which a rollback now
  clears).
- **Stopping the SSH server or networking now** from Startup (`D`, or `startup disable --now`)
  gets the same 180-second timer, which starts the unit again unless you confirm. Disabling
  them for the next boot only warns, because a timer can't watch a reboot.
- Startup refuses to disable or mask core units (journald, logind, D-Bus, udev).
- **Bulk fixes** never include changes with lockout or breakage risk: SSH root login, the
  firewall, USB storage, IP forwarding, strict reverse-path filtering, router advertisements,
  kexec, TMOUT, `/dev/shm` noexec, system account shells, world-writable files. Those are fixed
  one at a time.
- PAM is changed only through the distribution's own tools (pam-auth-update on Debian,
  authselect on the RHEL family) and the modules' settings files (faillock.conf,
  pwquality.conf); the generated stack files are never edited by hand. The one exception is the
  pam_wheel line in /etc/pam.d/su.

Interruptions:

- **One change at a time.** Apply and rollback hold a lock (`/var/lib/ctrlpanel/lock`). A
  second ctrlpanel waits up to 15 seconds, then refuses and changes nothing.
- **The SSH session drops** (or the terminal closes) while a change is applied: the change
  finishes and is recorded, then ctrlpanel exits. SIGTERM does the same; in the panel it also
  restores the terminal.
- **Ctrl-C** while the command line applies a change stops it before the next step and undoes
  what was done.
- **kill -9 or a power cut**: the change is listed as interrupted. Rolling it back undoes the
  steps that finished and names the one that was running, which you check by hand (its
  original file, if it was writing one, is kept in the change's directory).

Without root, ctrlpanel is read-only: views work (some details need root). A change in the panel
offers to restart it as root (`y`, through sudo or doas; a click on "read-only" at the top right
does the same), and a command says that it needs root. `--dry-run` shows previews and changes
nothing.

## Build and run

The published releases are in [Quick start](#quick-start), and the steps of a build one by one in
[Install step by step](https://github.com/Truvis/AIP-LinuxControlPanel#install-step-by-step).

`sh packaging/release.sh` makes a release of your own in `dist/` (a clone has none, it isn't committed): an
x86_64 binary that needs only glibc 2.17 or newer, a .deb, an .rpm, the source tarball for the Arch PKGBUILD,
an SBOM and SHA256SUMS. To install that build:

```bash
(cd dist && sha256sum -c SHA256SUMS)
sudo sh packaging/install.sh          # binary, man page and completions under /usr/local
sudo ctrlpanel                        # the panel
ctrlpanel audit                       # read-only audit as a normal user (some checks report ERROR)
```

fish: the same, except the first line, which is `cd dist; and sha256sum -c SHA256SUMS; cd ..`.
macOS and Windows aren't targets: ctrlpanel reads `/proc`, `/sys` and systemd. Copy the release
to the Linux machine and run it there. The packages, `--user` installs, fleets and removal are
in [docs/DEPLOY.md](docs/DEPLOY.md).

To build it yourself you need Rust 1.88 or newer (the declared minimum; built and tested with
1.97), on Linux or in a Linux container:

```bash
cargo build --release --locked
sudo sh packaging/install.sh --bin target/release/ctrlpanel
```

The fish lines are identical. A binary built this way needs the build machine's glibc or newer
(2.39 for one built on Ubuntu 24.04); `sh packaging/release.sh` builds the glibc 2.17 one with
cargo-zigbuild and refuses a binary that needs anything newer. The binary is about 21 MB. It calls
tools a normal install has: systemctl, journalctl, ip, lsblk, sshd, ufw or firewall-cmd, and apt,
dnf or pacman. Listening sockets come from `/proc/net`, and Connections, Traffic and `net connections`
ask the kernel over netlink, so they work without ss (iproute2); Network › TCP health and Egress, the
program names in Capture, and Security's checks for hidden sockets and packet filters need it. The
bytes of a connection need Linux 4.1. Of closed ones the kernel tells since 4.2: on an older one a
close shows at the next look, and what is over between two looks isn't seen. With systemd older than
about version 240, some views have less detail, for example no sandboxing exposure scores.

## Command line

The commands by area. Every form, with its options and whether it needs root, is in
[docs/OPTIONS.md](docs/OPTIONS.md); `ctrlpanel --help` is the short version.

```text
ctrlpanel [--dry-run]                       the full-screen panel
ctrlpanel audit [--json] [--fail-only]      hardening audit; exit 2 if anything fails
ctrlpanel fix ID... [--yes] [--dry-run]     preview and apply fixes for the given checks
ctrlpanel fix --failed [--yes] [--dry-run]  fix every failing check that is safe in bulk (a fix
                                            that can't be made here is left out and named)
ctrlpanel rollback ID|latest [--yes]        undo a recorded change
ctrlpanel history [--json]                  list recorded changes
ctrlpanel cleanup [--json]                  what each clean-up task would free
ctrlpanel cleanup run TASK [--yes]          preview and run one clean-up task
ctrlpanel checks [--markdown]               the check catalog with references
ctrlpanel profile list | profile show FILE  the saved profiles, and what one holds
ctrlpanel profile export NAME [AREA...]     save areas of this machine's configuration as a profile
ctrlpanel profile load FILE [firewall]      bring a machine to a profile as one reversible change
ctrlpanel report [SECTION]                  a Markdown report: the full snapshot, or summary, security,
                                            firewall, network, users, services, packages, storage,
                                            hardware, certificates, modules or tuning (Mermaid diagrams,
                                            usage bars)
ctrlpanel temps [--json]                    every temperature sensor, its level and each limit's source
ctrlpanel smart [DRIVE] | smart test DRIVE short|long | smart abort DRIVE | smart on DRIVE
                                            SMART health of every drive; self-tests; turn SMART on
ctrlpanel troubleshoot [SECONDS] [--json]   what is wrong right now, worst first
ctrlpanel troubleshoot history [DAY]        what sysstat recorded that day (history days: the days there are)
ctrlpanel troubleshoot history on|off | every MIN | keep DAYS   record it, how often, for how long
ctrlpanel investigate timeline|bodyfile|commands|files|file|sweep|collect|list|verify ...
                                            for the day something looks wrong: what happened, files that
                                            deserve a look, a report's indicators, an evidence archive
ctrlpanel guide [SECTION [PAGE]]            what each page of the panel is for, with references
ctrlpanel controls [--json]                 auditd, AppArmor, SELinux, fail2ban and AIDE: here or not, state
ctrlpanel controls install TOOL | auditd ... | fail2ban ... | aide ...
                                            install one; audit rules, jails and bans, AIDE's check
ctrlpanel logs forward [add|remove|upload|test ...]   how logs leave this machine; send them to a collector
ctrlpanel autostart [on all|USER|@GROUP... | off | me on|off]   open the panel on SSH logins
ctrlpanel apps stats APP | apps act APP ACTION ROW   what an app is doing; act on a session, server or message
ctrlpanel apps setup APP status-page|control   turn on what `apps stats` reads
ctrlpanel report process PID                everything about one process for an incident (E in the panel)
ctrlpanel system [hostname|timezone|ntp|locale|keymap|restart-services ...]   the Dashboard's settings
ctrlpanel proc PID | proc signal PID SIGNAL | proc set PID KEY VALUE...  a process, as in Processes
ctrlpanel service start|stop|restart UNIT   a unit now (start and stop roll back)
ctrlpanel pkg refresh | pkg upgrade [security|full] | pkg repair   package metadata, upgrades, an interrupted install
ctrlpanel modules load|unload MODULE        a module now (modprobe)
ctrlpanel fw status [--json] | fw setup    is there a firewall (from the loaded rules), who runs it; turn one on
ctrlpanel tune [--json]                     kernel settings: now, default, at boot (disk settings per disk)
ctrlpanel tune suggest [--json]             suggestions for this machine, with evidence and source
ctrlpanel tune apply [--yes]                apply every suggestion, now and at boot, as one change
ctrlpanel tune set SETTING VALUE [--yes]    one setting now and at boot (io_scheduler:DISK for a disk)
ctrlpanel tune profiles [--json]            built-in and saved profiles
ctrlpanel tune profile NAME [--yes]         apply a profile as one change
ctrlpanel tune buffers MBIT RTT_MS [--yes]  TCP buffer limits for a link (ESnet's cases)
ctrlpanel tune check [--json]               values here that the panel doesn't offer or describe
ctrlpanel settings [--all] [--json]         settings of the system's own services (SSH server, passwords,
                                            journal, power, DNS, updates...; --all: also what isn't here)
ctrlpanel settings show NAME | set NAME VALUE | default NAME   one of them: what decides it; change it; take it back
ctrlpanel modules idle [--all] [--json]     what uses each loaded module; the idle ones by default
ctrlpanel service limits UNIT [memory SIZE] [cpu PERCENT] [tasks N] [nice N] [nofile N]
                                            resource limits as a drop-in (none removes one)
ctrlpanel user lock|unlock NAME             lock or unlock an account's password
ctrlpanel user reset NAME                   reset its failed logins
ctrlpanel pkg hold|unhold PACKAGE           keep a package at its version, or release it
ctrlpanel pkg repos [--json]                the distribution's repositories and common third-party
                                            ones: on by default or not, what each holds, state here
ctrlpanel pkg repo on|off ID                turn one on or off; a third-party one is added with its
                                            signing key, refused unless it has the pinned fingerprint
ctrlpanel pkg repo on ID SERIES             add one with a release series, or move it to that series
ctrlpanel pkg repo refresh ID               fetch a third-party key again when its vendor extends it
ctrlpanel pkg recommended [install]         tools that let the panel show more; install the missing ones
ctrlpanel fw nat [--json]                   port forwards, masquerading, IPv4 forwarding
ctrlpanel fw forward add|remove tcp|udp PORT TO [in IFACE] | masquerade add|remove [IFACE] | ipforward on|off
ctrlpanel fw bans [--json]                  fail2ban's bans; fw unban JAIL ADDRESS lifts one
ctrlpanel sshkey USER | add | remove | fix  authorized SSH keys
ctrlpanel sshkey pairs | new | import | export | passphrase | delete | hostkeys
                                            key pairs: list, make, import by paste, export, protect
ctrlpanel ca trust|untrust FILE             the system CA trust store
ctrlpanel mac [summary|bool|mode|profile|new-profile|port|fcontext|permissive|module|lsm ...]
                                             SELinux, AppArmor and the LSM order
ctrlpanel swap add PATH SIZE; lv grow VG/LV SIZE   a swap file; grow a logical volume
ctrlpanel disk [--json]; disk table|part|format|delete|mount|umount|remount ...
                                            Storage › Disks from the shell: tables, partitions, file
                                            systems, mounts (destructive ones ask for the name)
ctrlpanel pv|vg|lv [--json]; pv add|remove; vg add|extend|remove; lv add|remove|grow
                                            LVM from the shell
ctrlpanel container [start|stop|restart|policy|rm NAME]   containers and VMs
ctrlpanel power reboot|poweroff [now|+MIN|HH:MM] [MESSAGE]; power cancel
ctrlpanel apps [--json]                     installed server software and where its configuration lives
ctrlpanel apps show APP [--json]            units, ports, configuration files (package, changed, local)
ctrlpanel apps check APP                    the app's own configuration check (nginx -t, sshd -t...)
ctrlpanel apps edit APP FILE                edit in $EDITOR, then check, reload; undone if either fails
ctrlpanel apps reload APP                   check, then reload (or restart)
ctrlpanel net [--json]                      interfaces, the tool that configures each, IPv4 settings
ctrlpanel net show IFACE [--json]           one interface, with its tool's own view
ctrlpanel net set IFACE dhcp|static [ADDR/PREFIX,...] [gw IP|none] [dns IP,...|none] [mtu N|default]
                  [ipv6 keep|auto|static|off] [addr6 ADDR6/PREFIX] [gw6 IP6]
                  [routes 'NET/PREFIX via IP [metric N], ...'|none]
                                            change it through its tool; what isn't given stays
ctrlpanel net add IFACE dhcp|static ...     configure an interface nothing configures yet
ctrlpanel net edit IFACE                    edit the file behind it, check, apply
ctrlpanel net remove IFACE                  remove its configuration (a bridge or bond: the device too)
ctrlpanel net up|down IFACE                 bring it up or down
ctrlpanel net bridge NAME [MEMBER...] dhcp|static ADDR/PREFIX [gw IP] [dns IP]|none
                                            make a bridge of the members (STP off)
ctrlpanel net bond NAME MEMBER... [mode MODE] dhcp|static ...|none
                                            make a bond (active-backup by default, MII monitoring 100 ms)
ctrlpanel net diagnose|speed|path|compare|lan|tcp|history ...   network tests, and the results of earlier ones
ctrlpanel net monitor|usage|alerts|sample|egress|metrics ...   a sample of every interface each minute: traffic,
                                            alert rules, which programs connect out, metrics for Prometheus
ctrlpanel net connections [all] [filter WORDS...] [--json]
                                            every connection now, with its program, rates and container
ctrlpanel net connections watch [all] [seconds N] [packets [IFACE]] [hook] [filter WORDS...] [--json]
                                            a line as each opens and closes (--json: ECS events for a SIEM);
                                            packets: with protocol, site and bytes of UDP; hook: the kernel
                                            notes who makes each socket (both root)
ctrlpanel net capture|geoip|whois ...       packets; where an address is, and who holds it
ctrlpanel netdisk [--json]                  NBD devices and iSCSI targets, their disks and mounts
ctrlpanel netdisk nbd connect HOST EXPORT [port N] [device nbdN] [noboot]
ctrlpanel netdisk nbd disconnect DEVICE     disconnect an NBD device
ctrlpanel netdisk iscsi discover PORTAL     the targets a portal offers
ctrlpanel netdisk iscsi login PORTAL TARGET [noboot]
ctrlpanel netdisk iscsi logout TARGET       log out and forget the target
ctrlpanel netdisk boot DEVICE|TARGET on|off connect (log in) at boot, or not
ctrlpanel netdisk up DEVICE|TARGET          connect (log in) now, as configured
ctrlpanel netdisk down DEVICE|TARGET        disconnect (log out) for now; the configuration stays
ctrlpanel shares [--json]                   what this machine serves over NFS and SMB, and mounts from others
ctrlpanel shares nfs|smb add|remove ... | shares mount|unmount|remount ...   export or share, mount another's
ctrlpanel ldap [--json]                     where accounts come from, SSSD's domains, PAM wiring
ctrlpanel ldap join SERVER BASE [tls starttls|ldaps|none] [ca FILE] [name NAME] [nohome] [nocache]
                                            join an LDAP directory through SSSD
ctrlpanel ldap leave NAME                   remove an SSSD domain
ctrlpanel ldap lookup USER                  look a user up the way logins do (getent, id)
ctrlpanel ldap flush                        clear SSSD's cache
ctrlpanel user add NAME [shell PATH] [groups G,...] [name FULL-NAME] [admin]
ctrlpanel user del NAME                     delete an account (its home directory stays)
ctrlpanel user groups NAME G,...|none       set its supplementary groups
ctrlpanel user shell NAME PATH              set its login shell
ctrlpanel group add|del NAME                add or delete a group
ctrlpanel fstab [--json]                    /etc/fstab and what is mounted
ctrlpanel fstab add DEVICE MOUNTPOINT TYPE [OPTIONS] [--now]   checked with findmnt --verify
ctrlpanel fstab remove|mount|umount MOUNTPOINT|DEVICE
ctrlpanel fstab edit                        edit /etc/fstab, checked the same way
ctrlpanel pkg search TERM                   search package names
ctrlpanel pkg install|remove PACKAGE        previewed with the package manager's dry run
ctrlpanel flatpak [--json]                  Flatpak remotes, installed apps and runtimes
ctrlpanel flatpak available REMOTE          the apps a remote offers
ctrlpanel flatpak remote-add NAME LOCATION [unsigned] | remote-add flathub | remote-delete NAME
ctrlpanel flatpak install REMOTE APP-ID [BRANCH] | remove APP-ID [BRANCH] | update | unused
ctrlpanel autofs [--json]                   autofs mount points, their maps and shares
ctrlpanel autofs add-dir MOUNT NAME [SECONDS] | add MOUNT KEY LOCATION [OPTIONS]
ctrlpanel autofs add-direct PATH LOCATION [OPTIONS] | remove MOUNT [KEY] | start
ctrlpanel raid [--json]                     software RAID: md arrays, members, rebuilds, checks
ctrlpanel raid check|repair|idle MD | remove MD DEV | add MD DEV | conf | monitor | schedule
ctrlpanel btrfs [--json]                    btrfs: space, device errors, scrubs, snapshots
ctrlpanel btrfs scrub|scrub-cancel MOUNT | balance MOUNT [USAGE] | snapshot MOUNT NAME | delete SNAP | reset MOUNT
ctrlpanel backups [--json]                  backup jobs: last success or failure, schedule, where to
ctrlpanel backups run JOB | enable JOB | disable JOB
ctrlpanel fw [--json]                       the rules added to the firewall in charge, numbered (ufw,
                                            firewalld; for nftables and iptables, the ones ctrlpanel added)
ctrlpanel fw rules [IFACE] [--json]         every packet filter rule, by interface, with who made it
ctrlpanel fw add ACTION PORT [tcp|udp|any] [from ADDRESS] [on IFACE]
                                            waits to be kept, like every firewall change
ctrlpanel fw edit N ACTION PORT ... | fw edit N as RULE... | fw delete N   change or delete rule N
ctrlpanel fw preset [NAME|listening [from ADDRESS] [only]]   rule sets: by task, or from what listens now
ctrlpanel preload [--json]                  preload libraries and LD_PRELOAD/LD_AUDIT in settings and
                                            running programs; hidden processes (exit 2 on an alert)
ctrlpanel preload off                       turn /etc/ld.so.preload off
ctrlpanel scan [deep] [--json]              the rootkit scan (deep: every PID and port probed, the system's
                                            tools, libraries and PAM modules verified; exit 2 on an alert)
ctrlpanel modules [--all] [--json]          autoload helper, modprobe.d commands, hidden modules, files
                                            depmod doesn't know, what could load (exit 2 on an alert)
ctrlpanel modules block|unblock MODULE...   stop modules from loading, or undo that
ctrlpanel modules load|unload MODULE...     load or unload now; unloading takes the modules that hold
                                            them first, and refuses one held by a device, a mount or a
                                            program, or with network interfaces of its kind
ctrlpanel modules tree MODULE [--json]      what a module requires and what uses it, as trees
ctrlpanel modules add MODULE [K=V...] [--now] [--boot]
                                            load a module now and/or at every boot, with parameters
ctrlpanel completions bash|zsh|fish         print the shell completion script
ctrlpanel manpage                           print the manual page (ctrlpanel manpage | man -l -)

ctrlpanel startup [--all] [--json]          what starts at boot, at login and on a schedule
ctrlpanel startup boot [--json]             boot time, slowest units, critical chain, boot loader
ctrlpanel startup enable|disable UNIT [--now]   start at boot or not; --now also starts/stops it
ctrlpanel startup mask|unmask UNIT          block a unit from starting at all, or lift the block
ctrlpanel startup on|off ID                 an autostart app, rc.local, a boot module, a generator, a
                                            login, sshrc or motd script, a udev rule, ld.so.preload, a
                                            network or cloud-init hook, lingering, a global user unit,
                                            a cron or anacron line, a cron.* script or an at job
ctrlpanel startup target graphical|multi-user   what the machine boots into
ctrlpanel startup timeout SECONDS           GRUB menu timeout
ctrlpanel startup param add|remove PARAM    kernel command line
ctrlpanel startup entries [--json]          boot entries, and which one boots by default
ctrlpanel startup default N|ID              boot this entry by default
ctrlpanel startup guests [--json]           VMs and containers that start with the host
ctrlpanel startup guest on|off ID           start a VM or container at boot, or not
ctrlpanel startup order ID SPEC             startup order: Proxmox order=N[,up=S][,down=S], LXC a number
```

Put arguments that start with `-` after `--` (`ctrlpanel startup disable -- -.mount`); arguments
with control characters are refused. Exit status: 0 done; 1 refused, failed, cancelled, rolled
back, a usage error, or a question the system can't answer (`startup target` without systemctl);
2 the command worked and found something: a failing check (`audit`), an alert (`preload`, `scan`,
`modules`, `investigate`), a critical finding (`troubleshoot`, `apps stats`), a failing drive
(`smart`), a layer that fails (`net diagnose`), a risk (`shares`) or a changed file (`controls
aide check`); 3 `investigate sweep` or `investigate files` found no alert, but couldn't look at
everything ([every command's own](docs/OPTIONS.md#exit-status-and-signals)). Output into a pipe
that closes early (`ctrlpanel checks | head`) ends quietly, as with other tools.

`audit --json` gives each check's id, status, evidence, references and whether it's fixable,
so it can feed a SIEM or a CI gate. Firewall fixes, and stopping SSH or networking with
`startup disable --now`, always wait for an interactive `keep`, even with `--yes`: a run that
can't confirm is rolled back; so do interface changes from `net`, SSH settings that can shut people
out, and joining a directory. `ctrlpanel startup` prints an `id` under each item for `on`/`off`,
and `ctrlpanel startup guests` one under each guest for `guest on`/`guest off`.

## Keys

Everywhere: `1` to `9`, `0`, `-`, `=`, `+`, `*`, `!`, `@`, `,` jump to sections (or click them), `Tab` cycles. The
sidebar is a tree: the current section lists its sub-sections under it (click one, or `v` steps).
A sub-section can have its own under it (Security › Controls: auditd, AppArmor, SELinux, fail2ban
and AIDE; Network › Diagnose: Speed test to History).
The keyboard starts in the sidebar, where `↑`/`↓` walk the tree: from a section `↓` goes to its
first sub-section, through the others (nested ones too), then to the next section, and `↑` goes back the same way;
whatever the cursor lands on opens at once (`v` inside a section steps its sub-sections too). `→`
or Enter go into the section,
any other key acts in the section, and `←` comes back to the sidebar (an app's section keeps its tabs on
top: `←` `→` step through them first). In a section, `↑`/`↓`/`j` `k`/PgUp/PgDn/Home/End move
(mouse wheel too; a click or a drag on a scrollbar moves there), a click selects a row (the key bar at the bottom names it, ▸ NAME, and
lists every action for it) and a double click (or Enter) opens it: its details
in a popup with a button for each of its actions, Edit among them (a row with nothing of its own
to open shows its columns and its actions). Every popup has the same frame: a title band, text
inset from the edges and a row of padded buttons. `R` or F5
refreshes, `?` shows help, `A` (or a click on the mark at the header's left) shows Settings ›
About (with the mark drawn in half-block characters in the theme's colours, when the window is
tall enough, and where the panel keeps its settings, changes, reports and profiles), `q`
quits. `W` shows every table column at the width of its longest value, nothing cut short (`→` brings in
the columns past the edge), and again fits them to the screen; remembered. A file the status line names (a report just saved) opens with a click, a Markdown
file formatted; a click elsewhere on the line copies the message. `T` switches the colour theme, one of thirty (Night, Day, High contrast, Amber, Forest, Ocean, Rose,
Slate, Neon and Starship with drawn backgrounds, Dusk, Fjord, Ember, Mocha, Lagoon, Phosphor,
Graphite, Midnight, Copper, Royal, Aurora, the light Solar, Paper, Sakura, High contrast light,
Desert and Arctic, the colour-safe Colour-safe and Colour-safe light, and Terminal, which uses the
terminal's own colours; remembered; every RGB one is held to WCAG contrast by a test, and the
colour-safe ones to simulated colour blindness). In Settings the theme is a drop-down list (a click, space or Alt+Down opens it; ↑ ↓,
a letter, Enter, Esc), as is every choice with more than six options. In Settings the theme can be
"Auto (time of day)": a day theme and a night theme with the times each starts (`T` turns Auto off).
`,` (or a click on Settings at the foot of the sidebar) opens the Settings section, with three
tabs. Settings lists each setting and its value, grouped (Look, Start-up, This machine, Files),
and Enter changes the one selected: animations and wide columns flip at once; the colour theme
(with Auto's times), the symbols, the section the panel opens at and opening the panel on SSH
logins each open a box with that setting alone; the recommended tools go straight to their
install preview; a system profile opens its export or load form. Symbols is what the terminal can
draw: Unicode, what the Linux text console's fonts hold (read from the Debian, Ubuntu, RHEL and
Fedora console fonts' own tables: square corners, whole-cell bars, `>` and `v` for the triangles),
or plain ASCII; auto picks the console set for `TERM=linux` and ASCII for a locale that isn't
UTF-8. `y` anywhere opens Copy: the selected row, the table as filtered and sorted (tab-separated
or Markdown), a text page's every line or the screen as drawn, to the clipboard (OSC 52) or a
0600 file; or it hands the mouse to the terminal, to select as usual, until the next key. Report lists
every report (the full one and each section, with what it covers) and the reports written before,
newest first: Enter on a report opens its form, Enter on a written one opens it formatted. About
is the About page. The settings are saved in `$XDG_CONFIG_HOME/ctrlpanel/config` (else
`~/.config/ctrlpanel/config`; as root, always root's own `~/.config/ctrlpanel/config`, never a
home kept from the user by sudo or su; `CTRLPANEL_THEME`, `CTRLPANEL_MOTION` and `CTRLPANEL_SYMBOLS` win over it). Each
section has its own colour (its sidebar key, tabs, pane titles and table headers), and the
latest message sits in a bordered status box in its level's colour (thick while it is new).
The header's bottom row holds live meters, sampled once a second from the same sources as the
Dashboard: CPU and memory with a small bar each, swap (when there is any), the one-minute load
against the CPUs, disk reads and writes per second (the bottom layer of disks only, so LVM, LUKS
and RAID don't count the same bytes twice), network bytes in and out per second (network cards
only, so a bridge or a bond doesn't either) and the hottest sensor. Each turns yellow from 75%
and red from 90% (the load against the CPUs; a sensor by its own limits), and a click opens where
it is broken down: Processes, Troubleshoot › Right now, Processes › Disk I/O, Network › Traffic,
the Dashboard. Short of room the bars go first, then the meters at the right end.
`F12` (or F12 terminal in the key bar) flips up a terminal panel in the lower part of the window:
a shell (`$SHELL`, else `/bin/sh`) as the user the panel runs as, so you can work without leaving
the panel. `F12` hides it and the shell keeps running; while it has focus every key goes to the
shell, `Ctrl-]` gives the keys back to the panel and a click on it takes them again; Shift-PgUp
and Shift-PgDn (or the mouse wheel) scroll its history, and Enter starts a new shell after `exit`.
What you type there runs outside the change engine (no preview, no roll back); opening it is
logged to the journal under the `ctrlpanel` tag, and it is off in `--dry-run`.
Above every table a framed bar, "Find and arrange", holds the filter box (click it or press `/`,
type, Esc clears; each word must start a word somewhere, so `active` leaves out inactive), the
section's on/off toggles (Failed only, All units, Problems only...), and the sort. Where a page
has views of its own (Security › auditd's rules by purpose, every rule, the files watched and the
samples; AIDE's watches and last check; SELinux's and AppArmor's Overview, Booleans,
Ports...; Kernel › Modules' groups), they sit on a "Show" row in the same frame: the one shown is
filled in the section's colour and marked ▸, and each has its key or a click. An app's section
keeps its tabs in a framed "Show" row of the same style above the page. The actions are all in
the key bar at the bottom:
click a column header to sort by it, again for the other way round (▲ ▼ mark it), or step with `<`
and `>`. Every key in the hint bar and every dialog button can be clicked; a click beside a
dialog that only shows something closes it.
In Security: `f` fixes the selected check, `space` selects, `a` selects every low-risk fix, `F`
fixes the selection, `u` undoes the last change, `J`/`K` scroll the details; the Change history
tab rolls back the selected change with Enter.
In Startup › At boot: `e`/`d` start at boot or not, `E`/`D` the same plus start/stop now, `m`/`M`
mask/unmask, `a` lists every unit file, `l` opens the unit's logs. In Apps & scripts and Scheduled:
`e`/`d` on/off, `space` toggles. In VMs & containers: `e`/`d`/`space` start at boot or not, `o` sets
the startup order (Proxmox and LXC). In Boot: `t` default target, `b` default boot entry, `w` menu
timeout, `p`/`x` add/remove a kernel parameter. Enter shows details (for items, the file itself).
Wherever a configuration file is shown, it can be edited: Logs (`e` on a rule or file; `j` `s`
`a` `r` for journald, syslog, auditd and logrotate), Network › Routes & DNS (`e` DNS, `r` the
default route's interface file), Users › sudo rules (`e`), Startup items (F2). The edit is
checked with the program's own checker (`rsyslogd -N1`, `visudo -c`, `logrotate -d`...), the
program reloads, and the change can be rolled back. Kernel › sysctl: Enter changes a value,
now and (Keep after reboot) at boot.
In Tuning › Settings: Enter (or ✎ Change) changes the selected setting in a form (its choices
as options; Keep after reboot writes `/etc/sysctl.d/99-zzz-ctrlpanel-custom.conf`, for /sys
settings `/etc/tmpfiles.d/ctrlpanel-tuning.conf`, and for a disk's I/O scheduler or read-ahead a
udev rule in `/etc/udev/rules.d/60-ctrlpanel-block.rules`, which also applies when the disk is
plugged in again), `i` shows its details and documentation, `c`
shows only changed ones. Suggestions: Enter previews one, `a` applies all in one plan, `i` says
why and whose advice. `b` (any tab) sizes TCP buffers for a link from its speed and round-trip
time, using ESnet's cases. Profiles: Enter applies one, `n` saves the current values as a profile
(`/etc/ctrlpanel/profiles/NAME.conf`, lines of `setting = value`), `e` edits a saved one, `x`
deletes it, `i` lists its values against the current ones. In Network › Connections: Enter says
everything about a connection, `p` opens its program, `c` hides or shows the closed ones, `a` those
between programs of this machine, `w` asks who holds the other end, `s` looks closer (packets, and who makes
each socket; a form first) and stops that again; `/` takes words such as `process:curl`, `dport:443` or `not
is:in`. In Network › Traffic: Enter opens the process popup, `o`
shows its connections on the Connections tab with a filter for it, which Esc clears; rates need two
looks (a second). The two are one list: it stops two minutes after you leave them, and begins anew
when you come back later.
In Kernel › Modules: Enter says why a module got its verdict and what uses it; the group chips
(with counts) show All, ⚠ Check (hidden, rootkit names, unknown files, odd taint), Third-party,
With Linux or Idle (`a` `n` `t` `k` `i`, or `f` steps through them); the USE column says whether
something holds the module (a reference, a module that needs it, a mounted file system of its
type), it drives a device (bound in sysfs), it is a kind the kernel loads on demand (firewall,
crypto, file systems, protocols), or it is idle: nothing uses it and it drives no device, so it
can be unloaded (`x`) or blocked (`b`), both undone with a click. Idle is evidence, not proof:
a device plugged in later may need the module; the KIND column says what a module is for (network
driver, filesystem, graphics, storage, firewall...); `b`/`u` block or unblock, `x` unloads. A
module ships with Linux when the kernel did not taint it out-of-tree (`O`: the loader sets it
on any module without the intree mark that kbuild gives everything built inside the kernel
tree) and no non-kernel package owns its file, wherever the file sits; in Could load `l` loads one now; in Could load: `b`/`u` block or unblock the selected module; in Rootkit scan: `o` turns
`/etc/ld.so.preload` off, `S` runs the deep scan, `c` shows what was checked. In an app's Processes view: its process tree (every process in its units'
cgroups) with CPU, memory, threads, storage reads and writes per second, open files and sockets,
live; Enter opens the process popup (as in Processes); `x` `K` `H` `z` signal it, `p` its priority. Kernel › Modules also shows when each module's file
arrived on disk (its change time) and when its package was installed, and flags a packaged file
that changed afterwards; Kernel › sysctl says what each key does (636 keys, written for ctrlpanel
from the kernel documentation, with the page). In an app's Config view: Enter shows a file, `e` edits it, `n` adds a
file, `x` removes a local one, `t` turns a `*-available` file on or off; `c` runs the app's
check and `r` reloads it from any of its views. In Network › Interfaces: Enter (or a double click, or `s`) opens the
settings window for any interface, also one nothing configures yet (filled in from what it
has now), `i` shows the details; the IPv4 settings form (Tab or arrows move between fields; DHCP or static are options to click or
step with ← and →, and the address fields show only for static; Ctrl-U clears a field; Enter or
the Preview button previews; F2 or the Edit file button opens the file behind it instead; its
Static routes field takes `NETWORK/PREFIX via ROUTER [metric N]`, IPv4 or IPv6, comma-separated,
and replaces the interface's static routes through its tool: NetworkManager's ipv4.routes and
ipv6.routes, netplan's routes, systemd-networkd's [Route] sections, or ifupdown's `up ip route
replace` lines, IPv6 ones in the inet6 stanza; ifupdown2's ifreload doesn't delete a route whose
line is gone, so the change deletes it, and a rollback puts it back; routes with a table,
on-link or a source are left as they are), `e`
edits the file behind the interface, `a` configures an unconfigured one, `x` removes a
configuration, `u`/`d` bring it up or down, `b` makes a bridge or bond (a form: bridge or bond,
the name, the members, a bond's mode, its addressing; the selected interface is the first
member and its address the new one's; the members lose their own addresses) with the host's
usual tool: NetworkManager profiles, a netplan `bridges`/`bonds` definition, a systemd-networkd
.netdev with .network files for it and each member, or an interfaces stanza with
`bridge_ports` (bridge-utils' hooks) or `bond-slaves` (ifenslave's), ifupdown2's own option
names; STP off, bond link monitoring every 100 ms. The table shows a bridge or bond as one
(`bridge static`) and its members as in it (`in br0`); `i` lists the members, a bond's mode and
its active member; `x` on a bridge or bond removes it, the device and its members' place in it;
in Rules, `n` adds a
firewall rule, `e` edits the selected one (the same form, filled in from the rule; the old rule
is deleted and the new one added as one change, kept or rolled back together) and `x` deletes one. In Users › Directory: `j` joins an LDAP directory through
SSSD (a form: the server, the search base, StartTLS, ldaps or none, the CA file, the domain name,
home directories and offline logins): the packages where missing (sssd-ldap and sssd-tools; on
RHEL also oddjob-mkhomedir), the domain in /etc/sssd/sssd.conf (root's only, with the TLS choice
written out, since its default changed in SSSD 2.10, and the server's certificate checked),
sssctl config-check, NSS and PAM (`authselect select sssd with-mkhomedir`, with a backup, on
RHEL; libnss-sss, libpam-sss and `pam-auth-update --enable mkhomedir` on Debian and Ubuntu), sssd
started; PAM decides who can log in, so the change waits to be kept after a directory user logs
in from another session. `x` leaves a domain, `l` looks a user up as logins do, `c` clears
SSSD's cache; a domain without verified TLS is flagged (also the acct-ldap-tls check). In Users: `n` adds an account (in Groups, a group), `x`
deletes it, `g` sets its groups, `s` its shell. In Storage › fstab: `n` adds an entry, `x`
removes one, `e` edits the file, `m` mounts or unmounts. In Packages: `f` searches, `i`
installs, `x` removes.
In Storage › Disk usage each entry shows its mode and owner (world-writable and setuid ones in
yellow); `i` shows its permissions, owner, ACL, SELinux context and capabilities, `p` sets the
mode, `o` the owner and group, `r` restores its SELinux context, each reversible and never
through a symbolic link (the engine changes modes and owners through a file opened with
O_NOFOLLOW, so a link swapped in under a user's directory can't redirect root's change). In
Volumes and swap: `P` a physical volume from an empty device, `g` a volume group, `a` more room
for one, `l` a logical volume, `x` removes a logical volume nothing uses (after its name is
typed: one-way), an empty group or an unused physical volume. In Packages, `l` installs a
package file. In Startup › Scheduled, a new job can run once at a date and time. In Security ›
Controls › SELinux or AppArmor, both open on an Overview (`O`): the mode in words (and
when the mode now differs from the one at boot), the policy, the booleans changed from the
policy or set without `-P`, the changes made with semanage (from `semanage export`), or
AppArmor's profiles by mode, the processes they confine and programs that run without the
profile they have; then today's denials, grouped by program and what was refused, each with why
(audit2why) and the narrowest fix first. For SELinux, `l` labels the port or the files where the
service's type is known (sshd on 2222: the port as `ssh_port_t`; a Samba share left `var_t`:
`samba_share_t`), and `f` turns on the boolean audit2why names, said to be wider (`nis_enabled`
lets every confined service bind any unreserved port). For AppArmor, `o` opens the refusing
profile's local overrides, `E` the profile, `c` puts it in complain mode. The booleans page has
each boolean's description, its state at boot, and `c` for the changed ones only; AppArmor's
profiles show how many running processes each confines. SELinux also has pages for its booleans (`B`), port labels (`P`: `n` labels a port,
`x` removes a local label), file contexts (`F`: `n` adds a local rule, `e` changes its type, `x`
removes it, each relabelling the files with `restorecon`), permissive domains (`D`: `n`, `x`),
policy modules (`M`: Enter enables or disables, `i` installs a .cil or .pp at priority 400, `x`
removes a local one after saving it for the rollback) and the LSMs (`L`). AppArmor's profiles
take `c` complain, `e` enforce, `d` disable or enable, `E` edit the profile (checked with
`apparmor_parser -Q`, then loaded), `o` its `local/` overrides, `n` a new profile in complain
mode and `x` removes one ctrlpanel made. The LSMs page shows the active security modules and the
kernel's built-in order; Enter sets `lsm=` (refusing an order that drops the SELinux or
AppArmor in use) and `x` removes it.
A process opens the same popup wherever it is listed (Processes' three tabs, Network › Traffic
and Processes, an app's Processes; Enter or a double click): its signs, network use, chain of
parents, storage I/O, internals, scheduling and limits and raw /proc files, with one set of
buttons the panel itself acts on, so they work from any section: `E` export it all, `p` priority,
CPUs and limits, `x` TERM, `K` KILL, `H` HUP, `z`/`c` freeze and resume, `s` any signal (the same
keys on a process row). In Processes › Tree (and Network › Processes, and an app's Processes):
`space` folds a branch, `[` and `]` fold and unfold all, `t` shows kernel
threads. In Storage › Disks: `t` a new partition table, `n` a new partition, `f` format, `m`
mount, `u` unmount, `d` delete, `r` read again. In Storage › Disk health: Enter shows everything about a drive, `s` and `L` start a short or long self-test, `x` aborts it, `e` turns SMART on, `w` wakes a sleeping drive to read it, `d` loads drivetemp. In Network › Tools: `f` runs a tool; in Routes &
DNS, `h` edits /etc/hosts. In Services: `L` sets resource limits. In Users › Login environment:
Enter shows a file, `e` edits it, `n` adds a limits.d or profile.d file; in Failed logins, `b`
lists fail2ban's bans and `u` unbans the selected address. On the Dashboard: `l` language and
keyboard layout, `s` time synchronization. In Logs › Crashes: Enter runs `coredumpctl info`.
In the editor: Ctrl-C copies, Ctrl-X cuts, Ctrl-V pastes (a paste from the terminal works too),
Ctrl-A selects all, Ctrl-Z undoes; Shift with the arrow keys, or a mouse drag, selects. Copying
goes to the terminal's clipboard (OSC 52, which most terminals and tmux with `set-clipboard on`
pass on, also over SSH).
Ctrl or Alt with a letter does nothing (only Ctrl-C, which copies while you type in a field or
the editor and otherwise quits, Ctrl-U, which clears a field in a form, Ctrl-W, which closes every
open box at once, and the editor's keys above), so a habitual Ctrl-D, Ctrl-Y or Ctrl-S can't act as
`d`, `y` or `s`.

## Apps

Below the fixed sections, the sidebar lists the server software on the machine, found from what
systemd runs rather than from a fixed list. Each service that is running, enabled, or started by
an active socket (ssh on Ubuntu 22.10 and later) is traced to the package that ships its unit
file (or, for a unit you wrote, the package that owns its program; shells and interpreters
don't count), and services from one package are one app. Base-system services (systemd's own,
D-Bus, udev, logins, storage and network plumbing, firewalls, desktop daemons) are left out.

Configuration files come from the package manager, with whether each differs from what the
package shipped: dpkg's conffiles and their MD5 sums, `rpm -qc` and `rpm -V`, pacman's backup
list. Added to that: everything in the app's own directory under `/etc` (generated files such as
`sshd_config`, `sites-enabled` links, what an administrator added), the files the unit reads with
`EnvironmentFile=` or names on its command line, and its drop-ins. Files that look like private
keys are listed but never shown or edited.

ctrlpanel has 33 profiles of well-known programs (Apache has two, Debian's and RHEL's). 23 of them
have the command that checks a configuration (`nginx -t`, `apache2ctl configtest`, `sshd -t`,
`haproxy -c -f`, `postfix check`, `named-checkconf`, `unbound-checkconf`, `testparm -s`,
`rsyslogd -N1`, `chronyd -p`, `dockerd --validate`, `caddy validate`, `fail2ban-client -t`,
`vector validate`, ...). A profile also has the commands that show the configuration as the program
reads it (where there are any), whether the program can reload, and, for sshd, that a bad change
can lock you out.

An edit opens the file in the panel's own editor, a popup with line numbers: arrows, Home/End,
PgUp/PgDn, Ctrl-Home/End, typing (Enter keeps the line's indentation), Backspace, Delete, Tab, and a
click to place the cursor. Ctrl-S (or F3, or the Save button) saves; Esc closes, asking once more
when there are unsaved changes. F2 hands the text to `$SUDO_EDITOR`, `$VISUAL` or `$EDITOR` (else
`editor`, `nano`, `vim` or `vi`) the way `sudoedit` does: on a private copy, as the user who ran
sudo, read back without following links. Either way, then the usual preview: the diff, the check, the reload. Applying writes the
file, runs the check (a failure puts the file back before anything reloads), then reloads or
restarts the running units and makes sure they stay up (a failure puts the file back and reloads
again). For an app with no check command, the reload is the test. sshd changes also arm a timer
that puts the old file back after 180 seconds unless you keep the change, so a session that
drops can't leave you locked out; the timer first checks the file still holds that change.

![An nginx configuration edit, previewed with its check and reload](screenshots/apps/04-app-nginx-edit-preview.png)

### Activity

Each app's Activity tab (and `ctrlpanel apps stats APP`) shows what it is doing, read every two
seconds from its own interface the way its own tools read it, and what that means:

| App | Read from | What it shows | Actions (keys) |
|---|---|---|---|
| nginx | stub_status (found in `nginx -T`), the access log | requests a second, active, reading, writing and idle connections, dropped connections; requests, 4xx and 5xx a minute, top paths, top clients, status codes, recent errors | `s` adds a status page on the loopback address |
| Apache | mod_status `?auto` on its own port, the access log | requests a second, workers by state (the scoreboard), the same log lists | `s` turns mod_status on (Debian) or adds `/server-status` (RHEL), local only |
| HAProxy | its stats socket | requests, connections of maxconn, servers up, each server's state, check, sessions, rate, 5xx and queue; frontends | `d` drain, `m` maintenance, `u` back (rollback restores the state) |
| MariaDB / MySQL | GLOBAL STATUS, the process list, replica status | queries a second, sessions of max_connections, slow queries, buffer-pool hits, the longest statement, replication threads and lag | `x` KILL QUERY, `X` KILL CONNECTION |
| PostgreSQL | pg_stat_database, pg_stat_activity, pg_stat_replication | transactions a second, sessions of max_connections, cache hits, deadlocks, long queries, idle transactions, transaction ID age, standbys | `x` cancel the query, `X` end the session |
| Redis / Valkey | INFO and SLOWLOG over its protocol | commands a second, clients of maxclients, memory of maxmemory, key hits, rejected connections, the last RDB save, keyspace, slow log | |
| Memcached | `stats` | gets a second, hits, connections of the limit, memory, evictions | |
| Postfix | `postqueue -j` | deferred, active and held messages, each with its age and why it waits | `f` flush, `n` deliver one, `h` hold, `H` release, `X` delete |
| Dovecot | `doveadm who` | who is logged in, over what, from where | `X` disconnect a user |
| Unbound, BIND | `unbound-control stats_noreset`, `rndc status` | queries, cache hits, queries waiting; zones, recursive and TCP clients | `F` empty the cache |
| fail2ban | `fail2ban-client status` | each jail's failures and bans, the banned addresses | `u` lift a ban |
| Squid | its cache manager (localhost only, as shipped) | requests, hit ratio, clients | |
| PHP-FPM | each pool's status page over its own socket (FastCGI, no web server in between) | requests a second, workers busy and idle of pm.max_children, requests waiting, the limit hit, slow requests, each worker's request | `s` adds a status page (pm.status_path) to the pools without one |
| Exim | `exim -bp` | queued and frozen messages, the oldest, each with its age | `f` flush, `n` deliver one, `h` freeze, `H` thaw, `X` remove |
| Varnish | `varnishstat -j`, `varnishadm backend.list` | requests a second, cache hits, objects and storage, threads and requests waiting, evictions, dropped connections, each backend's health and failures | `m` mark a backend sick, `u` back to its probe, `F` invalidate the cache (ban) |
| Samba | `smbstatus -j` | sessions with their dialect, encryption and signing; share connections; open files; SMB1 in use | `X` disconnect a client's address, `C` close a share's connections |
| CUPS | `lpstat -o -p -a` | jobs waiting and how long, printers stopped or refusing jobs | `h` hold, `H` release, `X` cancel a job; `d` stop, `u` start a printer |
| RabbitMQ | `rabbitmqctl list_queues`, `list_connections`, alarms | ready and unacknowledged messages, queues with messages and no consumer, consumers, blocked connections, memory and disk alarms | `X` purge a queue |
| anything else | a Prometheus or OpenMetrics `/metrics` page on its own ports, if it has one | requests and 5xx where it reports them, its metric families | |

Every app also gets its CPU, memory, disk I/O and tasks (its units' cgroups, or its processes
where the cgroup has no memory or io controller) and its TCP connections by client.

Counters become rates between two reads, and a counter that went down (a restart, FLUSH STATUS)
gives no rate for that interval. Each finding states the figure, the threshold and whose default
it is, and holds until the figure is back past a lower point (hysteresis, as Netdata's alerts
do): connections at 80% and 90% of max_connections (Netdata, Datadog, Percona PMM, Elastic), slow
queries over 10 per 10 seconds (Netdata), replica lag 10 and 30 seconds (Netdata), PostgreSQL
cache hits under 90% (Zabbix; Elastic uses 99%, Netdata 60%), any deadlock (Zabbix, Elastic), a
query active over 5 minutes (Elastic), Redis memory at 70% and 90% of maxmemory (Datadog), any
rejected connection (Zabbix, Netdata, Elastic), a failed RDB save (Netdata), 5xx at 2% and 5% of a
minute with at least 120 requests (Netdata), a HAProxy server down, a queue over 10 and a frontend
at 80% of its limit (Zabbix), Postfix's deferred queue at 10 and 20 (Checkmk). Where none of them
sets a default (idle transactions, Apache's busy workers), the finding says so.

Logging in needs no password where the distribution allows it: MariaDB's root account uses its
unix socket (MariaDB 10.4 and later, Debian, Ubuntu and RHEL packages), PostgreSQL lets the
postgres user in by peer login (Debian's pg_createcluster and RHEL's postgresql-setup), and
root's own `~/.my.cnf`, `/etc/mysql/debian.cnf` and `~/.pgpass` are used where they exist
(`~/.pgpass` only when a process of PostgreSQL's own listens on the port: any user can while it is
down). Redis's password is read from its own configuration (`requirepass`, or a default user's
password) and sent over its socket. Where none of that works, `p` asks for a login, kept in memory for the
session: it is handed to mysql or psql in a 0600 file under /run/ctrlpanel that is removed when
the client exits, and never put on a command line, in an environment variable, in the change
history or in JSON output.

## Network interfaces

Each interface is traced to the tool that configures it, and changes go through that tool, the
way its documentation says to:

| Tool | How it is found | A change |
|---|---|---|
| NetworkManager | `nmcli device` says it manages the device; its profile is the active one, or the one bound to the interface name | `nmcli connection modify` (NetworkManager saves to the profile's own storage: keyfile, ifcfg, or netplan on Ubuntu), then `nmcli connection up` |
| netplan → systemd-networkd | networkd's file for it is `/run/systemd/network/10-netplan-ID.network`; `netplan get` gives the merged settings | `netplan set` on a staged copy of `/etc/netplan`, written back as a diff, checked with `netplan generate`, then `netplan apply` |
| systemd-networkd | the `.network` file `networkctl` says it matched | the `[Network]` and `[Link]` keys rewritten, `networkctl reload` and `reconfigure` |
| ifupdown | an `iface` stanza in `/etc/network/interfaces` or a file it sources | the stanza rewritten (other options kept), checked with `ifquery --list`, then `ifdown` and `ifup` |
| ifupdown2 (Proxmox VE) | the same, with `ifreload` present | the stanza rewritten, checked with `ifup -a -s`, then `ifreload -a` |

The form edits the IPv4 method, addresses, gateway, name servers, MTU and static routes, and IPv6
when its field says so (it starts at keep, which leaves IPv6 exactly as it is). Routes with a table
or other options of their own, bridge ports and the like stay as they are. IPv6 is automatic (router advertisements, and DHCPv6 where
the router offers it), static (addresses with a prefix length and a gateway, which may be a
link-local fe80:: address) or off:

| Tool | automatic | static | off |
|---|---|---|---|
| NetworkManager | `ipv6.method auto` | `manual`, `ipv6.addresses`, `ipv6.gateway` | `disabled` (`ignore` before 1.20) |
| netplan | `dhcp6` and `accept-ra` true | the addresses, a `to: default` route, `accept-ra: false` | `accept-ra: false`, `link-local: []` |
| systemd-networkd | `IPv6AcceptRA=yes` | `Address=`, `Gateway=`, `IPv6AcceptRA=no` | `LinkLocalAddressing=no`, `IPv6AcceptRA=no` |
| ifupdown | `iface NAME inet6 auto` | `inet6 static` stanzas (one address each), `accept_ra 0` | a `pre-up` line that sets `disable_ipv6` |
| ifupdown2 | no IPv6 lines (the kernel's SLAAC; `inet6 dhcp` stays) | one `inet6 static` stanza | the same `pre-up` line |

networkd and netplan have no switch that turns IPv6 off: off leaves the link without an IPv6
address, the kernel's `disable_ipv6` untouched. ifupdown has none either, so off is a `pre-up`
line that sets it, and every IPv6 change (and its rollback) sets it back to 0 before the
interface comes up again. `e` opens the file behind the interface
(netplan YAML, keyfile, `.network` file, interfaces stanza) in your editor, `a` gives an
unconfigured interface a configuration with the host's usual tool, `x` removes one, `u` and `d`
bring it up and down. Every change that can take the interface down waits to be kept, and a
systemd timer puts the files (or the profile) back after 180 seconds unless you keep it, so a
change that cuts the session making it undoes itself; the preview says when the change touches
the interface your SSH session uses. A systemd-networkd interface that was up has to come back
(`systemd-networkd-wait-online`) or the change is undone. On Proxmox VE, changes waiting in
`/etc/network/interfaces.new` (staged in the web interface) lock the ifupdown interfaces: the
next boot would replace an edit made underneath them.

![A netplan change from the form, previewed with its check, apply and keep timer](screenshots/net/04-net-form-preview.png)

## Network diagnosis

Network › Diagnose finds where a network is broken or slow, on the interface you pick (`i`;
auto follows the default route), from the link up. Each check says what it found, why it
matters and where in the panel the fix is (`g`); Enter shows the evidence. Nothing here
changes the system.

| Layer | What is checked, out of that interface | A failure usually means |
|---|---|---|
| Link | state, carrier, speed and duplex (`/sys/class/net`), Wi-Fi signal and bitrate (`iw dev IFACE link`) | unplugged or bad cable, switch port off, Wi-Fi not associated; half duplex is a negotiation mismatch |
| Address | IPv4 and global IPv6 addresses, DHCP-given or static, lifetimes | a 169.254.x.x address: no DHCP answer |
| Route | the default routes and their metrics | no default route through it, or another interface preferred |
| Gateway | `ping -I`, and the neighbour (ARP/NDP) table | no ARP answer: wrong VLAN, gateway off, wrong address; loss on the local link |
| DNS | each server programs here ask, asked directly (the panel's own query, RFC 1035, out of the interface): those in /etc/resolv.conf, or systemd-resolved's for the interface where resolv.conf points at its stub; and the system resolver (getaddrinfo) | resolvers down or unreachable, a slow resolver, a broken stub |
| Internet (IPv4, IPv6) | a TCP connection to two operators' anycast addresses (1.1.1.1, 8.8.8.8 and their IPv6) | the gateway doesn't forward, an outbound filter; broken IPv6 that makes programs wait for IPv4 (RFC 8305) |
| Web | `http://cp.cloudflare.com/generate_204` must answer 204 (anything else is a captive portal or a filter, RFC 8908/8910), then HTTPS to Cloudflare's trace page | sign in on the portal; a TLS failure with HTTP working: the clock, missing CA certificates, interception |
| Path MTU | `ping -M do` at the interface's MTU, then a search for the largest that passes | packets that vanish without an ICMP answer: an MTU black hole (RFC 2923) |
| Clock | the web server's Date header, NTP sync | certificates look expired or not yet valid |
| Proxy | `https_proxy` and friends | the web checks and the speed test measure the proxy too |
| Errors | error and drop counters while the checks ran | cable, port, driver or radio |

The pages under Diagnose:

- **Speed test** (`r` opens a form first: server, data, connections): curl against
  speed.cloudflare.com (Cloudflare's own speed endpoints) or a LibreSpeed server of your own.
  Latency at rest (time to first byte on a kept-alive connection, less the server's own time
  from Server-Timing), download and upload over several connections at once (one TCP
  connection is limited to window × 8 / RTT, RFC 6349), latency while each direction runs
  (bufferbloat, also as round trips per minute, the unit of the IETF responsiveness draft:
  a probe counts once the parallel transfers have run 0.75 s, while all of them still run and
  the link is busy, so TCP's ramp-up, the gaps between rounds and a round's tail, where the
  queue isn't full, don't pull the figure down; and as an empty queue answers many more probes
  a second than a full one, each stands for the time until the next, up to 250 ms, in the median) and loss. Data: small up to 25 MB down and 10 up, normal 50 and 20, large 100 and 25. Live
  sparklines of the interface's rate and the latency while it runs; `x` stops it, `p` hides the
  address and location for screenshots.
- **Path**: `mtr` report (loss and latency per hop), else `tracepath` (hops and path MTU, as
  routed: it takes no interface). Loss at one hop only is usually that router ignoring probes;
  loss that carries on to the end is real.
- **Compare**: the quick checks on every interface that is up, side by side (Wi-Fi against
  Ethernet against a VPN); Enter picks one for the other pages.
- **LAN test**: iperf3 to another machine (`iperf3 -s` there), or wait for one test from
  another machine; it tells the local network apart from the internet.
- **Live rates**: every interface, each second: Mb/s each way, packets, new errors and drops,
  and a 60-second sparkline.
- **TCP health**: every established connection's round-trip time, its variation,
  retransmissions, congestion window and algorithm (`ss -ti`).
- **History**: the runs above, newest first, kept in the panel's settings folder (mode 0600);
  the speed test's view of this machine's public address isn't kept.

Tests go out of the chosen interface with SO_BINDTODEVICE (socket(7)); any user may do that on
Linux 5.7 and later (kernel commit c427bfec18f2), root before. A proxy on this machine
(127.0.0.1) is reached without binding, since a loopback address can't be reached through
another interface. The same checks are on the command line: `ctrlpanel net diagnose`, `net speed`,
`net path`, `net compare`, `net lan`, `net tcp`, `net history`, each with `--json`.

Tested against a lab of network namespaces with each fault put in on purpose
([tests/e2e/e2e-netdiag.sh](tests/e2e/e2e-netdiag.sh)): see [Tests](#tests).

## Network monitoring

Network › Usage and Alerts keep each interface's traffic minute by minute and check alert rules
at every minute, whether the panel is open or not; Network › Egress keeps which programs connect
out and to where. The numbers go to Prometheus if you want them there. Network › Capture looks
at the packets themselves.

**Turning it on** (`m` on either tab, or `ctrlpanel net monitor on`) writes a systemd timer that
runs `ctrlpanel net sample` at second 0 of every minute (`OnCalendar=minutely`, with
`AccuracySec=1s`: systemd's default accuracy is a minute, which would let each run land anywhere
in it, systemd.timer(5)). Where systemd isn't running, a line in /etc/cron.d does the same. The
service runs at low priority with the file system read-only but for its own directory
(`ProtectSystem=strict`, `StateDirectory=ctrlpanel-net`). The timer runs the panel as root, so it
is only set up when the panel's binary, and every directory above it, belongs to root and no one
else can write to it (the packages install it so; a copy in a home directory is refused).

**A sample** reads /sys/class/net/IFACE: the statistics counters, carrier, carrier changes, flags
and speed, and adds one row per interface to the day's file in /var/lib/ctrlpanel-net: what was
received and sent, packets, errors, drops and link changes since the sample before. A counter
lower than last time was reset (the interface was made again, the machine restarted): what it
counts now is what moved since, never a wrap. About 100 KB a day per interface; 30 days are kept
(`keep DAYS` in the rules file, or `ctrlpanel net monitor keep DAYS`). Loopback and the
per-container and per-VM ends (veth, Calico, LXC, vnet, tap, Proxmox's firewall links) aren't
recorded (`ignore` in the rules file). The files are world-readable, like /sys itself, so Usage
works without sudo.

- **Usage**: per interface over the last hour, 6 hours, day, week or month (`[` and `]`):
  average rates, the busiest minute and when, totals, errors, drops, minutes without carrier,
  and a chart of the range; Enter shows each way's chart, the totals per day and the link speed.
- **Alerts**: the rules in /etc/ctrlpanel/net-alerts.conf with each one's state (ok, holding,
  alerting and since when), what the last check measured; `a` adds a rule with a form, `e`
  changes one, `x` removes it, `E` edits the file, `l` shows the alert log.

| rule | alerts when |
|---|---|
| `rate IFACE rx\|tx\|any above MBPS [for MIN]` | traffic above a rate, or above N% of the link's speed (`above 90%`) |
| `errors IFACE above N [for MIN]`, `drops IFACE above N [for MIN]` | more than N errors or dropped packets a minute |
| `down IFACE [for MIN]` | no carrier while the interface is up (a cable out, the other end down); set down on purpose doesn't count |
| `flap IFACE above N in MIN` | the link went down or up more than N times in MIN minutes |
| `gateway loss above PCT [for MIN]` | loss to the default gateway (3 pings a minute) |
| `dns NAME [for MIN]` | NAME doesn't resolve through the system resolver |
| `internet [for MIN]` | no TCP connection to 1.1.1.1 or 8.8.8.8 on port 443 |

`IFACE` is a name or `*` for each one recorded; `for MIN` is how many samples in a row before it
alerts. The defaults: no carrier, more than 3 link changes in an hour, errors over 10 a minute
for 3 minutes, a link above 90% of its speed for 5 minutes. An alert is written once when it
starts and once when it ends, never again while it holds: to the journal
(`journalctl -t ctrlpanel-netmon`, priority warning, and notice when it ends), so
Logs › Forwarding sends it on with the rest, and to
/var/lib/ctrlpanel-net/alerts.log for the panel. The rules file is used only while it is root's
and no one else can write to it: the sampler runs as root and the file decides what it probes.
The probes that send traffic (gateway, dns, internet) run only where a rule asks for them.

### Egress profiles

Each sample also reads the connections going out (`ss -tuanp`: established TCP, connected UDP,
to an address that isn't loopback, from a local port nothing here serves) and adds them to a
profile per program: the program is its executable (`/proc/PID/exe`; for python (RHEL 8's
platform-python too), perl, ruby, node, php, java and the shells, the script too:
`/usr/bin/python3.11 /opt/app/sync.py`), with the
systemd unit it runs in, each port (`tcp/443`) and each address and port it went to, with when
it was first and last seen. Network › Egress lists the programs (Enter shows the destinations;
a program running from a deleted file is red), and `ctrlpanel net egress [PROGRAM]` prints the
same. The profile is in /var/lib/ctrlpanel-net/egress.json, mode 0600: who talks to whom is
root's to read (others see the program names and counts, as `ps` and `ss` show them apart). A
program given as text (`python3 -c`, `bash -c`) is named so, never by its text. A profile that 0.6.6
wrote goes on: programs that have a better name since (`java -cp LIBS Main` was named by its class
path) keep what was learned of them. Kept as long as the samples; at most 500 programs, 1,000 destinations each and 20,000 in all, the
oldest seen going first (1.5 MB at that size; a sample then takes about 30 ms). To name another
user's process the sampler's service keeps CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH besides
CAP_NET_RAW (reading /proc/PID/exe and the sockets in /proc/PID/fd); `systemd-analyze security`
rates it 2.7 (systemd 239) to 3.1 for that, OK.

The rules that use it:

| rule | alerts when |
|---|---|
| `egress new-program [after DAYS]` | a program connects out that never has before |
| `egress new-port PROGRAM\|* [after DAYS]` | a known program uses a port it never has (`*`: any program) |
| `egress new-dest PROGRAM [after DAYS]` | a program connects to an address and port it never has |

The first sample is the baseline: what already connects out is learned, not alerted.
`after DAYS` (7 unless given) is the learning time: nothing alerts until the profile, or for the
port and address rules the program, is that old. The default rule set has
`egress new-program after 14`. These are the questions ATT&CK asks of network traffic for
command and control and exfiltration ("processes utilizing the network that do not normally have
network communication or have never been seen before are suspicious", T1071, T1571, T1041):
Redis or a web server suddenly talking to a mining pool on 14433, a mail gateway's Perl running
`openssl s_client` to port 8080. `new-dest` is only for a named program: services behind CDNs
change addresses all the time, so watch the ones that shouldn't (a database, a web server)
rather than all. A sample sees the connections open at that second: a connection that comes and
goes between two samples isn't seen (Network › Connections, `net connections watch` and Security ›
Controls › auditd are for that). An interpreter's script is read from its command line, which the
process can rewrite; the executable (`/proc/PID/exe`) it can't, so argv[0] or a changed process name (a
miner calling itself `[kworker/0:1]`) doesn't hide a program. An egress alert is written once per new
thing, five at most a sample.

### Prometheus

`ctrlpanel net metrics` prints the monitor's numbers in Prometheus's text format: per interface
bytes, packets, errors, drops and carrier changes as counters, up and speed as gauges, each
alert rule's state (`ctrlpanel_net_alert_active`), when the last sample ran, and the egress
profile's programs, destinations and connections. Two ways to get them to Prometheus, neither a
daemon:

- **An endpoint** (`P` on the Usage, Alerts or Egress tab, or `ctrlpanel net monitor prometheus
  on [listen ADDR:PORT] [allow ADDR|CIDR...]`): a systemd socket, ctrlpanel-metrics.socket,
  listens on 127.0.0.1:19100 (Prometheus's list of exporter ports asks projects without a
  published exporter not to take one from it, so this is outside it), and for each scrape
  starts `ctrlpanel net metrics --http` with the connection as its input and output
  (`Accept=yes`), as a dynamic user with no capabilities, a read-only file system and 15 seconds
  to answer. `IPAddressDeny=any` with `IPAddressAllow=localhost` and the addresses given refuses
  everyone else at the socket. That filter is systemd's, with eBPF, and systemd skips it without
  a word where the kernel lacks cgroup BPF (systemd.resource-control(5)): an outside address is
  refused where the unified cgroup hierarchy isn't mounted, and a firewall rule for the port is
  the second lock. A port something already listens on is refused.
- **A textfile** (`ctrlpanel net monitor textfile [DIR]`): each sample writes
  DIR/ctrlpanel_net.prom (a new file renamed over the old) for node_exporter's textfile
  collector; DIR is read from node_exporter's command line when left out.

### Connections on the command line

`ctrlpanel net connections` lists every TCP connection as the kernel has it now, and UDP where a
program connected its socket, with the program, its container, the rates (it looks twice, a second
apart) and the round trip; `net connections watch` writes a line as each opens and closes. The kernel
is asked over netlink (sock_diag(7)), as `ss` does: no packet is read and nothing is changed, unless `watch`
is told to [look closer](#looking-closer).
Questions it answers:

```
ctrlpanel net connections filter not is:in not dst:10.0.0.0/8 not dport:80,443
                                            what leaves the network on an odd port
ctrlpanel net connections filter is:in state:open
                                            who is connected to this machine and its containers now
ctrlpanel net connections filter state:new  asked for and not answered: a scan, a dead server, a beacon
ctrlpanel net connections filter process:python3 not is:in
                                            where scripts connect to (process: looks at the script too)
ctrlpanel net connections filter container:web
                                            one container's
ctrlpanel net connections watch filter user:www-data not is:in
                                            each time the web server's user connects out
                                            (one shorter than a second may only be counted)
ctrlpanel net connections watch seconds 3600 --json > connections.ndjson
                                            an hour of events for a SIEM, with ECS names and Community IDs
ctrlpanel net connections --json | jq -r '.connections[] | select(.process.deleted) | .process.pid'
                                            connections of programs whose file was deleted
```

A word with a colon looks at one thing, any other at the program, its container, state, place and both
ends, and each must hold; `not` turns one round. `host:` and `port:` look at either end, `dst:` and `dport:` at the other one alone: on a
machine whose own address begins with 10, `not host:10.0.0.0/8` drops everything that goes over it.
`not is:in` also keeps those whose direction nobody can tell, `is:out` doesn't.
[docs/OPTIONS.md](docs/OPTIONS.md#words-that-pick-connections) has all the words, and the names in the
JSON. Connections between this machine's own programs are counted and left out unless asked for
(`all`, or a filter such as `is:local`).

No root is needed, but without it other users' programs aren't named and connections inside
containers aren't seen: the last line says what may be missing, and why
([all the reasons](docs/OPTIONS.md#what-a-list-of-connections-may-lack)). What it doesn't say, as it is
always so: UDP is here only where a program connected its socket. What is sent without that (many DNS
and QUIC servers, sendto(2)) has no other end the kernel could name; Network › Listening shows such a
socket with its program, `watch packets` where it sends. Run it on the host, not in a container: there it
sees that container alone, and the host only with `--network host --pid host --cap-add SYS_PTRACE`
([the whole command](docs/OPTIONS.md#what-a-list-of-connections-may-lack)).

### Looking closer

What the kernel doesn't know, packets tell; and what is over too soon to be looked up, the kernel can note as it
happens. Both only when asked for, as root: `s` in Network › Connections, `packets` and `hook` in the shell.

```
ctrlpanel net connections watch packets hook filter app:tls,quic,dns not is:in
                                            which sites and names this machine asks for, and which program does
ctrlpanel net connections watch packets eth0 filter port:443 not app:tls,quic
                                            what goes over the port of the web and isn't the web
ctrlpanel net connections watch hook filter user:www-data not is:in
                                            each time the web server's user connects out, with the program,
                                            however short
```

What the first two words bring, on a web server (a demo machine; the lines between are left out):

```
# ctrlpanel net connections watch packets hook seconds 30
19:40:33.032  opened  "curl"                9066  out :45038  198.51.100.80:80       HTTP shop.example.net
19:40:33.032  closed  "curl"                9066  out :45038  198.51.100.80:80       HTTP shop.example.net, lasted less than a second, received 121 B, sent 91 B
19:40:37.719  opened  systemd-resolve        467  out :38607  192.0.2.53:53/udp      DNS www.example.net
19:40:37.813  opened  curl                  9058  out :43952  198.51.100.80:443      TLS www.example.net
19:40:38.969  closed  curl                  9058  out :43952  198.51.100.80:443      TLS www.example.net, lasted 1s, received 2.0 KiB, sent 725 B
19:40:58.995  closed  nginx                  642  in :80      203.0.113.45:58743     HTTP www.example.net, was open before, received 2.4 KiB, sent 50.5 KiB
...
Watched 30.0 s: 7 opened, 7 closed, 0 failed; those that closed received 10.1 KiB and sent 73.8 KiB; 5 open before. 2 more between this machine's own programs: watch all. Tried here without an answer: 203.0.113.9 (140 ports).
```

A program in quotes was gone before anybody could look: that is what it had called itself. Without the two words its
lines would have no program, and none of them the protocol and the site.

- **Reading packets** names the protocol (21 of them, by their bytes and not by their port; where only the port
  fits there is a question mark), the site (the server name of TLS and of QUIC, whose first packets anybody can
  open, HTTP's Host, DNS), and counts the bytes of UDP, also of UDP that is sent without connecting its socket.
  Whoever tries ports here without an answer is counted, and is no connection. The packets are read by a process
  that has given up every right: it runs as another user, can open no file and no socket, start nothing and send
  nothing (seccomp(2) ends it at the first try), so a packet made to break a decoder gains nothing. It keeps
  nothing; no password, query or path leaves it. TCP's large packets are left out in the kernel, which counts
  TCP's bytes itself: beside a full line the small ones, with the names in them, still come through.
- **Asking the kernel who** loads an eBPF program of 24 instructions, for new sockets and for connect(2). It notes
  the process, and the list finds the note by the socket's cookie: 2,400 of 2,400 clients that were gone before
  anybody could look had their program on each of Debian 11 and 12, Ubuntu 24.04, Fedora 44 and AlmaLinux 8.10. It
  costs about half a microsecond a socket, never refuses one, and is gone with the panel, however that ends.
- **What it leaves**: a line in the system log at start and end (identifier ctrlpanel-capture), records in the audit
  log (this panel's rules call them cp_c2_sockfilter, cp_rootkit_bpf and cpb_rootkit_bpf), and perhaps a detection
  agent's alert: an intruder's tool does the same two things. Where only cgroup v1 is mounted (RHEL 8), also
  cpb_escape_ns, cpb_escape_mount and a line `0::/` in every /proc/PID/cgroup until a restart.
- **What it can't tell**: a name is what the client asked for, and it can ask for any; with an Encrypted ClientHello
  it may be a front. The program of a connection that came in is the one that took it, or the listener. A process
  that is gone is known by its number, its user and the name it gave itself. ICMP is in Capture only.

[docs/OPTIONS.md](docs/OPTIONS.md#looking-closer) has the details, and what each reason means that a watch gives for
what is missing.

### Packet capture

Network › Capture (`s`, or `ctrlpanel net capture`) captures packets on one interface or all of
them and decodes each into a line: ARP, IPv4 and IPv6, TCP, UDP, ICMP and ICMPv6, and inside
them DNS (with mDNS and LLMNR: the names asked and the answers), the TLS ClientHello's server
name, ALPN and the versions offered, the ServerHello's version and cipher, the same names out of QUIC's first
packets, HTTP/1 requests with their Host and the responses' status, DHCP (the message, the client, its host name),
SSH's identification line, NTP, and MySQL, PostgreSQL, Redis, MQTT, FTP, WireGuard, OpenVPN, SNMP, STUN, BitTorrent,
SSDP and NetBIOS by what their messages are. Next to each, the local program
that sent or received it. `[` and `]` show the same capture as conversations (both directions,
with the name and the program), names (every DNS query, TLS server name, HTTP host and DHCP
host name, how often and by whom), hosts and protocols; Enter opens a packet's layers and bytes.
`o` (or `ctrlpanel net capture read FILE`) reads a pcap or pcapng file instead, Wireshark's,
tcpdump's or the panel's own, as any user who may read it.

A filter keeps what matters: `host A`, `net A/N`, `port N`, `portrange N-M`, `src` and `dst`,
`tcp udp icmp icmp6 arp ip ip6`, and the protocols decoded (`dns`, `tls`, `quic`, `mysql` and [the
others](docs/OPTIONS.md#protocols)), joined with `and` (or nothing), `or`, `not` and parentheses: `tls or dns`, `src net
10.0.0.0/8 and not port 22`. Addresses are numbers: nothing is looked up.

How it captures: an AF_PACKET socket in cooked mode (packet(7)), so every kind of link
(Ethernet, loopback, tun, WireGuard) arrives the same way; it needs root. Promiscuous mode is
taken only when asked for (`promisc`, one interface) and goes with the socket. A capture can be
saved (the form's "Save to a file", or `write FILE`) as a pcap with link type LINUX_SLL2, which
keeps the interface and the direction; Wireshark and `tcpdump -r` read it. The panel's own go to
/var/lib/ctrlpanel-net/captures, a directory only root may enter, and every capture file is
created 0600 and new (never over a file, never through a link): packets can hold passwords sent
in the clear. On the screen they are hidden: a request line ends at its `?` (`whole` shows all of it), and a
packet's box shows its payload only where the protocol was recognised for certain and has no secret in it, else it
says how many bytes it leaves out and why; `a` shows them all. The file has everything. 30 seconds unless told otherwise, 100 MB a file at most (`size`). Every live capture writes a line to the system log
(identifier ctrlpanel-capture, facility auth) when it starts and when it ends: the interface,
the file, who ran it. Capturing is sniffing (ATT&CK T1040); one that wasn't meant should be
there to be found.

The decoders read bytes whoever sent them chose, so they run in a process of their own that has given up every
right, for a capture file too: a user without rights, no capabilities, and a seccomp(2) filter that ends it when it
tries to open, start or send anything. They are safe Rust with every offset checked and every loop bounded, and every
name is escaped before it is shown (an escape sequence in a DNS name shows as `\x1b`, it never reaches the terminal);
they are fuzzed with damaged packets and files.

What it doesn't see: TLS 1.3 hides the certificates and everything after the ServerHello; DNS over HTTPS
or TLS is TLS; QUIC's drafts and Google's own versions are named and not opened; with an Encrypted ClientHello the
name may be a front. The program is the one that has the socket in the list of Network › Connections, which looks
about once a second: a TLS client that stays two seconds is named, one that is gone after a few milliseconds
(curl, dig) seldom is; `net connections watch packets hook` names those. A line of `net capture` waits up to 1.3
seconds for its program. On loopback every packet arrives
once, and is put down to the receiving end. Filtering happens after a packet is copied out of the
kernel (tcpdump's filters run in the kernel), so a narrow filter on a busy link still costs the
copying: on a veth at 15 to 19 Gbit/s (iperf3, 64 KB segments) a capture took 52,000 to 69,000
packets a second, about half of one core, and the kernel dropped 0.02 to 0.4% of them, 2% with
other heavy work on the same machine (the summary always says how many).
The tab keeps the newest 5,000 packets (the first 2 KB of each) for its list; when more than 2,000 a second come,
the list has gaps until it is calmer, and says so. The sums cover them all, up to 20,000 conversations (then the
smallest quarter goes, and is counted) and 5,000 hosts and names.

On the command line: `ctrlpanel net monitor [on|off|keep DAYS]`, `net usage [IFACE] [range
1h|6h|24h|7d|30d]`, `net alerts [log|add RULE...|remove N]`, `net sample`, `net egress
[PROGRAM]` (each with `--json`), `net metrics`, `net monitor prometheus on|off`, `net monitor
textfile DIR|off`, `net connections [all] [filter WORDS...]` and `net connections watch [all]
[seconds N] [packets [IFACE]] [hook] [filter WORDS...]` (both with `--json`), `net capture [IFACE|any] [seconds N]
[count N] [write FILE] [promisc] [quiet] [whole] [filter WORDS...]` and `net capture read FILE` (both with `--json`), `net geoip [ADDRESS...]`,
`net geoip update|remove` and `net whois QUERY` (with `--json`).

Tested with real traffic and faults in network namespaces
([tests/e2e/e2e-netmon.sh](tests/e2e/e2e-netmon.sh)), with the timer and the journal on booted
systems and with cron ([tests/e2e/e2e-netmon-systemd.sh](tests/e2e/e2e-netmon-systemd.sh)): see
[Tests](#tests).

### GeoIP and WHOIS

Where the far end of a connection is, and who holds it. Network › Capture's conversations and
hosts, Network › Connections and the Egress tab's destinations have a WHERE column: the country,
the AS number and its holder (`US AS15169 Google LLC`), or what an address is instead of a place
(`private`, `loopback`, `link-local`, `shared (CGNAT)`, `documentation`, `multicast`). A
packet's and a conversation's details give both ends; `net connections --json` has it as `where`, and
`watch --json` in the fields of the Elastic Common Schema. The places come from MaxMind DB files on
this machine and nothing is sent anywhere to find them: `G` (or `ctrlpanel net geoip update`,
root) downloads DB-IP's free Country and ASN Lite databases (download.db-ip.com, about 10 MB,
monthly, CC BY 4.0: credited wherever their data is shown) into /var/lib/ctrlpanel-net/geoip;
GeoLite2 files that geoipupdate keeps in /usr/share/GeoIP or /var/lib/GeoIP, and IPinfo's Lite
file, are read too, the newest of each kind. An IPv4 address written as IPv6 (`::ffff:8.8.8.8`,
NAT64's `64:ff9b::808:808`) is placed as the IPv4 address. The reader is the panel's own (the
MaxMind DB format 2.0: 24, 28 and 32-bit records, every data type); every offset in a file is
checked, so a damaged or hostile database makes a lookup fail, never the panel. The databases
are read whole and kept in memory while the panel uses them (18 MB for DB-IP's two): the first
lookup costs about 20 ms, each after that a few microseconds.

`w` on a row (or `ctrlpanel net whois ADDRESS|AS-NUMBER|DOMAIN`) asks the registry over RDAP,
the JSON service that replaces port-43 WHOIS (RFC 9082 and 9083): the network's name and handle,
its range and CIDRs, the country, the holder and the abuse contact, the other contacts with their
addresses, the registration and last-changed dates, the status and the remarks; for a domain,
the registrar, the name servers and the expiry date. The registry is found from IANA's bootstrap
files (RFC 9224), kept a week in /var/lib/ctrlpanel-net/rdap (root) or ~/.cache/ctrlpanel; the
regional registries redirect what another one holds. A WHOIS query goes out only when asked for,
over HTTPS only (no plain-HTTP server and no redirect to one is followed), within 20 seconds and
2 MB, and never for an address or AS number that is private, reserved or for documentation: those
are answered here. Everything a registry sends is escaped before it is shown.

On the command line: `ctrlpanel net geoip [ADDRESS|NAME...]` (with none, the databases found) and
`net whois QUERY`, both with `--json`, and `net geoip update|remove`.

## Accounts, fstab, packages and firewall rules

Users adds accounts (`useradd --create-home`, with the sudo or wheel group for an admin),
deletes them (`userdel`, the home directory stays), and sets their groups (`gpasswd`) and
shell (`usermod`); Groups adds and deletes groups. Before a tool rewrites the account files,
ctrlpanel saves `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/subuid` and
`/etc/subgid`. A rollback takes the change to that one account back out of them, byte for byte
where nothing else changed (a deleted account comes back with its UID and password hash). What
somebody changed in the account since stays (a lock, an expiry, a newer password) and the rollback
names it; other accounts' lines are never touched. It refuses, saying why, when the account no
longer fits: its name or its UID is somebody else's by then. Rolling
back a new account removes its home directory only while nothing was added to it. Root, system
accounts and the user running sudo can't be deleted; a new account has no password until
`passwd` sets one.

Storage › fstab lists `/etc/fstab` with what is mounted. A new entry makes its mount point,
and `findmnt --verify` checks the file: it may not report more errors than before, so a UUID
that doesn't exist or a typo in the type is refused with findmnt's reason, while problems the
file already had don't block a change. systemd reloads its mount units afterwards. Entries can
be removed (unmounted first), mounted and unmounted (swap turned on and off), and the file edited.

Packages › Search finds packages by name (`apt-cache search --names-only`, `dnf search`,
`pacman -Ss`); `i` installs and `x` removes, and the preview lists what the package manager's
dry run (`apt-get -s`, `dnf --assumeno`, `pacman --print`) would pull in or take away with it,
or says that the dry run fails. A rollback removes or reinstalls the package itself; installing
one that is there already upgrades it, which has no undo, or is refused when nothing is newer.

Packages › Installed: `h` holds a package at its version or releases it (`apt-mark hold`, `dnf
versionlock`, and on Arch `IgnorePkg` in pacman.conf's [options], which `pacman -Syu` then skips;
a hold and its release give back the file byte for byte).

Packages › Catalog lists the repositories this distribution ships, which of them a default
install turns on, what each holds and what to know before turning it on, with its state here,
then common third-party repositories (`ctrlpanel pkg repos` prints the same). `t` turns one on
or off by the smallest edit its format allows, `i` shows the details and the page the facts come
from, `K` fetches a third-party repository's key again, and `V` chooses the release series of one
that has several (MariaDB 11.8, 11.4, 10.11 or 12.3; MySQL 8.4 or 9.7; PostgreSQL 18 to 14 on
dnf; Elastic 9.x or 8.x; Kubernetes 1.37, 1.36 or 1.35), before it is added or to move one
already added. Every change is previewed and rolled back byte for byte.

| Distribution | Its own (default on in bold) | Changed by | Third party |
|---|---|---|---|
| Debian | components **main**, contrib, non-free, **non-free-firmware**; pockets **-updates**, **-security**, -backports (priority 100), -proposed-updates (priority 500); **source packages**; debug symbols (shown) | the component or suite in every archive entry (one-line or deb822, any mirror); a pocket's own entries commented out or `Enabled: no`, never deleted | Docker CE, Microsoft, HashiCorp, Google Chrome, PostgreSQL (PGDG), Node.js 24 and 26 (NodeSource), nginx.org, MariaDB (11.8, 11.4, 10.11, 12.3), MySQL (8.4, 9.7), Redis, MongoDB 9.0 (trixie), PHP (deb.sury.org), Grafana, Elastic (9.x, 8.x), Zabbix 7.0, Netdata, Wazuh, Falco, Trivy, Tailscale, Kubernetes (1.37, 1.36, 1.35), GitLab Runner, Jenkins |
| Ubuntu (and ID_LIKE=ubuntu) | **main**, **restricted**, **universe**, **multiverse**; **-updates**, **-security**, **-backports**, -proposed; source packages; Ubuntu Pro ESM, ddebs and the retired Partner archive (shown) | the same; components spread over lines of their own (22.04's sources.list) are read and changed per suite | the same, with PHP from the ondrej/php PPA |
| Fedora | **fedora**, **updates**, updates-testing, **fedora-cisco-openh264**, updates-archive; Fedora's third-party set (google-chrome, PyCharm, NVIDIA driver, Steam) | `enabled=` in the `.repo` file, or in dnf5's override where `dnf config-manager setopt` set it | RPM Fusion free and nonfree, Docker CE, Microsoft, HashiCorp, PostgreSQL 18 to 14 (PGDG), Node.js, Grafana, Elastic, Falco, Tailscale, Kubernetes, Jenkins |
| AlmaLinux, Rocky | **baseos**, **appstream**, **extras**, crb (**on in AlmaLinux 10**; powertools in the 8 releases), highavailability, resilientstorage (9), rt, nfv, sap, saphana, plus; Rocky's security and devel | `enabled=` | EPEL (the distribution's epel-release, CRB or PowerTools first), RPM Fusion (EPEL first), ELRepo, Microsoft, HashiCorp, and the databases, servers and tools listed for RHEL |
| CentOS Stream 9, 10 | **baseos**, **appstream**, **extras-common** (the SIGs' centos-release-* packages and epel-release), crb, highavailability, nfv, rt, resilientstorage | `enabled=` | EPEL (epel-release from extras-common, CRB first), EPEL Next (Stream 9 only: there is none for 10), RPM Fusion (EPEL first), ELRepo, Docker CE, HashiCorp, and the databases, servers and tools listed for RHEL |
| CentOS Stream 8, CentOS 7 (end of life) | 8: **baseos**, **appstream**, **extras**, **extras-common**, powertools, ha, nfv, rt, resilientstorage; 7: **base**, **updates**, **extras**, centosplus | `enabled=`; and **vault**: the mirrors are gone (dnf and yum fail on mirrorlist.centos.org), so it points every CentOS .repo file at vault.centos.org (7.9.2009, 8-stream), keeping each original line in a `#ctrlpanel-was:` comment, checks `makecache`, and turning it off puts the files back byte for byte. The preview says no update comes any more | EPEL on Stream 8; on 7 none (dnf's place is yum's there, and the vendors stopped) |
| RHEL | **BaseOS**, **AppStream**, CodeReady Linux Builder, High Availability, Resilient Storage (9), Real Time | `subscription-manager repos` (it rewrites redhat.repo) | EPEL (CodeReady Linux Builder first), RPM Fusion, ELRepo, Docker CE, Microsoft, HashiCorp, PostgreSQL 18 to 14, Node.js, nginx.org, MariaDB, MySQL, Redis, MongoDB, PHP (Remi's safe repository, EPEL first), Grafana, Elastic, Zabbix, Netdata, Wazuh, Falco, Trivy, Tailscale, Kubernetes, GitLab Runner, Jenkins |
| Arch, CachyOS | **core**, **extra**, multilib, core-testing and extra-testing (together), multilib-testing, gnome-unstable, kde-unstable; staging (never turned on); CachyOS's tiers (shown) | the section and its directives commented in or out, added above the repositories it tests when missing; then `pacman -Syu` | Chaotic-AUR shown only |

A third-party repository is added with its vendor's signing key, downloaded when the change is
previewed: every primary key in the file must have a pinned fingerprint (in `src/sys/repocat.rs`),
or nothing is written, so a key swapped on the server or one appended to the file is refused
(apt trusts every key in a `Signed-By` file). Where the vendor publishes its fingerprint the pin
is that one, cited at the entry; where it doesn't (Docker's apt key, NodeSource, Grafana,
Kubernetes and others), the pin was recorded from the key the vendor's own site serves over
HTTPS, after checking that it signs the repository's metadata, and the preview says which kind
it is. That trusts what the vendor's instructions trust, once, and keeps a later substitution
out. The repository file follows the vendor's own definition (`src/sys/repovendor.rs`, with the
releases each vendor builds for) and points at that key alone (`Signed-By`, `gpgkey=`), with the
vendor's apt pin where its instructions add one (NodeSource, nginx.org). Entries that provide
the same packages can't be on together (MariaDB and MySQL, two Node.js versions); EPEL on the
8 releases turns PowerTools on first, and PostgreSQL and MySQL there turn the distribution's
module off first (reset on removal). Removing an entry keeps a key file another repository's
entry still names (Microsoft's key, shared by its repositories). Some vendors' keys carry an
expiry date (Kubernetes, MySQL, Grafana, Wazuh, Jenkins and others) that the vendor extends with
a new self-signature: the catalog shows when each stored key expires, and `K` (or `ctrlpanel pkg
repo refresh ID`) downloads it again, checks it against the same pin and writes it if it changed.
A replacement key with a new fingerprint is refused until ctrlpanel's pin is updated, by design. Chaotic-AUR, which publishes only a key ID, is shown and not
offered. Repositories the system needs (Debian's and Ubuntu's main, Fedora's fedora and updates,
BaseOS, AppStream, core, extra) can be turned back on, never off.

Keys added the old way (apt-key, a file dropped in /etc/apt/trusted.gpg.d) are trusted for every
repository, and apt 3 (Debian 13, Ubuntu 25.04 and later) no longer reads /etc/apt/trusted.gpg
at all, so repositories that need its keys stop refreshing after an upgrade. The Security check
`upd-repo-keys` reports both, and its fix (`ctrlpanel fix upd-repo-keys`, or from Security) moves
them: for each third-party entry that names no key, it reads who signed the index apt keeps of it
(the InRelease or Release.gpg in /var/lib/apt/lists, or the one apt refused in partial/), copies
that certificate to /etc/apt/keyrings/HOST.asc, adds Signed-By to the entry, and removes the
global key file once nothing else needs it and no package owns it. An entry is only taken for the
distribution's archive if its keyring is the distribution's and the index apt keeps of it says
Debian or Ubuntu: a vendor's `https://pkgs.tailscale.com/stable/ubuntu noble main` has the
archive's shape, and turning a component on no longer edits it.

On dnf systems, rpm checks every package against all the keys it has imported, whichever
repository the package came from (a repository's gpgkey= only says which key to import when one
is missing). A key imported for a repository that was later removed by hand keeps vouching for
any package. `upd-repo-keys` lists the keys rpm trusts that neither an enabled repository's key
file nor a key file a package installed in /etc/pki/rpm-gpg names, and its fix takes them out
(`rpmkeys --delete` on rpm 6, `rpm -e gpg-pubkey-...` before), keeping a copy that the rollback
imports again. Removing a third-party repository through the catalog takes the key rpm imported
for it out too, when no other repository names it; for one set up by a release package (EPEL),
the keys in the files that package and those requiring it brought (epel-next-release on CentOS
Stream 9). Its rollback reinstalls the very build that was removed, and a prerequisite's package
goes in the same dnf transaction (`dnf install epel-release epel-next-release`, as EPEL's
instructions have it): installed one after the other, the second would be EPEL's own newer build,
whose installation imports EPEL's key behind the change's back.

Packages › Flatpak lists the remotes (with their installation, and whether they are unsigned or
disabled), then the installed apps and runtimes. `n` adds a remote to the system-wide
installation, with Flathub's own `.flatpakrepo` filled in; signatures stay checked unless the
remote is a local repository (over the network anyone on the path could hand out apps). Enter on
a remote lists the apps it offers (`flatpak remote-ls`), where `i` installs one with the runtime
it needs; `i` elsewhere takes a remote, an app ID and a branch. `x` removes an app, a runtime no
app needs, or a remote nothing is installed from; `u` updates everything and `c` removes unused
runtimes. Each install is rolled back by removing the app, each removal by installing it again
from its remote, a new remote by deleting it, and a deleted remote by putting back its
configuration and signing key (saved first). Updates aren't rolled back. Users' per-user
installations aren't shown, only the system-wide one and that of the user running ctrlpanel.

Storage › Automount reads autofs's master map (/etc/auto.master and the `.autofs` files it
includes from /etc/auto.master.d) and lists each mount point with the shares in its map. `n`
makes a new automount directory: a map /etc/auto.NAME and its line in
/etc/auto.master.d/NAME.autofs, with an idle timeout. `a` adds a share to the selected one (a
name under it, an NFS export or a local path with `fstype=bind`, and mount options; `*` with `&`
covers every name), `d` a direct mount at a full path, `x` removes a share or a mount point, `e`
edits the file behind a row, and `s` starts autofs and enables it at boot. Maps are written 0644:
autofs runs an executable map as a program, as root, on every lookup, and the list warns about
one, about a master or map file someone other than root can change, about a mount point listed
twice (autofs ignores the second), and about NFS shares without mount.nfs. `automount -m` exits 0
even when it drops a line it can't read, so values are checked first and every addition is
verified against what `automount -m` reports, or rolled back. A running autofs is reloaded
after each change (direct maps and the master map need it).

Storage › RAID lists the software RAID (md) arrays from /proc/mdstat and the kernel's
/sys/block/md*/md files: each array's level, health (degraded, rebuilding, resyncing, checking,
with how far and how fast), the sectors a check found whose copies differ, whether mdadm.conf
names it, and under it each member with its role as the kernel gives it (active, spare,
rebuilding: a spare given a slot, faulty). The title says whether mdadm's monitor runs and
whether the arrays are checked on a schedule. `c` starts a check (`mdadm --action=check`: every
block read, the copies that differ counted), `p` a repair (they are rewritten to agree; on raid1
one copy wins), `s` stops either. `x` takes the selected member out, failing an active one first,
and refuses when the array can't lose it (raid0, or a redundant array that has lost all it can);
its rollback adds it back (`--re-add`). `a` adds a disk, chosen from the blank, unmounted, unused
disks and partitions at least as big as each member, with its name typed to confirm: it is
rebuilt into a degraded array at once, or waits as a spare; a disk holding anything is refused,
unless it is a former member of the same array coming back. `w` records the arrays mdadm.conf
doesn't name (`mdadm --detail --scan`'s lines), so they keep their names at boot; on Debian and
Ubuntu the initramfs carries a copy of the file and is rebuilt after the change and after a
rollback. `m` starts mdadm's monitor with what its unit needs first: Fedora's and the RHEL
family's mdmonitor.service starts only once /etc/mdadm.conf exists (its package creates none),
and Debian's runs without `--syslog`, so it needs MAILADDR or PROGRAM (mdadm refuses to monitor
otherwise). `S` schedules a periodic check: Debian's checkarray cron job (AUTOCHECK) or the
mdcheck timers, the RHEL family's raid-check.timer. The checks `stor-md-health`,
`stor-md-monitor`, `stor-md-conf` and `stor-md-scrub` report the same in the audit.

Storage › Btrfs lists each mounted btrfs file system from /sys/fs/btrfs: its space as btrfs
allocates it (data and metadata used of what is allocated, and what is left unallocated; df
can show room btrfs can't use: with metadata full and nothing unallocated, writes fail with "No
space left on device"), each device with its error counters (read, write and flush errors are the
disk failing; corruption and generation errors are blocks a checksum caught; btrfs keeps them
across mounts) and whether it is missing, the last scrub and what it found, a balance running,
and the subvolumes and snapshots. `c` starts a scrub in the background (`s` cancels it; a
rollback resumes it), `b` a balance of the data chunks up to a chosen percentage used (0 frees only
empty ones and needs no work space; one-way), `n` a read-only snapshot of a mounted subvolume in
its .snapshots folder (a rollback deletes it), `x` deletes a snapshot with its name typed
(subvolumes that aren't snapshots are refused), and `z` resets the error counters, listing them
first, once their cause is dealt with. The checks `stor-btrfs-errors`, `stor-btrfs-space` and
`stor-btrfs-scrub` (monthly, as btrfs-scrub(8) recommends) report the same in the audit, and
Troubleshooting flags a failing or missing device and space btrfs can't allocate.

Storage › Backups answers what backs this machine up, when it last worked, and where the copies
go. It finds jobs rather than asking for them: systemd services (with their timers) and cron
entries that run restic, borg, borgmatic, rsnapshot, duplicity, rdiff-backup, backupninja,
rclone sync, kopia, btrbk, syncoid or proxmox-backup-client, directly or from a script they run,
or that are named backup; snapper and timeshift snapshots (listed as snapshots: they share the
disk); and the bacula, bareos, UrBackup and Veeam agents a backup server drives. A systemd job's
last success and failure come from the journal (systemd's UNIT_SUCCESS and UNIT_FAILURE_RESULT
messages, which outlive a reboot and systemd 239 unloading a finished unit; a run its conditions
skipped counts as neither). Cron keeps no result: a cron line shows its last start from cron's
own log, and rsnapshot the time of its newest snapshot. Where each job writes is read from its
command, environment and configuration (restic's repository, borgmatic's repositories,
rsnapshot's snapshot_root, rclone's destination...) and placed: another machine, a network share,
another file system here, or the file system / is on. A job is failing when its last run failed,
overdue when it has had no success for two runs' time, and off when its timer isn't enabled, it
has no configuration, or cron skips its file (Debian's cron skips /etc/cron.d names with a dot and
group-writable files; cronie skips any file with more than 0644, an executable one too). `r` runs
a job now (its service, or a cron line's command in a transient systemd-run service), `t` turns
its timer on or off, `l` shows its log, `e` edits its unit or crontab. The checks
`stor-backup-jobs` and `stor-backup-health` report the same in the audit, and Troubleshooting
flags failing and overdue jobs.

Network › Forwarding lists the port forwards and masquerading ctrlpanel manages, the NAT rules
it doesn't (Docker's, libvirt's, the administrator's own, left alone) and whether IPv4
forwarding is on. `n` adds a port forward: connections arriving for a port (on an interface, or
any) go to ADDRESS:PORT of another machine (DNAT) or :PORT of this one (REDIRECT); `m`
masquerades connections leaving through an interface (for machines that route through this
one, or a forward whose target answers through its own gateway); `x` takes one away; `f` turns
IPv4 forwarding on or off. Each change goes through the firewall in charge and waits to be kept:
firewalld's forward ports and masquerade in the default zone, at runtime and permanent
(firewalld turns IPv4 forwarding on itself); under ufw, chains of ctrlpanel's own made by
/etc/ufw/after.init, a `ufw route allow` rule for a forward to another machine and ip_forward
in ufw's sysctl.conf (a `*nat` section in before.rules, as ufw-framework(8) shows, is loaded
again at every `ufw reload`, so its rules pile up; after.init, a stub ufw runs once executable,
makes the chains and jumps idempotently, and the panel takes it only while it is the stub); for
an nftables ruleset of your own, the table ip ctrlpanel_nat in /etc/nftables.d/ctrlpanel-nat.nft,
included by the main configuration; with iptables, nat rules tagged `ctrlpanel:` and, under a
FORWARD policy of DROP, an accept matched on the connection's conntrack tuple (both ways), saved
with the rules.

Network › Rules shows every packet filter rule by interface, in the order checked, with who made
it. `m` switches to the numbered list of the rules added to the firewall in charge: ufw's (`ufw
show added`), firewalld's default zone (ports, services, rich rules), or ctrlpanel's own in an
nftables or iptables ruleset. `n` adds one (allow, deny, reject, or limit with ufw; a port, a range
or a service; from anywhere or from an address or network; on every interface or one), `e` edits
one and `x` deletes one. Like every firewall
change they wait to be kept, with a systemd timer that undoes them after 180 seconds. With
firewalld each rule goes into the runtime and the permanent configuration. A plain allow is a
port or service in the zone; a deny or reject, or a rule from an address, is a rich rule, with
no family (so IPv4 and IPv6) unless a source address needs one, and protocol any as a tcp rule
and a udp rule kept together.

`p` in Rules (and `ctrlpanel fw preset`) applies a rule set as one change: a preset by task (SSH
only, web server, mail server, DNS, NTP, DHCP, file server, PostgreSQL, MySQL, Redis, MongoDB,
remote desktop; ports from IANA's service-names registry) or one built from what listens now:
one allow per port other machines can reach, with the programs holding it, loopback-only
listeners left out (they need no rule), and client ports (DHCP, mDNS, LLMNR) and ephemeral ones
listed but unticked. The ports come up as checkboxes to review; `From` limits them to a network.
SSH is always allowed, from anywhere: the ports sshd listens on and the one this session came in
on. With "Only these", the other allow rules go too, so everything else incoming is denied by the
firewall's default policy (deny by default for incoming traffic, as NIST SP 800-41 rev. 1 section
4.1 recommends); deny rules, rules ctrlpanel can't read, and the DHCP client ports (68/udp,
546/udp, so the machine keeps its address) stay. It waits to be kept like any firewall change,
and one rollback undoes the whole set. Where nothing filters incoming traffic yet, the preview
says the rules change nothing until the firewall is on (`s` in Firewall).

## Troubleshooting

The Troubleshoot section (`!`), and `ctrlpanel troubleshoot`, answer "what is wrong right now"
in the order two field guides give: errors first, then saturation, then utilization (Brendan
Gregg's [USE method](https://www.brendangregg.com/usemethod.html) and Netflix's [Linux
Performance Analysis in 60,000
Milliseconds](https://netflixtechblog.com/linux-performance-analysis-in-60-000-milliseconds-accc10403c55)):
errors and saturation are quick to interpret, utilization needs context. Each finding says why
it matters and points at the view that narrows it down; Enter goes there.

| Resource | Read from | Finding when |
|---|---|---|
| CPU | /proc/stat (procs_running sampled each second, per-CPU time), /proc/pressure/cpu | more runnable tasks than twice the CPUs; kernel time over 20%; steal over 10%; one CPU pegged while the rest idle; cpu some avg10 over 40% |
| Memory | /proc/pressure/memory, /proc/vmstat, /proc/meminfo | memory full avg10 over 10% (critical at 60%, systemd-oomd's default kill point); swapping now (information on zram); OOM kills; under 10% available; swap over 90% used |
| File systems | statvfs, /proc/self/mounts, /etc/fstab, the kernel log | over 90% of space or inodes on a writable disk file system; one fstab mounts read-write that is read-only, or one the kernel remounted read-only |
| Disks | /proc/diskstats, /proc/pressure/io, the kernel log | over 60% busy or more than one request queued (with latency); io full avg10 over 10%; I/O errors; hung tasks |
| Network | /proc/net/dev, /proc/net/snmp, /proc/net/netstat, conntrack | interface errors (drops as information); over 1% of TCP segments retransmitted; listen-queue overflows; UDP receive-buffer drops; conntrack over 80% |
| Processes | /proc/sys/fs/file-nr, each process's fds against its "Max open files", threads against pid_max and threads-max, zombies by parent | over 80% of a limit; 20 or more zombies under one parent |
| Services | `systemctl --failed` with Result=, cgroup v2 memory.events, pids.events, cpu.stat | a failed unit (with what its result means: oom-kill, core-dump, start-limit-hit...); an OOM kill in a service's cgroup; fork refused at TasksMax=; throttled in over 10% of CPU periods by CPUQuota= |
| Kernel, hardware | /sys/kernel/oops_count, taint (D, L, M, W), EDAC, HardwareCorrupted, /sys/fs/pstore, the kernel log | oopses, lockups, machine checks, corrected and uncorrectable memory errors, crash records from before the last boot |
| Time | adjtimex(2) | not synchronized after 15 minutes up |

Rules of thumb that no source gives (most percentages above) say so in the finding. Without PSI
(RHEL 8 and later build it in but leave it off) there is an Info finding pointing at `psi=1`.
In a container, /proc shows much of the host's memory, CPU and pressure, and the kernel's
checks belong to the host; the section says what it left out.

### Performance history

"What is wrong right now" can't say what was wrong at 3 a.m. Troubleshoot › History, and
`ctrlpanel troubleshoot history`, show what sysstat (sar) recorded: a day's CPU busy, I/O wait,
memory in use, swapping, load, blocked tasks, the busiest disk and the network, charted over the
day and listed sample by sample, colored with the USE grid's thresholds, with the times the
machine started. `[` and `]` step through the days; Enter shows a sample in full.

| | Configuration | Data | Kept | Recording after install |
|---|---|---|---|---|
| Debian, Ubuntu | /etc/sysstat/sysstat | /var/log/sysstat | 7 days | no: `ENABLED="false"` in /etc/default/sysstat, and the package disables the units to match (Ubuntu 26.04: yes) |
| RHEL family, Fedora | /etc/sysconfig/sysstat | /var/log/sa | 28 days | from the next boot: the timers are enabled, not started |
| Arch | /etc/conf.d/sysstat | /var/log/sa | 7 days | no |

`e` (`history on`) turns recording on the way each distribution expects it:
- `ENABLED="true"` where Debian's switch is, because its package re-applies the switch to the units at every upgrade;
- sysstat.service enabled for boot but not started now, since starting it writes a restart record;
- the timers enabled and started.

`history off` reverses all of that and keeps the days. `n` (`every MIN`) sets the interval with a
drop-in for sysstat-collect.timer: 1 to 60 minutes, a divisor of an hour; back at 10, the drop-in
goes. `d` (`keep DAYS`) sets HISTORY.

Days are read with `sadf -d -U`, by column name, since the columns differ between sysstat 11.7
and 12. saDD and saYYYYMMDD files are both read (sysstat switches to the longer name past 28 days),
and compressed days are decompressed into a private temporary directory. Memory in use comes from
what is available (kbavail): sysstat 12 left the cache out of kbmemused, so %memused alone reads
differently across versions.

## Investigating an incident

The Investigate section (`@`) and `ctrlpanel investigate` are for the day something looks wrong. They read;
the only things they write are the evidence archive and the time line's exports (`E`). Nothing is sent anywhere.

| Page | Command | What it answers |
|---|---|---|
| Start here | | what to do, in the order that loses the least: collect, look, then act |
| Timeline | `investigate timeline [FROM [TO]]` | what happened when: wtmp, btmp and wtmpdb, the journal and the logs, sudo and su, accounts, dpkg, rpm and pacman, services, cron jobs, coredumps, files created or changed where it matters (statx's birth time included), running programs, the panel's own changes; `t` shows the ten minutes around an event. `csv` has the columns [Timesketch](https://timesketch.org/guides/user/import-from-json-csv/) reads, `bodyfile` is for mactime |
| Commands | `investigate commands` | what people typed (bash, zsh, fish, the database consoles), compared with what intruders do; the passwords it recognises are left out |
| Files | `investigate files`, `file PATH` | which files deserve a look, and what one is: content by its magic number, MD5, SHA-1 and SHA-256, its four times and whether they were set back, its package and whether it differs, who runs or opens it, what starts it, how an ELF program was built or packed, addresses and commands inside |
| Indicators | `investigate sweep FILE\|-\|...` | whether this machine has, runs or talks to what a report names; `hxxp://evil[.]example` and `203.0.113[.]9:8080` are understood; what isn't looked for is named with the reason, and a find that a package installed with the package. The last line says what was left out, and the exit status is then 3, or 2 where something was found as well |
| Evidence | `investigate collect`, `list`, `verify` | one archive in the order of volatility ([RFC 3227](https://www.rfc-editor.org/rfc/rfc3227)): kernel tables, connections, processes, and those of their programs that were deleted, exist only in memory, run from a temporary directory, belong to no package or aren't what their package installed (`programs.tsv` says it of each), then temporary files, logs, `/etc`, start-up entries, histories; `case.txt` with who, why, the clock and its error, `collection.log` with every step in UTC, `manifest.sha256`, and `not-collected.tsv` with what was left out and why |

The files that are read or copied keep their access times (`O_NOATIME`); the programs that are asked (ss,
journalctl, the package manager) and what those read don't. Links in the machine are listed, not followed
and not made again in the archive. Unless `secrets on`, known password files, files that look like they
hold a private key or password hashes (in their first MiB), the programs' environments and the passwords on
command lines that an option, a name or the program tells stay out, and each file left out is listed; shell
histories, logs and settings such as `/etc/fstab` are copied as they are. Every place has a share of its own
(1 GiB of `/tmp`, 256 MiB of a home, 64 MiB of a service account's), so nobody can crowd the rest out by
filling one, and no file is copied that would leave less than 512 MiB where the archive goes (64 MiB for a
program that would be gone with its process): what doesn't fit is listed too, and the archive is whole all
the same. The commands exit 2 on an alert, so a script can ask twenty machines for the same checksum.
What it isn't: a memory image, a disk image, or proof that a machine is clean. Whoever is root can lie to
every program on it; collect, then look at the copy elsewhere.

## Loader hijacks and kernel modules

Kernel › Rootkit scan, and `ctrlpanel preload`, list everything that makes the dynamic linker load
extra code: `/etc/ld.so.preload` (read the way glibc reads it: `#` comments, colons or whitespace
between names), `LD_PRELOAD`, `LD_AUDIT` and `LD_LIBRARY_PATH` in `/etc/environment`, pam_env,
shell startup files, systemd units, drop-ins, `EnvironmentFile=` files, systemd's manager
environment (`systemctl set-environment` leaves no file behind), environment.d, users' dotfiles
and sudoers (`env_keep`, `setenv`, `SETENV`), the starting environment of every running program
(and whether the library actually got mapped, or secure-execution mode ignored it), executable
code mapped from temporary directories, memfd files or files deleted since, and the library
search path. A path in a temporary directory, or one another user can write, is an alert.

A library that hooks libc can hide itself from any program that reads through libc, ctrlpanel
included. So `/etc/ld.so.preload`, ctrlpanel's own memory map and the `/proc` listing are also
read with direct system calls (inline `syscall` on x86-64 and arm64) and compared: a process
missing from libc's listing, or a preloaded library in ctrlpanel itself, is reported.

A kernel or eBPF rootkit filters what the kernel reports through one path and usually not
another, so the same tab, and `ctrlpanel scan`, compare two views of each thing and report the
difference. Each check follows a family seen in the wild:

| Check | The two views | Shows | Reference |
|---|---|---|---|
| Mounts over /proc/PID | mountinfo | a process hidden by a bind mount | ATT&CK T1564.013 |
| Mount namespaces | every namespace's mountinfo: mounts over /proc/PID, a file mounted over a program (`/usr/bin/ps`, a library) | hiding or swapping a tool in a namespace the scan doesn't run in | ATT&CK T1564.013, T1036.005 |
| Process signs | each process: kernel-thread names without PF_KTHREAD, memfd, temporary, dotted ("...") or deleted programs, BPFDoor's ten disguises, argv[0] naming another file than `/proc/PID/exe` (by device and inode, in the process's own root), the loader started directly | BPFDoor, KV Botnet, PUMAKIT | Sandfly; Elastic; ATT&CK T1036.004, T1036.005 |
| Loader | glibc's loader still contains `/etc/ld.so.preload`; the shell and the investigator's tools share one PT_INTERP | OrBit patches the loader to read `/lib/libntpVnQE6mk/.l` instead | Intezer, Stormshield |
| Login records | wtmp and btmp as whole 384-byte records, no blank record between real ones, no login in the future; lastlog too | log cleaners (zap2, mig-logcleaner) | utmp(5); ATT&CK T1070.002 |
| Kernel log | `/dev/kmsg` from its oldest record vs where `dmesg` starts (SEEK_DATA); only the kernel's own records count (a program's write to `/dev/kmsg` gets LOG_USER) | `dmesg -C` after a module load: an alert when the cleared records show a taint | printk.c; ATT&CK T1070.002 |
| Hidden sockets | `/proc/net` (read directly) vs netlink (`ss`) | tcp4_seq_show hooks: Reptile, Syslogk, LinkPro | AhnLab, Avast, Synacktiv |
| Packet filters | `ss -0pbe`, and for one that ss names nobody for each thread's own files and each io_uring | BPFDoor's magic-packet filter (0x7255, 0x5293, 0x39393939) | Trend Micro; ATT&CK T1205.002 |
| eBPF | `bpf(BPF_PROG_GET_NEXT_ID)` vs `PROG_GET_FD_BY_ID` on every ID and each process's bpf-prog descriptors in fdinfo; LinkPro's map names (as the kernel keeps them, 15 characters); pins; the bpf_probe_write_user warning (kernels up to 6.13) | LinkPro hiding its programs | Synacktiv; Datadog; Elastic |
| eBPF helpers | each program's translated instructions: the helpers its calls reach, by address from `/proc/kallsyms` | bpf_probe_write_user (TripleCross, ebpfkit, boopkit) an alert; bpf_override_return and bpf_send_signal a review | syscall.c; Datadog |
| Kprobes | `/sys/kernel/debug/kprobes/list` | probes on system call, listing and /proc functions, and on kallsyms_lookup_name | kprobes.c |
| Hidden modules | the `[module]` of each function in ftrace's `available_filter_functions` vs `/proc/modules` | a module unlinked from the module list (Diamorphine, Reptile) | ftrace.c, tree_lookup.c |
| ftrace hooks | `enabled_functions`: an IPMODIFY callback on a system call, filldir, seq_show or vfs function | PUMAKIT, KoviD, Caraxes | ftrace.rst; Elastic |
| Known files | stat() vs the directory's listing, for paths the reports name | Reptile, Symbiote, BPFDoor, Syslogk, Mélofée, PUMAKIT, LinkPro, Skidmap, Diamorphine | the vendors' reports |
| Directory link counts | st_nlink − 2 vs the subdirectories getdents64 shows (ext4, XFS, tmpfs) | names hidden by filldir hooks | ATT&CK T1564.001 |
| Kernel taint | `/proc/sys/kernel/tainted`; modules named in taint messages, missing now; taint letters the log printed (module messages, `Tainted:` fields) that the value lacks: writing the file only adds bits | force-loaded and hidden modules; a taint reset by kernel code (Singularity) | tainted-kernels.rst; proc_taint() |
| Immutable files | FS_IOC_GETFLAGS on cron, keys, startup files | locked persistence | ATT&CK T1222.002 |
| Under kthreadd | a user process whose parent is PID 2 | PUMAKIT's commands | Elastic |
| Hidden processes (deep) | kill(0) and getpriority over every PID vs the /proc listing, threads mapped to their process; Diamorphine's PF_INVISIBLE (0x01000000) named on one found | Diamorphine, PUMAKIT, KoviD | unhide(8); diamorphine.h |
| Hidden ports (deep) | bind() on every TCP and UDP port vs `/proc/net` | sockets hidden from both | unhide-tcp(8) |
| Namespace sockets | each other network namespace's `/proc/PID/net` vs `ss` run inside it (nsenter), twice; the first 64 namespaces | a socket hidden inside a container's namespace | proc_pid_net(5) |
| Netfilter hooks | `nft list hooks`: each hook's function and its `[module]` vs `/proc/modules` | a module off the module list still hooking packets (a magic-packet backdoor) | nft(8); nfnetlink_hook.c (kernel 5.14+) |
| io_uring | `anon_inode:[io_uring]` descriptors, those of single threads too, and `iou-sqp-` threads, by program; a review when no package installed the program | system calls that skip syscall hooks (ARMO's Curing) | io_uring.c, sqpoll.c |
| NSS modules | the services `nsswitch.conf` names, as `libnss_NAME.so.2`, against the package database | a lookup module loaded by sshd, sudo and login (no public in-the-wild report: a threat-model check) | nsswitch.conf(5); glibc nss_module.c |
| polkit | `.rules` returning `polkit.Result.YES` and `.pkla` with `Result*=yes`, in files no package installed (`/etc`, `/run`, `/usr/local/share`, `/usr/share`); a package's own rules are its policy | a grant to anyone without a password | polkit(8), pklocalauthority(8); Elastic (Grand Finale) |
| D-Bus services, dispatcher | `system-services/*.service` in the specification's five directories (Exec=, the file) and NetworkManager's `dispatcher.d`, against the package database | a root service started on demand from `/dev/shm`; a script run on every network change | D-Bus specification; Elastic (Grand Finale) |
| Boot chain | `init=` and `rdinit=` in `/proc/cmdline` and GRUB's defaults; `grub.d`, initramfs-tools hooks and scripts, dracut modules no package installed | another first program; code run while the initramfs is built or at boot | kernel-parameters.txt, init/main.c; Elastic (Grand Finale: GRUB, dracut) |
| Unpackaged programs | regular files in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` no package installed; statx birth time vs modification time, against when the system was laid down (the earliest birth there: files from an installer, cloud image or container layer were all born then, with older package times) | a dropped tool (review); one created later and dated before the system existed (`touch -d`, `touch -r`), or set-user-ID (alert) | statx(2); ATT&CK T1070.006 |
| Packages (deep) | ls, ps, ss, sshd, login, sudo, kmod and 40 more, libc, ld.so, libkeyutils, liblzma and other core libraries, every PAM module, against dpkg --verify, rpm -V or pacman -Qkk | trojaned tools (Skidmap), libraries (Ebury), PAM modules | ATT&CK T1554, T1556.003 |

`S` in the tab runs the deep scan. The quick checks are also Security checks (`rk-*`). A clean
scan is evidence, not proof: a rootkit that hooks both views agrees with itself. Singularity, for
one, filters reads of `/dev/kmsg`, `kallsyms` and `enabled_functions`, resets the taint mask and
takes itself out of the module tree ftrace's names come from (the kprobe list and
`available_filter_functions` aren't filtered). Kernels from 6.14 no longer log a warning for
bpf_probe_write_user, which is why the helper check reads the programs themselves. Nothing in the scan runs or loads anything; the bind probe holds each port for
an instant.

Kernel › Could load, and `ctrlpanel modules`, show what decides module loading: the autoload
helper the kernel runs as root (`kernel.modprobe`; anything but modprobe is an alert),
`modules_disabled`, signature enforcement, lockdown, command line blocks, and every modprobe.d
line with modprobe.d(5)'s precedence (same-named files in earlier directories win). `install` and
`remove` lines that run anything but the module tools are alerts: modprobe runs them as root
whenever the module is asked for. Then every module of the running kernel: loaded, blocked,
blacklisted (aliases only), built in or free to load, and where it came from (the kernel package,
DKMS, `extra/`). Problems: module files depmod doesn't know (dropped in by hand), loaded modules
with no file, a module in `/sys/module` but missing from `/proc/modules` (or the reverse), and
taint flags (O, E) that no loaded module accounts for. A kernel rootkit that removes itself from
both lists and hooks system calls can hide from all of this; the checks say what they compare.

## Startup

![Startup, at boot](screenshots/06-startup-at-boot.png)

Five views. **At boot** lists the service, socket and path units that start at boot, slowest
first (this boot's `systemd-analyze blame`), plus masked ones; `a` shows every unit file.
**Apps & scripts** and **Scheduled** list everything else that starts by itself, **VMs &
containers** the guests the host starts, and **Boot** shows boot time, the slowest units, the
critical chain, the default target, the boot loader, the boot entries and both kernel command
lines (running and configured). Each mechanism is switched off the way its own documentation
describes, so turning it back on restores exactly what was there:

| What | Where it is read from | Off means | Source |
|---|---|---|---|
| systemd units | `systemctl list-unit-files`, `list-units`, `systemd-analyze blame`, plus the `.wants`/`.requires`/`.upholds` links in /etc/systemd/system | `systemctl disable` (with `--now`: also stop); mask links the unit to /dev/null so nothing can start it. A link someone made by hand (systemctl can't recreate it) is removed as a link and restored as the same link. Enabled template instances are listed, although list-unit-files leaves them out. A transient unit can only be stopped, and the preview says so | systemctl(1), systemd.unit(5) |
| SysV init scripts | /etc/init.d with rc2-5.d links | up to systemd 259: `systemctl disable`, which runs update-rc.d through systemd-sysv-install (S links become K links). Systemd 260 dropped SysV support: listed as not run, with a note to write a unit | systemd-sysv-generator(8), systemd 260 release notes |
| Desktop autostart | `/etc/xdg/autostart`, each user's `~/.config/autostart` | `Hidden=true` in the entry (the spec says such an entry MUST be ignored); a user's file of the same name overrides the system one | XDG Autostart spec |
| /etc/rc.local | the script rc-local.service names in `ConditionFileIsExecutable=` (Fedora and RHEL build systemd to run `/etc/rc.d/rc.local`; a lone `/etc/rc.local` there is listed as never running, and turning it on is refused with where the script has to go), its mode, and whether systemd's rc-local generator is installed | not executable; on systemd 260+, where the generator and rc-local.service were removed, turning it on writes and enables a replacement `/etc/systemd/system/rc-local.service` for that path | systemd-rc-local-generator(8), systemd 260 release |
| systemd generators | system-generators in /etc, /usr/local/lib, /usr/lib | in /etc: not executable (systemd skips such generators); elsewhere: masked by a same-named /dev/null link in /etc; then `daemon-reload` | systemd.generator(7) |
| Kernel modules at boot | `modules-load.d` in /etc, /run, /usr/local/lib, /usr/lib (symlinks such as Debian's `modules.conf -> ../modules` followed) | a line in /etc gets a `#ctrlpanel-off# ` prefix (a comment); a vendor file is masked with a same-named /dev/null link in /etc | modules-load.d(5) |
| Login scripts | /etc/profile.d/*.sh, and sh.local on RHEL | renamed to `NAME.ctrlpanel-off`, outside the pattern /etc/profile sources | the distributions' /etc/profile and /etc/bashrc |
| SSH login scripts | /etc/ssh/sshrc, each user's ~/.ssh/rc (not through a symlink the user controls) | renamed: sshd runs them only when they exist | sshd(8) |
| motd scripts (Debian, Ubuntu) | /etc/update-motd.d | not executable. pam_motd runs them as root at every SSH and console login with `run-parts --lsbsysinit`; names that skips are marked as never run | pam_motd, run-parts(8) |
| udev rules that run programs | /etc/udev/rules.d/*.rules with RUN or PROGRAM | renamed (udev reads only *.rules), then `udevadm control --reload` | udev(7) |
| /etc/ld.so.preload | the file | renamed; programs started afterwards don't preload the libraries | ld.so(8) |
| Network hooks | ifupdown's if-up.d and if-pre-up.d, NetworkManager's dispatcher.d, networkd-dispatcher | not executable; ifupdown names run-parts skips are marked as never run, and a folder whose program isn't installed (no ifup and no Debian NetworkManager bridge script for ifupdown's, no NetworkManager, no networkd-dispatcher) is listed as run by nothing | NetworkManager-dispatcher(8), run-parts(8) |
| cloud-init scripts | /var/lib/cloud/scripts/per-boot, per-instance, per-once | not executable | cloud-init documentation |
| Lingering | `/var/lib/systemd/linger` | `loginctl disable-linger`; refused while systemd-logind is masked (container images mask it), since loginctl can't reach it and nothing would start the user's services | loginctl(1) |
| User units for everyone | `/etc/systemd/user/*.wants` | `systemctl --global disable` | systemctl(1) |
| Cron | `/etc/crontab`, `/etc/cron.d`, `/var/spool/cron` | the line gets the `#ctrlpanel-off# ` prefix; the file keeps its owner, group and mode, because cron skips a user crontab with the wrong owner ("WRONG FILE OWNER"). Every other byte is kept, CRLF line ends and a missing final newline included | Debian cron(8) |
| anacron | /etc/anacrontab | the `#ctrlpanel-off# ` prefix | anacrontab(5) |
| cron.hourly/daily/weekly/monthly | the folders | not executable (run-parts skips it) | run-parts(8) |
| at and batch jobs | the at spool (/var/spool/cron/atjobs, /var/spool/at) | moved into a hidden folder of the spool, which atd doesn't read, keeping the job's owner, number and time; atd gets SIGHUP to read the spool again, and runs an overdue job as soon as it is back | at(1), atd(8) |
| systemd timers | the unit list | `systemctl disable --now` | systemctl(1) |

The same places, against MITRE ATT&CK's Linux persistence techniques (v20.1):

| ATT&CK | Covered by |
|---|---|
| T1037.004 RC Scripts | /etc/rc.local, SysV init scripts |
| T1053.002 At, T1053.003 Cron, T1053.006 Systemd Timers | at jobs; crontabs, /etc/cron.d, anacron, cron.* folders; timers |
| T1543.002 Systemd Service | units (hand-wired links and instances included), generators, user units |
| T1543.005 Container Service | Docker and Podman restart policies, quadlets; LXC, libvirt, Proxmox and Incus autostart work the same way for system containers and VMs |
| T1546.004 Unix Shell Configuration Modification | /etc/profile.d (users' own ~/.bashrc and ~/.profile aren't listed) |
| T1546.017 Udev Rules | rules with RUN or PROGRAM |
| T1547.006 Kernel Modules and Extensions | modules-load.d |
| T1547.013 XDG Autostart Entries | desktop autostart |
| T1574.006 Dynamic Linker Hijacking (Stealth and Execution in v20) | /etc/ld.so.preload (LD_PRELOAD set in a service or a shell isn't) |
| not covered | T1546.005 Trap, T1546.018 Python Startup Hooks, T1556.003 Pluggable Authentication Modules; T1098.004 SSH Authorized Keys is shown under Users |

sshrc, motd scripts, network and cloud-init hooks have no sub-technique of their own; they are
listed because they run code at login or on events.

### VMs and containers

![Startup, VMs and containers](screenshots/10-startup-guests.png)

| Manager | Read from | Start at boot means | Order |
|---|---|---|---|
| Proxmox VE | /etc/pve/qemu-server and lxc *.conf (main section, not snapshots), /etc/pve/ha/resources.cfg | `qm set` / `pct set ID --onboot 1`; off is `--onboot 0`, and an unset value is restored with `--delete onboot`. Guests the HA stack manages are shown by their HA state and left alone, because pve-guests skips them and onboot doesn't apply | `--startup order=N,up=S,down=S` |
| libvirt (QEMU/KVM and LXC drivers) | /etc/libvirt/qemu and lxc *.xml, and their autostart/ links | `virsh -c URI autostart` / `autostart --disable` | |
| LXC | `lxc.lxcpath` from /etc/lxc/lxc.conf (default /var/lib/lxc), */config | `lxc.start.auto = 1`, and only for containers in the BOOTGROUPS that lxc.service starts (/etc/default/lxc or /etc/sysconfig/lxc; default "onboot," means the onboot group, then containers without a group). LXC_AUTO and `OPTIONS="-a"` or `-A` are honored | `lxc.start.order`, lower first |
| Incus, LXD | `incus list --all-projects --format json` (LXD's `lxc` only when LXD is installed) | `config set NAME boot.autostart=true`; unset means "restore the last state" and comes back as unset | shown (`boot.autostart.priority`) |
| Docker | `docker inspect` | restart policy `always`. Docker starts at daemon start only containers that ran before (moby restores `ShouldRestart() && HasBeenStartedBefore`), and `unless-stopped` skips one stopped by hand, so those are listed as off | |
| Podman | `podman inspect` | restart policy `always`, started by podman-restart.service (`--filter should-start-on-boot=true`: never a container that hasn't run, and `unless-stopped` only if not stopped by hand; older Podman starts only `always`). The plan enables podman-restart.service when it is off | |
| Podman quadlets | /run, /etc and /usr/share containers/systemd, subfolders included, users/ excluded; the first of a name wins | the [Install] WantedBy=/RequiredBy=/UpheldBy= lines, switched with the `#ctrlpanel-off# ` prefix, then `daemon-reload`. ServiceName=, drop-ins and DefaultInstance= are followed; [Install] lines in a drop-in, templates without DefaultInstance= and packaged quadlets are shown with what to edit instead | |

The service that starts guests at boot (docker.service, podman-restart.service, lxc.service, a
libvirt daemon) must be enabled itself: when it isn't, the guest is listed as off with the reason,
and starting the guest at boot enables that service too (for libvirt, which has a monolithic and
a modular daemon, the message names them instead). libvirt-guests.service with ON_BOOT=start
(upstream's default; Ubuntu 26.10's package ships "ignore") also starts every guest that was
running at shutdown, which the view notes.

Sockets get special handling, found by the end-to-end tests: a service started through its
socket keeps the listening descriptor, and systemd refuses to start a socket while its service
runs ("Socket service ssh.service already active, refusing"). So stopping a socket now also
stops the services it triggered (listed in the preview), and starting a socket whose service
runs on its own stops the service, starts the socket and starts the service again through it.
Units that conflict (`Conflicts=`, as Ubuntu 22.04's ssh.socket has on ssh.service, and chronyd on
systemd-timesyncd) are handled too: starting one now stops the running other as a step of its own,
which rollback starts again, and enabling one disables the other where it also starts at boot, so
boot isn't left with two units systemd won't run together.
For ssh.socket all of these get the 180-second revert timer. Changes, rollbacks and the revert timer clear
the start rate limit of a unit and of its sockets (`systemctl reset-failed`) before starting it again:
quick apply-and-undo cycles hit systemd's default of five starts in ten seconds, which the Ubuntu 26.10 run showed.

What ctrlpanel refuses, and why: disabling or masking journald, logind, D-Bus or udev; enabling
or disabling static, generated, transient, alias and template units (systemctl can't do it
cleanly, and the message says what to do instead); masking a unit whose file is in
/etc/systemd/system (the mask link would have to go there); writing into a home directory
through a symbolic link the user controls; editing a modules file that links outside /etc;
changing `root=`, `init=`, `boot=`, `cryptdevice=` or `rd.luks.*`/`rd.lvm.*` parameters;
starting at boot a Docker or Podman container that never ran (their daemons wouldn't), an LXC
container whose group lxc.service doesn't start, or a quadlet whose [Install] lines are in a
drop-in; turning on a script whose name run-parts skips.
Per-user units and items are shown, with the command the user can run themselves.

Boot loader changes follow each distribution's documented tool:

| Loader | Detected by | Kernel parameters | Menu timeout | Default entry |
|---|---|---|---|---|
| GRUB, Debian/Ubuntu/Proxmox | `/etc/default/grub` and a generated `grub.cfg` | added to `GRUB_CMDLINE_LINUX_DEFAULT` in the file that sets it last (`/etc/default/grub` or `/etc/default/grub.d/*.cfg`; a parameter to remove is also looked for in `GRUB_CMDLINE_LINUX`), `sh -n` check, then `update-grub` (on Proxmox that also runs `proxmox-boot-tool refresh`) | `GRUB_TIMEOUT`, same way | entries from grub.cfg, submenus as `id>id` paths. With `GRUB_DEFAULT=saved`: `grub-editenv grubenv set saved_entry=…` (not grub-set-default, whose script ends in `exit 0` even when grub-editenv failed, and which also clears a pending grub-reboot); otherwise `GRUB_DEFAULT`, then `update-grub` |
| GRUB, RHEL family | same | `grubby --update-kernel=ALL --args=…` / `--remove-args=…`, key by key: `--args=k=v` drops every `k` first, so a repeated key (`console=`) is given whole and in order, both ways. Rollback puts each boot entry, `/etc/default/grub` and `/etc/kernel/cmdline` back byte for byte while they are as the change left it; edited since (a later change) or gone (a kernel removed), grubby's own undo stands and the entry isn't brought back | `GRUB_TIMEOUT`, then `grub2-mkconfig -o /boot/grub2/grub.cfg` | `grubby --set-default`, back to the kernel `grubby --default-kernel` named |
| GRUB, Arch | same | `GRUB_CMDLINE_LINUX_DEFAULT`, then `grub-mkconfig -o /boot/grub/grub.cfg` | same | as Debian, with grub-mkconfig |
| Proxmox VE, either loader | `proxmox-boot-tool` | as above | as above | `proxmox-boot-tool kernel pin VERSION` (undo: the earlier pin, or `unpin`), then `refresh` on hosts it manages |
| systemd-boot on Proxmox | the `LoaderInfo` EFI variable systemd-boot sets (boot loader interface) | `/etc/kernel/cmdline`, then `proxmox-boot-tool refresh` | not changed | the pin above |
| other systemd-boot | `LoaderInfo` | shown only | shown only | `bootctl set-default ID` from `bootctl list --json=short` (undo: the earlier `LoaderEntryDefault`, or `""` to unset) |
| Limine, both GRUB and Limine configured, none | | shown only | shown only | shown only |

Parameters that turn off mitigations, SELinux, AppArmor, audit or lockdown are allowed but
flagged in the preview. GRUB entry ids name a kernel version: once that kernel is removed, GRUB
falls back to the first entry, which the preview says. A value that uses shell expansion (`$VAR`) is left for you to edit by
hand. Every boot change takes effect at the next boot, and the preview says how to get back if
the machine doesn't come up (pick another entry or press `e` in the menu, then roll back).

## Hardening checks

![A firewall fix waiting for confirmation](screenshots/hardening/13-firewall-keep-or-roll-back.png)

The audit comes first; fixing is a separate, explicit step. Each check reports PASS, FAIL,
WARN (right now, but not pinned, or pinned but changed after boot), INFO, N/A (with the reason)
or ERROR (couldn't tell, usually needs root). The score weights high, medium and low severity
3:2:1, and a warning counts half.

How the references were gathered: CIS control numbers and DISA STIG IDs come from the
[ComplianceAsCode](https://github.com/ComplianceAsCode/content) control files at commit
`fa922b1` (2026-11-20):

- `controls/cis_ubuntu2404.yml` (CIS Ubuntu 24.04 v1.0.0)
- `controls/stig_ubuntu2404.yml` (Ubuntu 24.04 STIG V1R6)
- `controls/cis_debian12.yml` (CIS Debian 12 v1.1.0)
- `products/rhel9/controls/cis_rhel9.yml` (CIS RHEL 9 v2.0.0)
- `products/rhel9/controls/stig_rhel9.yml` (RHEL 9 STIG V2R10)

The benchmark documents themselves weren't read. KSPP refers to the Kernel Self Protection
Project's [recommended settings](https://kspp.github.io/Recommended_Settings).

A check's popup and the Markdown report list the running system's own benchmarks first: Ubuntu's
on Ubuntu and the distributions that name it in `ID_LIKE`, Debian's on the rest of that family,
RHEL's on the RHEL family. The others follow, since a site may audit against any of them.

Where CIS and the STIGs disagree, the check follows CIS and says what the STIG wants (for
example ClientAliveCountMax, PASS_MAX_DAYS, UMASK). In the Fix column, "single" means the fix
is never part of a bulk selection.

Details that matter:

- **sysctl** checks compare the running value with the value `systemd-sysctl` will apply at
  boot. They follow sysctl.d(5): `/etc` beats `/run` and `/usr/lib` per file name, files are
  sorted by name, the last assignment wins, explicit keys beat globs, and a `-key` line
  excludes a key from globs.
- Fixes write `/etc/sysctl.d/99-zz-ctrlpanel-hardening.conf`, change only the keys that are
  wrong, and warn if a file applied later would override them.
- Inside a container, kernel parameters, modules, auditd, AppArmor/SELinux and the clock
  belong to the host, so those checks report N/A instead of fixing the wrong machine.
- **SSH algorithm** checks remove what isn't on the CIS-approved lists but keep everything else
  sshd offers, including post-quantum key exchange (`sntrup761x25519`, `mlkem768x25519`). On the
  RHEL family, algorithms come from the system-wide crypto policy, so those three checks are
  N/A there and `upd-crypto-policy` covers it.
- **`sshd -T`** is how SSH settings are read. On socket-activated sshd (Ubuntu 22.10 and later)
  it needs `/run/sshd`, which systemd only creates when the service starts, so ctrlpanel
  creates it the same way (empty, 0755, on tmpfs).
- **PAM** checks read the shared stacks (common-auth and common-password on Debian, system-auth
  and password-auth on the RHEL family and Arch), with a module's own options winning over
  faillock.conf and pwquality.conf, as PAM has it. Fixes write the settings files and turn the
  modules on with pam-auth-update or authselect; password history and `nullok` are reported,
  not changed.
- **New since 0.6.0** (from CIS, the DISA STIGs and ANSSI-BP-028): account lockout, password
  quality, AIDE, auditd's disk-full and boot settings, the rest of the CIS 6.2.3 audit rule
  groups, mount options for /var/tmp, /home, /var and /var/log, cron and at allow lists, SSH
  forwarding, PAM, access list and banner, sudo without a password and its timeout, su limited
  to an empty group, USBGuard, and the ANSSI kernel and network settings (SysRq,
  mmap_min_addr, ARP, route_localnet, RFC 1337), Bluetooth with no controller (CIS 3.1.3,
  STIG RHEL-09-291035), KSPP's low-cost boot options, logs sent off the host, and NTS for
  chrony.
- **IP forwarding** is N/A on hosts that route for containers, VMs or VPNs: Docker, Podman,
  Proxmox, libvirt, LXD, Incus, LXC, Kubernetes, or interfaces such as `vmbr0`, `docker0`,
  `tailscale0`, `wg0`.
- **Loader and rootkit indicators** look for the places ATT&CK T1574.006 (dynamic linker
  hijacking) and T1547.006/T1014 (kernel modules, rootkits) use. A library that hooks libc can
  hide itself from any program that reads through libc, this one included, so
  `/etc/ld.so.preload`, this program's own memory map and the `/proc` listing are also read
  with direct system calls and compared. A kernel rootkit that removes itself from both
  `/proc/modules` and `/sys/module` (KoviD does; Diamorphine leaves its sysfs entry, which the
  module check catches) is only visible through the taint flag it leaves; one that hooks system calls can hide from all of this, which is why the checks say
  what they compare rather than "clean".



#### Kernel

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `kernel-kptr-restrict` | Hide kernel pointers from unprivileged users | medium | auto |  |  |  |  | RHEL-09-213025 | KSPP recommends 2 |
| `kernel-dmesg-restrict` | Restrict the kernel log to privileged users | low | auto |  | UBTU-24-600140 |  |  | RHEL-09-213010 | KSPP |
| `kernel-ptrace-scope` | Limit ptrace to parent processes (Yama) | medium | auto | 1.5.2 |  | 1.5.2 | 1.5.2 | RHEL-09-213080 | KSPP recommends 3 |
| `kernel-aslr` | Full address space layout randomization | medium | auto | 1.5.1 | UBTU-24-700310 | 1.5.1 | 1.5.1 | RHEL-09-213070 |  |
| `kernel-suid-dumpable` | No core dumps from setuid programs | medium | auto | 1.5.3 |  | 1.5.3 |  |  |  |
| `kernel-protected-links` | Protect symlinks and hardlinks in shared directories | medium | auto |  |  |  |  | RHEL-09-213035, RHEL-09-213030 | KSPP |
| `kernel-protected-fifos` | Protect FIFOs and regular files in shared directories | low | auto |  |  |  |  |  | KSPP |
| `kernel-unpriv-bpf` | Disable unprivileged eBPF | medium | auto |  |  |  |  | RHEL-09-213075 | KSPP |
| `kernel-bpf-jit-harden` | Harden the BPF JIT compiler | medium | auto |  |  |  |  | RHEL-09-251045 | KSPP |
| `kernel-kexec` | Disable kexec | medium | auto, single |  |  |  |  | RHEL-09-213020 | KSPP |
| `kernel-perf-paranoid` | Restrict perf events for normal users | low | auto |  |  |  |  | RHEL-09-213015 | KSPP recommends 3 |
| `kernel-ldisc-autoload` | Don't autoload TTY line disciplines | low | auto |  |  |  |  |  | KSPP |
| `kernel-tiocsti` | Block TIOCSTI terminal input injection | low | auto |  |  |  |  |  | KSPP |
| `kernel-userfaultfd` | Disable unprivileged userfaultfd | low | auto |  |  |  |  |  | KSPP |
| `kernel-sysrq` | Magic SysRq keys off | low | auto, single |  |  |  |  |  | ANSSI-BP-028 R9 |
| `kernel-mmap-min-addr` | Low memory can't be mapped | medium | auto |  |  |  |  |  | ANSSI-BP-028 R8; KSPP |
| `kernel-cmdline-kspp` | Kernel boot options for memory hardening (KSPP) | low | auto, single |  |  |  |  |  | KSPP recommended kernel command line options |
| `kernel-mac` | Mandatory access control (AppArmor or SELinux) | medium | guidance | 1.3.1.1-1.3.1.4 | UBTU-24-100500, UBTU-24-100510 | 1.3.1.1-1.3.1.4 | 1.3.1.2, 1.3.1.3, 1.3.1.5 | RHEL-09-431010, RHEL-09-431015 |  |
| `kernel-coredumps` | Disable core dumps | medium | auto | 1.5.3 |  | 1.5.3 | 1.5.3, 1.5.4 | RHEL-09-213085, RHEL-09-213090, RHEL-09-213095 |  |

#### Network stack

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `net-ip-forward` | IP forwarding off (not a router) | medium | auto, single | 3.3.1 |  | 3.3.1 | 3.3.1 | RHEL-09-253075, RHEL-09-254025 |  |
| `net-rp-filter` | Strict reverse-path filtering | medium | auto, single | 3.3.7 |  | 3.3.7 | 3.3.7 | RHEL-09-253035, RHEL-09-253050 |  |
| `net-accept-redirects` | Ignore ICMP redirects | medium | auto | 3.3.5 |  | 3.3.5 | 3.3.5 | RHEL-09-253015, RHEL-09-253040, RHEL-09-254015, RHEL-09-254035 |  |
| `net-secure-redirects` | Ignore 'secure' ICMP redirects | medium | auto | 3.3.6 |  | 3.3.6 | 3.3.6 |  |  |
| `net-send-redirects` | Don't send ICMP redirects | medium | auto | 3.3.2 |  | 3.3.2 | 3.3.2 | RHEL-09-253065, RHEL-09-253070 |  |
| `net-source-route` | Refuse source-routed packets | medium | auto | 3.3.8 |  | 3.3.8 | 3.3.8 | RHEL-09-253020, RHEL-09-253045, RHEL-09-254020, RHEL-09-254040 |  |
| `net-syncookies` | TCP SYN cookies | medium | auto | 3.3.10 | UBTU-24-600190 | 3.3.10 | 3.3.10 | RHEL-09-253010 |  |
| `net-icmp-broadcast` | Ignore broadcast pings | medium | auto | 3.3.4 |  | 3.3.4 | 3.3.4 | RHEL-09-253055 |  |
| `net-icmp-bogus` | Ignore bogus ICMP error responses | low | auto | 3.3.3 |  | 3.3.3 | 3.3.3 | RHEL-09-253060 |  |
| `net-log-martians` | Log packets with impossible addresses | low | auto | 3.3.9 |  | 3.3.9 | 3.3.9 | RHEL-09-253025, RHEL-09-253030 |  |
| `net-accept-ra` | Ignore IPv6 router advertisements | medium | auto, single | 3.3.11 |  | 3.3.11 | 3.3.11 | RHEL-09-254010, RHEL-09-254030 |  |
| `net-arp-ignore` | Answer ARP only for addresses on the asking interface | low | auto, single |  |  |  |  |  | ANSSI-BP-028 R12 |
| `net-arp-filter` | ARP filtered per interface; gratuitous ARP dropped | low | auto, single |  |  |  |  |  | ANSSI-BP-028 R12 |
| `net-route-localnet` | 127.0.0.0/8 is not routed | medium | auto |  |  |  |  |  | ANSSI-BP-028 R12 |
| `net-tcp-rfc1337` | TIME-WAIT assassination protection (RFC 1337) | low | auto |  |  |  |  |  | ANSSI-BP-028 R12 |

#### SSH server

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `ssh-root-login` | No root logins over SSH | medium | auto, single | 5.1.20 |  | 5.1.20 | 5.1.20 | RHEL-09-255045 |  |
| `ssh-empty-passwords` | No SSH logins with empty passwords | high | auto | 5.1.19 | UBTU-24-300031 | 5.1.19 | 5.1.19 | RHEL-09-255040 |  |
| `ssh-x11` | X11 forwarding off | medium | auto |  | UBTU-24-300022 |  |  | RHEL-09-255155 |  |
| `ssh-max-auth-tries` | At most 4 authentication attempts per connection | medium | auto | 5.1.16 |  | 5.1.16 | 5.1.16 |  |  |
| `ssh-login-grace` | 60-second login grace time | medium | auto | 5.1.13 |  | 5.1.13 | 5.1.14 |  |  |
| `ssh-alive-interval` | Idle SSH sessions are checked (ClientAliveInterval) | medium | auto | 5.1.7 | UBTU-24-600010 | 5.1.7 | 5.1.9 | RHEL-09-255100 |  |
| `ssh-alive-count` | Unanswered keepalives end the session (ClientAliveCountMax) | medium | auto | 5.1.7 | UBTU-24-600000 | 5.1.7 | 5.1.9 | RHEL-09-255095 |  |
| `ssh-ignore-rhosts` | Ignore .rhosts files | medium | auto | 5.1.11 |  | 5.1.11 | 5.1.13 | RHEL-09-255145 |  |
| `ssh-hostbased` | Host-based authentication off | medium | auto | 5.1.10 |  | 5.1.10 | 5.1.12 | RHEL-09-255080 |  |
| `ssh-loglevel` | SSH logs at VERBOSE or INFO | medium | auto | 5.1.14 |  | 5.1.14 | 5.1.15 | RHEL-09-255030 |  |
| `ssh-ciphers` | No weak SSH ciphers | medium | auto | 5.1.6 |  | 5.1.6 |  |  | RHEL family: governed by the system-wide crypto policy (see upd-crypto-policy) |
| `ssh-macs` | No weak SSH MACs | medium | auto | 5.1.15 |  | 5.1.15 |  |  | RHEL family: governed by the system-wide crypto policy |
| `ssh-kex` | No weak SSH key exchange | medium | auto | 5.1.12 |  | 5.1.12 |  |  | RHEL family: governed by the system-wide crypto policy |
| `ssh-max-startups` | Limit concurrent unauthenticated connections | medium | auto | 5.1.18 |  | 5.1.18 | 5.1.17 |  |  |
| `ssh-max-sessions` | At most 10 sessions per connection | medium | auto | 5.1.17 |  | 5.1.17 | 5.1.18 |  |  |
| `ssh-gssapi` | GSSAPI authentication off | medium | auto | 5.1.9 |  | 5.1.9 | 5.1.11 | RHEL-09-255135 |  |
| `ssh-user-env` | Users can't set environment variables for sshd | medium | auto | 5.1.21 | UBTU-24-300031 | 5.1.21 | 5.1.21 | RHEL-09-255085 |  |
| `ssh-disable-forwarding` | SSH forwarding off (DisableForwarding) | medium | auto, single | 5.1.8 |  | 5.1.8 | 5.1.10 |  |  |
| `ssh-use-pam` | sshd uses PAM | high | auto | 5.1.22 | UBTU-24-500050 | 5.1.22 | 5.1.22 | RHEL-09-255050 |  |
| `ssh-access-list` | SSH limited to listed users or groups | medium | guidance | 5.1.4 |  | 5.1.4 | 5.1.7 |  |  |
| `ssh-banner` | SSH shows a warning banner | low | auto | 5.1.5 |  | 5.1.5 | 5.1.8 | RHEL-09-255025 |  |
| `ssh-config-perms` | sshd configuration readable by root only | medium | auto | 5.1.1 |  | 5.1.1 | 5.1.1 | RHEL-09-255115 |  |
| `ssh-hostkey-private` | SSH host private keys readable by root only | medium | auto | 5.1.2 |  | 5.1.2 | 5.1.2 | RHEL-09-255120 |  |
| `ssh-hostkey-public` | SSH host public keys not writable by others | medium | auto | 5.1.3 |  | 5.1.3 | 5.1.3 | RHEL-09-255125 |  |

#### File permissions

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `files-passwd` | /etc/passwd permissions | medium | auto | 7.1.1, 7.1.2 |  | 7.1.1, 7.1.2 | 7.1.1, 7.1.2 | RHEL-09-232075, RHEL-09-232080 |  |
| `files-group` | /etc/group permissions | medium | auto | 7.1.3 |  | 7.1.3 | 7.1.3 | RHEL-09-232055 |  |
| `files-shadow` | /etc/shadow permissions | medium | auto | 7.1.5, 7.1.6 |  | 7.1.5, 7.1.6 | 7.1.5, 7.1.6 | RHEL-09-232270, RHEL-09-232150, RHEL-09-232155, RHEL-09-232085 |  |
| `files-gshadow` | /etc/gshadow permissions | medium | auto | 7.1.7 |  | 7.1.7 | 7.1.7 | RHEL-09-232065 |  |
| `files-crontab` | /etc/crontab readable by root only | medium | auto | 2.4.1.2 |  | 2.4.1.2 | 2.4.1.2 |  |  |
| `files-cron-dirs` | cron directories accessible by root only | medium | auto | 2.4.1.3-2.4.1.7 |  | 2.4.1.3-2.4.1.7 | 2.4.1.3-2.4.1.7 |  |  |
| `files-cron-allow` | cron and at limited to listed users | medium | auto, single | 2.4.1.8, 2.4.2.1 |  | 2.4.1.8, 2.4.2.1 | 2.4.1.8 |  |  |
| `files-world-writable` | No world-writable files | medium | auto, single | 7.1.11 |  | 7.1.11 | 7.1.11 |  |  |
| `files-sticky` | World-writable directories have the sticky bit | medium | auto |  | UBTU-24-600150 |  | 7.1.11 | RHEL-09-232245 |  |
| `files-suid` | Setuid and setgid programs (inventory) | low | guidance |  |  |  |  |  |  |
| `files-system-binaries` | Only root can change system commands and libraries | high | auto, single |  |  |  |  | RHEL-09-232010, RHEL-09-232015, RHEL-09-232020, RHEL-09-232190, RHEL-09-232200 | DISA STIG Ubuntu 22.04 UBTU-22-232015, UBTU-22-232020, UBTU-22-232050, UBTU-22-232070 |
| `files-opasswd` | /etc/security/opasswd readable by root only | medium | auto | 7.1.10 |  |  |  |  |  |
| `files-shells` | /etc/shells writable by root only | low | auto | 7.1.9 |  |  | 7.1.9 |  |  |
| `priv-file-caps` | No program has capabilities that amount to root | high | guidance |  |  |  |  |  | ATT&CK T1548; capabilities(7); Elastic rule 'Setcap setuid/setgid capability set' |

#### Kernel modules

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `mod-legacy-fs` | Block unneeded filesystem modules | low | auto | 1.1.1.1-1.1.1.5 |  | 1.1.1.1-1.1.1.5 | 1.1.1.1-1.1.1.5 | RHEL-09-231195 |  |
| `mod-udf` | Block the udf filesystem module | low | auto | 1.1.1.8 |  | 1.1.1.8 | 1.1.1.7 |  |  |
| `mod-usb-storage` | Block USB storage | medium | auto, single | 1.1.1.9 | UBTU-24-300039 | 1.1.1.9 | 1.1.1.8 | RHEL-09-291010 |  |
| `dev-bluetooth` | Bluetooth off where there is no controller | medium | auto, single | 3.1.3 |  | 3.1.3 | 3.1.3 | RHEL-09-291035 |  |
| `dev-usbguard` | USB devices allow-listed (USBGuard) | medium | auto, single |  |  |  |  | RHEL-09-291015, RHEL-09-291020, RHEL-09-291025, RHEL-09-291030 |  |
| `mod-net-protocols` | Block rare network protocols (DCCP, SCTP, RDS, TIPC) | medium | auto | 3.2.1-3.2.4 |  | 3.2.1-3.2.4 | 3.2.1-3.2.4 | RHEL-09-213060, RHEL-09-213065 |  |
| `mod-autoload-helper` | Module autoloading runs the real modprobe | high | guidance |  |  |  |  |  | Documentation/admin-guide/sysctl/kernel.rst (modprobe); ATT&CK T1547.006 |
| `mod-install-hooks` | modprobe.d runs no commands of its own | medium | guidance |  |  |  |  |  | modprobe.d(5); ATT&CK T1547.006; Elastic rule Loadable Kernel Module Configuration File Creation |
| `mod-hidden` | Every loaded module is visible | high | guidance |  |  |  |  |  | ATT&CK T1014, T1547.006 (Reptile, Skidmap, Drovorub); kernel/module/main.c; admin-guide/tainted-kernels.rst |
| `mod-files` | Module files came from packages | medium | guidance |  |  |  |  |  | depmod(8); ATT&CK T1547.006; Elastic rule Kernel Module Load from Unusual Location |
| `mod-rare-buses` | Block FireWire, CAN and ATM | low | auto |  |  |  |  | RHEL-09-213055, RHEL-09-213050, RHEL-09-213045 |  |

#### Services

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `svc-firewall` | Host firewall active | medium | auto, single | 4.2.1, 4.2.3, 4.2.7 | UBTU-24-100300, UBTU-24-100310 | 4.2.1, 4.2.3, 4.2.7 | 4.1.2 | RHEL-09-251015 |  |
| `svc-avahi` | Avahi (mDNS) off | medium | auto | 2.1.2 |  | 2.1.2 | 2.1.2 |  |  |
| `svc-cups` | CUPS printing off | low | auto | 2.1.11 |  | 2.1.11 | 2.1.11 |  |  |
| `svc-rpcbind` | rpcbind off | low | auto | 2.1.12 |  | 2.1.12 | 2.1.12 |  |  |
| `svc-snmpd` | SNMP daemon off | low | auto | 2.1.15 |  | 2.1.15 |  |  |  |
| `svc-legacy-servers` | Legacy clear-text servers removed (telnet, rsh, NIS, xinetd) | high | auto | 2.1.19, 2.2.1 | UBTU-24-100030, UBTU-24-100040 | 2.1.19, 2.2.1 | 2.1.15 | RHEL-09-215040 |  |
| `svc-time-sync` | One time synchronization service running | medium | auto | 2.3.1.1 |  | 2.3.1.1 | 2.3.1 |  | the DISA STIGs require chrony specifically (UBTU-24-100700, RHEL-09-252010, RHEL-09-252015) |
| `svc-time-nts` | Time sources authenticated with NTS | low | guidance |  |  |  |  |  | RFC 8915; chrony.conf(5) nts option |

#### Logging and audit

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `log-auditd` | auditd installed and running | medium | auto | 6.2.1.1, 6.2.1.2 | UBTU-24-100400, UBTU-24-100410 | 6.2.1.1, 6.2.1.2 | 6.3.1.1, 6.3.1.4 | RHEL-09-653010, RHEL-09-653015 |  |
| `log-audit-rules` | Audit rules for the CIS 6.2.3 groups | medium | auto | 6.2.3.1-6.2.3.13, 6.2.3.15-6.2.3.19 | UBTU-24-200280-200320, UBTU-24-900250, UBTU-24-900260, UBTU-24-900340, UBTU-24-900350, UBTU-24-500010 | 6.2.3.1, 6.2.3.3-6.2.3.5, 6.2.3.8, 6.2.3.11, 6.2.3.12, 6.2.3.19 | 6.3.3.1, 6.3.3.3-6.3.3.5, 6.3.3.8, 6.3.3.12, 6.3.3.14, 6.3.3.19 | RHEL-09-654225-654245, RHEL-09-654255, RHEL-09-654075, RHEL-09-654080 |  |
| `log-auditd-config` | auditd keeps logs and acts on a full disk; auditing from boot | high | auto, single | 6.2.1.3, 6.2.1.4, 6.2.2.1-6.2.2.4 |  |  |  | RHEL-09-212055, RHEL-09-653020-RHEL-09-653070, RHEL-09-653120 |  |
| `log-remote` | Logs are sent off the host | medium | guidance |  |  |  |  |  | CIS: remote logging with rsyslog or systemd-journal-upload; NIST SP 800-92; ATT&CK T1070.002 |
| `log-journald-persistent` | Journal kept across reboots | medium | auto | 6.1.2.4 |  | 6.1.2.4 | 6.2.2.4 |  |  |
| `log-journald-compress` | Journal compression on | low | auto | 6.1.2.3 |  | 6.1.2.3 | 6.2.2.3 |  |  |
| `log-sudo-logfile` | sudo keeps its own log file | low | auto | 5.2.3 |  | 5.2.3 | 5.2.3 |  |  |
| `log-audit-immutable` | Audit rules locked until reboot; login UIDs immutable | medium | auto, single | 6.2.3.20 |  |  | 6.3.3.20 | RHEL-09-654270, RHEL-09-654275 |  |
| `log-shell-history` | Shell history is kept | medium | guidance |  |  |  |  |  | ATT&CK T1562.003; Nextron (Plague, 2025) |

#### Accounts and login

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `acct-empty-passwords` | No accounts with empty passwords | high | auto | 7.2.2 | UBTU-24-300027 | 7.2.2 | 7.2.2 | RHEL-09-611155 |  |
| `acct-uid0` | Only root has UID 0 | high | guidance | 5.4.2.1 |  | 5.4.2.1 | 5.4.2.1 | RHEL-09-411100 |  |
| `acct-sudo-pty` | sudo runs commands in a pseudo-terminal | medium | auto | 5.2.2 |  | 5.2.2 | 5.2.2 |  |  |
| `acct-pass-max-days` | Passwords expire within a year | medium | auto | 5.4.1.1 | UBTU-24-400310 | 5.4.1.1 | 5.4.1.1 | RHEL-09-411010 |  |
| `acct-pass-min-days` | Passwords can't be changed again immediately | medium | auto | 5.4.1.2 | UBTU-24-400300 | 5.4.1.2 | 5.4.1.2 | RHEL-09-611075 |  |
| `acct-pass-warn-age` | Users are warned 7 days before a password expires | low | auto | 5.4.1.3 |  | 5.4.1.3 | 5.4.1.3 |  |  |
| `acct-umask` | Default umask 027 | medium | auto | 5.4.3.3 | UBTU-24-300030 | 5.4.3.3 | 5.4.3.3 | RHEL-09-412065 |  |
| `acct-faillock` | Failed logins lock the account (pam_faillock) | high | auto, single | 5.3.2.2, 5.3.3.1.1-5.3.3.1.3 | UBTU-24-200610 |  |  | RHEL-09-411075, RHEL-09-411080, RHEL-09-411085, RHEL-09-411090 |  |
| `acct-pwquality` | Password quality, history, no empty passwords | high | auto | 5.3.3.2.x, 5.3.3.3.x, 5.3.3.4.1 |  |  |  | RHEL-09-611010-RHEL-09-611130 |  |
| `sudo-auth-required` | sudo always asks for a password | high | guidance | 5.2.4, 5.2.5 | UBTU-24-300020, UBTU-24-300021 | 5.2.4, 5.2.5 | 5.2.4, 5.2.5 | RHEL-09-611085 | ATT&CK T1548.003; sudoers(5); sudo-rs reads /etc/sudoers-rs instead when it exists |
| `sudo-timeout` | sudo asks again after 15 minutes | low | auto | 5.2.6 |  | 5.2.6 | 5.2.6 |  | ATT&CK T1548.003 |
| `su-restricted` | su only for root (pam_wheel and an empty group) | medium | auto, single | 5.2.7 |  |  |  |  |  |
| `acct-tmout` | Idle shells time out after 15 minutes | medium | auto, single | 5.4.3.2 | UBTU-24-200060 | 5.4.3.2 | 5.4.3.2 | RHEL-09-412035 |  |
| `acct-system-shells` | System accounts can't log in | medium | auto, single | 5.4.2.7 |  | 5.4.2.7 | 5.4.2.7 | RHEL-09-411035 |  |

#### Mounts and storage

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `mnt-tmp` | /tmp is a separate nodev,nosuid,noexec mount | medium | guidance | 1.1.2.1.1-1.1.2.1.4 |  | 1.1.2.1.1-1.1.2.1.4 | 1.1.2.1.1-1.1.2.1.4 | RHEL-09-231015, RHEL-09-231125, RHEL-09-231135, RHEL-09-231130 |  |
| `mnt-dev-shm` | /dev/shm mounted nodev,nosuid,noexec | medium | auto, single | 1.1.2.2.2-1.1.2.2.4 |  | 1.1.2.2.2-1.1.2.2.4 | 1.1.2.2.2-1.1.2.2.4 | RHEL-09-231110, RHEL-09-231120, RHEL-09-231115 |  |
| `mnt-var-tmp` | /var/tmp mounted nodev,nosuid,noexec | medium | auto, single | 1.1.2.5.1-1.1.2.5.4 |  | 1.1.2.5.1-1.1.2.5.4 | 1.1.2.5.1-1.1.2.5.4 | RHEL-09-231045-RHEL-09-231185 |  |
| `mnt-home` | /home mounted nodev,nosuid | medium | auto | 1.1.2.3 |  |  |  | RHEL-09-231045-RHEL-09-231185 |  |
| `mnt-var-log` | /var, /var/log and /var/log/audit with restrictive options | low | auto | 1.1.2.4.2-1.1.2.4.3, 1.1.2.6.2-1.1.2.6.4, 1.1.2.7.2-1.1.2.7.4 |  | 1.1.2.4.2-1.1.2.4.3, 1.1.2.6.2-1.1.2.6.4, 1.1.2.7.2-1.1.2.7.4 | 1.1.2.4.2-1.1.2.4.3, 1.1.2.6.2-1.1.2.6.4, 1.1.2.7.2-1.1.2.7.4 | RHEL-09-231045-RHEL-09-231185 |  |
| `stor-md-health` | Software RAID arrays have all their members | high | guidance |  |  |  |  |  | md(4) and the kernel's Documentation/admin-guide/md.rst (degraded, sync_action, mismatch_cnt, dev-*/state); mdadm(8) --detail --test |
| `stor-md-monitor` | Something watches the RAID arrays | medium | auto, single |  |  |  |  |  | mdadm(8) MONITOR MODE (no mail address or alert command: not monitoring); mdadm.conf(5) MAILADDR, PROGRAM; mdmonitor.service ConditionPathExists=/etc/mdadm.conf (Fedora, RHEL family) |
| `stor-md-conf` | mdadm.conf names every RAID array | low | auto, single |  |  |  |  |  | mdadm.conf(5) ARRAY; Debian's mdadm initramfs-tools hook copies mdadm.conf into the initramfs |
| `stor-md-scrub` | RAID arrays are checked on a schedule | low | auto, single |  |  |  |  |  | md.rst sync_action check; Debian /etc/cron.d/mdadm (checkarray), mdcheck_start.timer; RHEL family raid-check.timer |
| `stor-btrfs-errors` | Btrfs devices have no recorded errors | high | guidance |  |  |  |  |  | btrfs-device(8) DEVICE STATS; /sys/fs/btrfs/UUID/devinfo/DEVID/error_stats (5.14); btrfs-scrub(8) exit status 3 |
| `stor-btrfs-space` | Btrfs file systems have room for new chunks | medium | guidance |  |  |  |  |  | btrfs-progs troubleshooting index: ENOSPC; btrfs-balance(8) usage filters; btrfs-filesystem(8) usage |
| `stor-btrfs-scrub` | Btrfs file systems are scrubbed monthly | low | auto, single |  |  |  |  |  | btrfs-scrub(8) |
| `stor-backup-jobs` | A scheduled job backs this machine up elsewhere | medium | guidance |  |  |  |  |  | NIST SP 800-53 Rev. 5 CP-9 (System Backup), CP-9(3) (Separate Storage for Critical Information) |
| `stor-backup-health` | Backup jobs succeed and run on time | high | guidance |  |  |  |  |  | NIST SP 800-53 Rev. 5 CP-9, CP-9(1) (Testing for Reliability and Integrity); systemd sd-messages.h |

#### Boot

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `boot-grub-password` | Boot loader password | high | guidance | 1.4.1 | UBTU-24-102000 | 1.4.1 | 1.4.1 | RHEL-09-212010 |  |
| `boot-grub-perms` | grub.cfg readable by root only | medium | auto | 1.4.2 |  | 1.4.2 | 1.4.2 |  |  |

#### Updates

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `upd-auto` | Security updates install automatically | medium | auto |  |  |  |  |  |  |
| `upd-pending-security` | No pending security updates | high | auto |  |  |  |  |  |  |
| `upd-crypto-policy` | System-wide crypto policy isn't LEGACY | medium | auto |  |  |  | 1.6.1 |  |  |
| `upd-pkg-signatures` | Packages are checked against their signing keys | high | guidance |  | UBTU-24-300001 |  | 1.2.1.2 | RHEL-09-214015, RHEL-09-214020, RHEL-09-214025 | ATT&CK T1195.002; dnf.conf(5); sources.list(5); apt.conf(5); pacman.conf(5) |
| `upd-repo-keys` | Repository signing keys are current and limited to their repository | medium | auto, single | 1.2.1.1 |  | 1.2.1.1 | 1.2.1.1 | RHEL-09-214010 | ATT&CK T1195.002; sources.list(5) Signed-By; apt-key(8) (deprecated; /etc/apt/keyrings since APT 2.4); dnf.conf(5) gpgkey |
| `upd-os-supported` | The release still gets security updates | high | guidance |  |  |  |  | RHEL-09-211010 | DISA STIG Ubuntu 22.04 UBTU-22-211000; os-release(5) SUPPORT_END; distro-info-data; access.redhat.com product life cycles |
| `upd-reboot-pending` | Installed kernel and library fixes are running | medium | guidance |  |  |  |  |  | Lynis KRNL-5830; needs-restarting(1) |

#### SSH server

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `ssh-keys-audit` | No SSH keys on system or no-login accounts | high | guidance |  |  |  |  |  | ATT&CK T1098.004 (Kaspersky, Elastic: Outlaw); sshd_config(5) AuthorizedKeysFile, AuthorizedKeysCommand, TrustedUserCAKeys; sshd(8) AUTHORIZED_KEYS FILE FORMAT |

#### Accounts and login

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `acct-root-path` | root's PATH holds only root's directories | high | guidance | 5.4.2.5 |  | 5.4.2.5 | 5.4.2.5 |  | ATT&CK T1574.007 |
| `acct-password-hashes` | Password hashes strong and only in /etc/shadow | high | guidance | 7.2.1, 5.4.1.4 | UBTU-24-400400 | 7.2.1, 5.4.1.4 | 7.2.1, 5.4.1.4 | RHEL-09-671015, RHEL-09-611140 | ATT&CK T1003.008, T1110.002; crypt(5) |
| `acct-trust-files` | No .rhosts, .shosts, hosts.equiv or piped .forward | medium | guidance | 7.2.10 |  | 7.2.10 | 7.2.9 | RHEL-09-252070, RHEL-09-252075 | ATT&CK T1552.001 |
| `acct-unique-ids` | Every UID, GID and name used once; GID 0 only root's | medium | guidance | 5.4.2.2-5.4.2.3, 7.2.5-7.2.8 |  | 5.4.2.2-5.4.2.3, 7.2.5-7.2.8 | 5.4.2.2-5.4.2.3, 7.2.4-7.2.7 | RHEL-09-411030, RHEL-09-411110 | ATT&CK T1136.001 |
| `acct-home-dotfiles` | Homes and dot files are their owner's alone | medium | auto, single | 7.2.9, 7.2.10 |  |  | 7.2.8, 7.2.9 | RHEL-09-232050 |  |
| `acct-inactive` | Dormant passwords lock the account | medium | auto, single | 5.4.1.5 |  |  | 5.4.1.5 | RHEL-09-411050 | DISA STIG Ubuntu 22.04 UBTU-22-411035 |
| `acct-shadow-group` | The shadow group is empty; every account's group exists | medium | guidance | 7.2.3, 7.2.4 |  |  | 7.2.3 | RHEL-09-411045 |  |
| `acct-ldap-tls` | Directory lookups and logins use verified TLS | high | guidance |  |  |  |  |  | DISA STIG RHEL 7 RHEL-07-040180 (V-72227): ldap_id_use_start_tls = true; NIST SP 800-53 Rev. 5 AC-17(2); sssd-ldap(5) |

#### Services

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `ctr-api-exposed` | Container engine APIs are root's only | high | guidance |  |  |  |  |  | ATT&CK T1610, T1611, T1133; dockerd(8) --tlsverify; CrowdStrike, Trend Micro (Commando Cat), Akamai |
| `svc-mta-local` | The mail server listens on loopback only | medium | auto, single | 2.1.21 |  |  | 2.1.21 |  |  |

#### Kernel

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `kernel-userns` | Unprivileged user namespaces restricted | medium | guidance |  |  |  |  | RHEL-09-213105 | KSPP; ATT&CK T1068; Ubuntu apparmor_restrict_unprivileged_userns |
| `kernel-cpu-mitigations` | CPU vulnerabilities mitigated, none turned off | medium | guidance |  |  |  |  | RHEL-09-212050 | KSPP; Documentation/admin-guide/hw-vuln |
| `kernel-usermode-helpers` | The programs the kernel runs as root are root's | high | guidance |  |  |  |  | RHEL-09-213040 | ATT&CK T1611; core(5); Documentation/admin-guide/sysctl/kernel.rst |
| `kernel-module-lockdown` | Only signed kernel modules load | medium | guidance |  |  |  |  |  | KSPP (MODULE_SIG_FORCE, the lockdown LSM); kernel-parameters: lockdown=, module.sig_enforce= |
| `kernel-io-uring` | io_uring limited to privileged processes | low | auto, single |  |  |  |  |  | Documentation/admin-guide/sysctl/kernel.rst (io_uring_disabled); ARMO, 2025 |

#### Boot

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `boot-secure-boot` | Secure Boot on (UEFI) | medium | guidance |  |  |  |  |  | ATT&CK T1542.003; UEFI spec (SecureBoot variable); mokutil(1) |
| `boot-rescue-auth` | Rescue modes ask for root's password; no debug shell | medium | guidance |  | UBTU-24-300026 |  |  | RHEL-09-611195, RHEL-09-611200, RHEL-09-211055, RHEL-09-211050 | systemd-sulogin-shell(8); systemd-debug-generator(8) |

#### File integrity, loader and rootkit indicators

| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |
|---|---|---|---|---|---|---|---|---|---|
| `int-aide` | File integrity checking (AIDE) | high | auto, single | 6.3.1-6.3.3 |  |  |  | RHEL-09-651010-RHEL-09-651035 | ANSSI-BP-028 R76; Lynis FINT-4350 |
| `preload-file` | No system-wide preload library (/etc/ld.so.preload) | high | auto, single |  |  |  |  |  | ATT&CK T1574.006; ld.so(8); glibc elf/rtld.c; Elastic rule Modification of Dynamic Linker Preload Shared Object |
| `preload-env` | No LD_PRELOAD or LD_AUDIT in login, shell or service settings | medium | guidance |  |  |  |  |  | ATT&CK T1574.006 (APT41, Ebury); ld.so(8); systemd.exec(5); pam_env.conf(5) |
| `preload-running` | Running programs started with a preload library (inventory) | low | guidance |  |  |  |  |  | ATT&CK T1574.006 analytic AN1209; proc_pid_environ(5); proc_pid_maps(5) |
| `sudo-ld-env` | sudo doesn't pass LD_PRELOAD to the commands it runs | high | guidance |  |  |  |  |  | sudoers(5) env_keep, setenv, SETENV; ATT&CK T1574.006, T1548.003 |
| `ld-search-path` | Only root can add libraries to the search path | medium | guidance |  |  |  |  |  | ldconfig(8); ATT&CK T1574.006; Elastic rule Dynamic Linker Modification (ld.so.conf) |
| `hidden-processes` | No processes hidden from /proc listings | high | guidance |  |  |  |  |  | ATT&CK T1014, T1574.006 (libprocesshider used by TeamTNT) |
| `rk-proc-mounts` | Nothing is mounted over a process's /proc directory | high | guidance |  |  |  |  |  | ATT&CK T1564.013; proc(5) |
| `rk-hidden-sockets` | /proc/net and netlink agree on the open sockets | high | guidance |  |  |  |  |  | ATT&CK T1014; AhnLab ASEC (Reptile); Avast (Syslogk); Synacktiv (LinkPro) |
| `rk-packet-filters` | No packet socket waits for a magic packet | high | guidance |  |  |  |  |  | ATT&CK T1205.002; Trend Micro (BPFDoor filters, 2023); Sandfly; Elastic Security Labs |
| `rk-ebpf` | No eBPF program hides from the kernel's list | high | guidance |  |  |  |  |  | ATT&CK T1014; Synacktiv (LinkPro); Elastic Security Labs; include/uapi/linux/bpf.h |
| `rk-ftrace` | No ftrace hook can redirect a system call or listing function | high | guidance |  |  |  |  |  | ATT&CK T1014; Documentation/trace/ftrace.rst; Elastic Security Labs (PUMAKIT) |
| `rk-known-files` | No files of known Linux rootkits, no hidden directory entries | high | guidance |  |  |  |  |  | ATT&CK T1014, T1564.001; the vendors' reports cited in sys::rootscan |
| `rk-taint` | No module was forced into the kernel, none left only a taint message, no taint cleared | medium | guidance |  |  |  |  |  | ATT&CK T1547.006, T1014; admin-guide/tainted-kernels.rst; kernel/module/main.c; proc_taint() (kernel/sysctl.c, kernel/panic.c from 6.17); Singularity reset_tainted.c |
| `rk-kernel-log` | The kernel log hasn't been cleared since boot | medium | guidance |  |  |  |  |  | ATT&CK T1070.002; kernel/printk/printk.c (devkmsg_open, SEEK_DATA); util-linux dmesg |
| `rk-ebpf-helpers` | No eBPF program can write into a process's memory | high | guidance |  |  |  |  |  | ATT&CK T1014; kernel/bpf/syscall.c bpf_insn_prepare_dump(); Datadog Security Labs (eBPF rootkit detection primitives); kernel commit b28573ebfabe |
| `rk-kprobes` | No kprobe watches a system call or listing function | medium | guidance |  |  |  |  |  | ATT&CK T1014; kernel/kprobes.c; Documentation/trace/kprobes.rst |
| `rk-hidden-modules` | Every module with code in the kernel is in the module list | high | guidance |  |  |  |  |  | ATT&CK T1014; kernel/trace/ftrace.c; kernel/module/tree_lookup.c |
| `rk-mount-ns` | No mount hides a process or replaces a program, in any namespace | high | guidance |  |  |  |  |  | ATT&CK T1564.013, T1036.005; proc_pid_mountinfo(5) |
| `rk-loader` | The dynamic loader isn't patched, and core programs use it | high | guidance |  |  |  |  |  | ATT&CK T1574.006; Intezer and Stormshield (OrBit); elf(5) PT_INTERP |
| `rk-login-records` | Login records aren't blanked or cut | medium | guidance |  |  |  |  |  | ATT&CK T1070.002, T1070.006; utmp(5); glibc bits/utmp.h |
| `rk-netns-sockets` | Every network namespace's /proc/net agrees with netlink | high | guidance |  |  |  |  |  | ATT&CK T1014; proc(5) /proc/PID/net; nsenter(1) |
| `rk-nf-hooks` | Every netfilter hook belongs to a listed module | high | guidance |  |  |  |  |  | ATT&CK T1014, T1205; nft(8) list hooks |
| `rk-io-uring` | Programs using io_uring are packaged ones | low | guidance |  |  |  |  |  | ARMO (Curing, 2025); io_uring(7) |
| `rk-nss` | Every NSS module is a package's | high | guidance |  |  |  |  |  | ATT&CK T1556; nsswitch.conf(5); glibc nss/nss_module.c; no public in-the-wild report: a threat-model check |
| `rk-polkit` | No polkit rule lets anyone act as root without a password | high | guidance |  |  |  |  |  | ATT&CK T1548; polkit(8); pklocalauthority(8); Elastic Security Labs, The Grand Finale on Linux Persistence |
| `rk-dbus` | Every D-Bus system service and NetworkManager dispatcher script is a package's | medium | guidance |  |  |  |  |  | ATT&CK T1543, T1546; D-Bus specification (system services); Elastic Security Labs, The Grand Finale on Linux Persistence |
| `rk-boot-chain` | The kernel starts the usual first program; boot hooks are packages' | high | guidance |  |  |  |  |  | ATT&CK T1542, T1037; kernel-parameters.txt (init=, rdinit=); init/main.c; Elastic Security Labs, The Grand Finale on Linux Persistence (GRUB, dracut) |
| `rk-unpackaged` | Every program in the system's directories is a package's | medium | guidance |  |  |  |  |  | ATT&CK T1036.005, T1070.006, T1548.001; statx(2) |
| `rk-hooks` | Hooks that run on their own are packages' | medium | guidance |  |  |  |  |  | ATT&CK T1546.016, T1546.018, T1556; apt.conf(5), dpkg(1), alpm-hooks(5), logrotate(8), sudo.conf(5) |
| `rk-masquerade` | No process disguises what it runs | high | guidance |  |  |  |  |  | ATT&CK T1036.004, T1036.005, T1620, T1564.001; Sandfly Security (BPFDoor); Elastic Security Labs |
| `rk-immutable` | Persistence files aren't locked with chattr | low | guidance |  |  |  |  |  | ATT&CK T1222.002; chattr(1) |
| `auth-pam-stack` | PAM loads only packaged modules and never lets anyone in | high | guidance |  |  |  |  |  | ATT&CK T1556.003; Nextron (Plague, 2025); Mandiant (UNC3886); ESET (Ebury) |
| `persist-udev-run` | udev rules run only packaged programs | high | guidance |  |  |  |  |  | ATT&CK T1546.017; Aon (sedexp, 2024); CISA countermeasure CM0138 |
| `persist-systemd-units` | Units and generators run only packaged or admin programs | high | guidance |  |  |  |  |  | ATT&CK T1543.002; 360 Netlab (RotaJakiro); Mandiant (UNC3886) |
| `persist-suspicious` | Nothing that starts by itself looks like an intruder's | high | guidance |  |  |  |  |  | ATT&CK T1053.002, T1053.003, T1546, T1546.004, T1547.013, T1037, T1105, T1059.004 |

191 checks.

## Clean-up tasks

Each task measures first and lists its candidates. The plan runs the distribution's own
tool. What it deletes itself is crash dumps and old rotated logs, listed file by file in the
preview, and the thumbnails, developer caches and trash in each user's home, removed as that user.
Clean-ups are one-way, except that `dpkg-configs` saves the settings
it removes, so a rollback puts them back.

| Task | Debian / Ubuntu | RHEL family | Arch family |
|---|---|---|---|
| `pkg-cache` | `apt-get clean` | `dnf clean packages` | `paccache -rk2` and `-ruk0` (pacman-contrib), else `pacman -Sc` |
| `orphans` | `apt-get autoremove` (includes old kernels) | `dnf autoremove` | `pacman -Rns $(pacman -Qdtq)` |
| `old-kernels` | part of `orphans` | `dnf remove --oldinstallonly` | n/a |
| `journal` | `journalctl --vacuum-time=4weeks` | same | same |
| `tmp` | `systemd-tmpfiles --clean` (the estimate reads the tmpfiles.d ages for /tmp and /var/tmp) | same | same |
| `crash-dumps` | files in /var/lib/systemd/coredump and /var/crash (*.crash) | same | same |
| `rotated-logs` | compressed, numbered or dated logrotate files under /var/log older than 30 days (named after a log that is there, or a `.log`) | same | same |
| `containers` | `docker system prune -f` or `podman system prune -f` (volumes and tagged images kept) | same | same |
| `snap-revisions` | `snap remove NAME --revision=N` for the disabled revisions of snaps in use (a snap that is turned off keeps its own) | if snap is installed | if snap is installed |
| `journal-size` | `journalctl --vacuum-size=500M` (archived files beyond the newest 500 MB) | same | same |
| `dpkg-configs` | `dpkg --purge` of packages removed without it, their configuration files saved first. A package whose own purge script does more than remove settings in /etc, or asks debconf (PostgreSQL's deletes its databases), is left alone and named | n/a | n/a |
| `flatpak-unused` | `flatpak uninstall --unused` (runtimes no app uses) | same | same |
| `thumbnails` | `~/.cache/thumbnails` in each user's home | same | same |
| `dev-caches` | the caches of pip, npm, yarn, Go and Cargo in each user's home | same | same |
| `trash` | `~/.local/share/Trash` in each user's home: the users' own files, deleted for good | same | same |

## Distribution support

| Family | Detected from | Status |
|---|---|---|
| Debian, Ubuntu, Proxmox VE | `ID`/`ID_LIKE` debian or ubuntu | **Tested**: every management suite on Debian 12 and 13 and Ubuntu 22.04, 24.04 and 26.04, booted with systemd 249 to 259 (`sweep.py`), and the kernel suites on Ubuntu 24.04 and Debian 12 in QEMU (`sweep_vm.py`); before that, end to end on Ubuntu 24.04 (systemd 255) and Ubuntu 26.10 (systemd 261, where SysV and rc.local support are gone), below. Startup also ran on Debian 12 and Ubuntu 22.04 (`e2e-startup.sh`, 120 checks each), where 22.04's ssh.socket, which conflicts with ssh.service, showed that a socket's `Conflicts=` needs steps of its own. GRUB's grub-editenv ran for real; update-grub, Proxmox's qm, pct and proxmox-boot-tool, and Incus are unit-tested only |
| RHEL, Rocky, Alma, Fedora, Amazon Linux | `ID`/`ID_LIKE` rhel, fedora, centos, amzn | **Tested**: every management suite on AlmaLinux 8.10, 9.9 and 10.3, Rocky 8.10, CentOS Stream 9 and 10, Fedora 41 and 44 and Amazon Linux 2023, booted with systemd 239 to 259 (`sweep.py`); the kernel suites on Fedora 44 in QEMU with SELinux enforcing. Before that, on AlmaLinux 9.9 (systemd 252) and 10.3 (systemd 257): units, rc.local through `/etc/rc.d/rc.local` and the generator, the default target, profile.d and sh.local, modules-load.d, and the login.defs, umask (through PAM), TMOUT, /dev/shm, journald, core dump and network sysctl fixes. firewalld's status and rules ran on Fedora 41 (`firewall_matrix.py`), Flatpak and autofs too, and dnf on both generations (`e2e-rpm.sh`: dnf 4 on AlmaLinux 9.9, dnf5 on Fedora 41): search, previews, installs and removals with their rollbacks, versionlock, updates and security advisories, and the automatic-updates fix. Startup ran on both (`e2e-startup.sh`, 84 checks on Fedora 41 and 88 on AlmaLinux 9.9), which found that Fedora's and RHEL's systemd runs `/etc/rc.d/rc.local`, not `/etc/rc.local`, and that the AlmaLinux image masks systemd-logind, both now reported. The crypto policy fix (also on Fedora's minimal image, which has no update-crypto-policies) and grubby (kernel parameters with exact and out-of-order rollbacks, the default entry, on Boot Loader Specification entries) ran on both too (`e2e-rhel-checks.sh`). Untested: the auditd fix (a container can't run auditd, so the check is not applicable there) and menu timeouts through grub2-mkconfig (it can't probe a container's root; only the clean failure is tested) |
| Arch, CachyOS | `ID`/`ID_LIKE` arch | **Tested** in an Arch container booted with systemd 262: every management suite (`sweep.py`), and `e2e-arch.sh` (81 checks): units, rc.local through the rc-local.service ctrlpanel writes (run at a real boot), the default target, profile.d, modules-load.d, the login.defs, TMOUT, journal, core dump and network sysctl fixes, the umask fix and root logins checked through real SSH logins, the SSH checks before sshd's host keys exist, and pacman (installs and removals with their rollbacks, IgnorePkg holds, pending and security updates through checkupdates and arch-audit, a full upgrade), and the panel's click test there (`ui_click_test.py`: 653 actions over every section, each with a visible reaction). A bare-metal Arch install (boot loaders) is untested. Implemented from upstream documentation (pacman, paccache, checkupdates, arch-audit). Current systemd has no rc.local support, which Startup handles; systemd-boot's default entry goes through `bootctl set-default`; Limine is shown, not changed |
| Other | | views work; package and some hardening features report "unsupported" |

The header shows "untested" for other families. Linux only: building for
another system stops with a compile error. The AlmaLinux root filesystems came from AlmaLinux's
container-images repository; Debian 12 and 13 and Fedora 45 from their official container images,
which have no systemd, so they test robustness rather than the systemd features. Only x86-64 was
built and run: the ARM64 and musl targets couldn't be fetched in the build environment.

Compatibility matrix (`tests/e2e/compat.sh`, the glibc 2.17 build from `cargo zigbuild`): the
command-line matrix (every command and option, as root and as an unprivileged user) passes in
Debian 11 and 12, Ubuntu 22.04, Rocky 8, AlmaLinux 9, CentOS Stream 9, Fedora 41, Amazon Linux
2023 and Arch containers, and the panel fuzzer (`--fuzz`) passes in Rocky 8, Debian 11, Arch and
AlmaLinux 9. These images have no systemd and few tools, which is the point: every view must
work with what is there. Programs are found on PATH and then in /usr/local/sbin, /usr/sbin,
/sbin and the bin directories, so a reduced PATH doesn't hide them, and without `ip` the network
interfaces come from sysfs and getifaddrs.

## Tests

- `cargo test`: the unit tests (one of them, against a real kernel module tree, runs only when
  `CTRLPANEL_KROOT` points at one). The loader tests read /etc/ld.so.preload the way glibc does,
  scan shell, unit, `EnvironmentFile=`, sudoers and dotfile settings, read a fake /proc with
  environments, auxv and memory maps, and compare libc's and the kernel's listing of a
  directory. The module tests cover modprobe.d precedence, which install and remove lines only
  block or run the module tools (Ubuntu's iwlwifi.conf among them), command line blocks, the
  autoload helper, unindexed and missing module files, and hidden modules and taint flags. The
  app tests discover apps from scripted systemctl and package-manager output (socket-activated
  sshd, a unit an administrator wrote, plumbing left out), parse dpkg, rpm and pacman package
  data, and check the plans: the check before the reload, a restart where a unit can't reload,
  sshd's guard timer, removing and toggling. The editor test edits a private copy with a
  scripted editor and refuses a link put in place of the copy. The security checks run against a temporary root directory with
  scripted command output: sysctl.d precedence, sshd drop-in versus top-of-file block, the
  lockout guard, module and service states, login.defs edits, audit rules, sudoers, journald,
  firewall plans, merging several fixes into one file write. The suite also covers engine
  apply/rollback (renames keep the inode, start limits are reset before a rollback starts a
  unit), the stale-preview and symlink guards, history order
  for changes made within the same second, and the preview's escape-sequence neutralizing.
  The startup tests build file trees for every item type and check the plans: crontab and
  anacrontab parsing and byte-exact toggling, at job names and heredocs, desktop entries,
  modules-load.d with symlinks and /dev/null masks, generators, rc.local with and without the
  generator (and RHEL's `/etc/rc.d/rc.local` link), hand-wired links, instances and SysV links,
  run-parts name rules, GRUB variables, menus (submenus, ids, titles) and saved entries, grubby
  and proxmox-boot-tool listings, `LoaderInfo` decoding, Proxmox (HA-managed guests too), LXC (boot groups, lxcpath),
  libvirt, Incus, Docker and Podman (never-run containers, unless-stopped) and quadlets (search
  path, drop-ins, ServiceName=, templates), the unit state rules and the SSH revert timer.
  The engine tests cover the manifest written before each step, a change cut off part-way (shown
  as interrupted, rolled back with a warning that names the step and its saved original), one
  still being applied by another process (not rolled back), the lock between two changes, and
  ACLs and SELinux labels kept across a rewrite and its rollback. Container detection is tested
  for each marker systemd-detect-virt reads (nspawn, Podman, Docker, LXC, WSL, OpenVZ). The
  documentation tests (`src/doc_tests.rs`) read the commands and options out of `--help` and fail
  when the man page, a completion script or docs/OPTIONS.md misses one, and fail when the man
  page, the RPM spec, the PKGBUILD or a package name in the docs, the diagram or the cloud-init
  example carries another version than Cargo.toml. They also hold the lists of sections and tabs,
  the number of checks, settings and tasks, and the options each command takes to what the program has.
- Randomized tests (`src/fuzz_tests.rs`, seeded): about 70 parsers get text built from real
  config fragments plus the bytes that break naive code (split UTF-8, unterminated quotes, CRLF,
  NUL, escape sequences, every ASCII punctuation mark); every reader and plan runs over random
  file trees for each distribution family, the loader and module readers included. None may
  panic. `CTRLPANEL_FUZZ_SCALE=10 cargo test --release fuzz` (40,000 parser inputs, 1,200 trees)
  passes with 0.6.0, scale 25 did with 0.4.x; the runs found and fixed four
  panics (shell quoting, GRUB_DEFAULT indexes, /proc/PID/stat).
- `vendor/crossterm-0.29.0`: crossterm's 31 parser tests plus one for the patch, run in that
  directory with `cargo test --lib event::sys::unix::parse`.
- Ubuntu 24.04 with real systemd 255, booted with `systemd-nspawn`:
  - `tests/e2e/e2e.sh`: 97 hardening checks. Each test applies a fix with the CLI, checks the
    real effect (`sshd -T`, a real SSH handshake, `systemctl`, `findmnt`, `visudo -c`, file
    modes, the container's own network sysctls), rolls back, and checks that the original state
    is back. Failure paths are tested on purpose: an overriding sshd drop-in, the root-login
    lockout guard, non-root. The suite also ran on Debian 12, Ubuntu 22.04 (97 checks each),
    Fedora 41, AlmaLinux 9.9 (93 each) and Arch (94). It found that a bulk fix stopped at the
    first fix that can't be made on the system (`mnt-home` without a separate /home,
    `acct-pwquality` on Arch), that reloading sshd behind Debian 12's listening ssh.socket kills
    it, and that the root-login guard counted wheel members whom Arch's sudoers grants nothing.
  - `tests/e2e/e2e-fw.sh`: 19 firewall checks. No confirmation means it's rolled back. `keep`
    keeps the rules, stops the timer, and is recorded: the history says "applied, confirmed" and
    the journal has a `kept` event. `ctrlpanel` killed with SIGKILL right after enabling ufw
    leaves the timer, which turned ufw off about 180 seconds later; the history then lists the
    change as undone by its safety timer, not as applied, and a rollback afterwards still removes
    the SSH rule. The suite also ran with ufw on Debian 12, Ubuntu 22.04 and Arch (29 checks
    each) and with firewalld on Fedora 41 and AlmaLinux 9.9 (31 each), and `fw_reach.sh` judged
    each from the Docker host: SSH connects with the firewall on, a test listener doesn't. Found
    on the way: firewalld's default zone set to drop was enabled with SSH blocked while the
    preview promised SSH; the firewalld rollback's `--remove-service` is a lokkit option
    firewall-offline-cmd refuses beside `--zone`; firewalld stopped while still starting leaves
    its table loaded (AlmaLinux 9), and its start returned before the rules were enforced; ufw's
    `allow` replaces an administrator's `deny` for the same port (and the rollback then lost it);
    ufw's jumps left in INPUT after `ufw disable` were taken for a hand-written iptables
    firewall, so ufw couldn't be turned on again; and without nft (Ubuntu 22.04's image) only
    IPv4 was read, so IPv6 looked open.
  - `tests/e2e/e2e-startup.sh`: 119 startup checks. Units are enabled, started, masked and rolled
    back with `systemctl is-enabled`/`is-active` as the judge; refusals (core, template, static,
    missing units, a unit file in /etc for mask, non-root) are checked. SSH is switched from a
    standalone sshd to socket activation and back, and ssh.socket is stopped while sshd runs
    through it (both stop and port 22 really closes). The revert timer is tested three ways:
    `keep` keeps the change, no answer rolls it back at once, and with ctrlpanel killed before
    confirming, the timer re-enabled ssh.socket by itself and port 22 answered again. rc.local is
    tested with the generator and without it, through the replacement unit, which really runs
    the script. A user's crontab keeps owner, group and mode, and cron itself proves it re-read
    the file. Desktop entries (including a planted symlink in a home directory), cron.daily via
    `run-parts --test`, modules-load.d, lingering, `--global` user units, the default target and
    GRUB files with a stand-in `update-grub` are checked the same way.
  - `tests/e2e/e2e-modules.sh`: kernel modules on a real kernel (Debian 12 in QEMU, since the
    containers share a kernel without modules): 44 checks, then 5 after a reboot. The trees come
    from modinfo and sysfs; unloading udp_tunnel unloads vxlan and wireguard first and the
    rollback loads all three again; a program holding /dev/net/tun refuses unloading tun. It
    found that a wireguard interface holds no reference to its module (refcnt stays 0), so
    unloading wireguard would have deleted the interface for good: a module with network
    interfaces of its link kind (resolved through modules.alias's rtnl-link- aliases) is now
    refused, and counts as in use rather than idle. It also found that systemd's own
    /usr/lib/modprobe.d/systemd.conf sets `options dummy numdummies=0`, which beat ctrlpanel's
    options at boot (modprobe passes every options line and the kernel keeps the last value):
    ctrlpanel's options file is now named to be read last, and the preview says which file it
    overrides; after the reboot dummy came up with its three interfaces. `modules_ui.py` drives
    the same in the panel (9 checks).
  - `tests/e2e/e2e-preload.sh`: 24 checks. With inert artifacts planted (a copy of libz preloaded
    into a sleeping process from /dev/shm, an executable memfd mapping, settings that name
    libraries that don't exist), `ctrlpanel preload` finds each one, says the preloaded copy was
    really loaded, exits 2, and the audit fails the right checks. With libz in
    /etc/ld.so.preload, ctrlpanel also finds it in its own memory map (the name is a symlink to
    the mapped file). `preload off` and its rollback work, and as nobody it says what it couldn't
    read. AlmaLinux 9 and 10: 22 (no sudo in those images). It also ran on Debian 12, Ubuntu
    22.04, Fedora 41, AlmaLinux 9.9 (with sudo installed) and Arch, 26 checks each. Docker mounts
    /dev/shm noexec, where ld.so refuses a preload ("cannot be preloaded (failed to map segment
    from shared object): ignored") but leaves the file's first segment mapped read-only: ctrlpanel
    called that "loaded", and now counts only a mapping of the library's code, reporting such an
    attempt as an alert that wasn't loaded. `e2e-interrupt.py` passed 28 on the same five.
  - `tests/e2e/e2e-apps.sh`: 31 checks with nginx and HAProxy installed. Discovery (nginx's files
    come from nginx-common; socket-activated sshd is "on demand"; a oneshot unit an administrator
    wrote is an app of its own; plumbing is left out), ports from the units' cgroups, the
    configuration check, and edits through a scripted editor: one `nginx -t` accepts (reloaded,
    and `nginx -T` shows it), one it refuses (nothing reloaded, the file back), a new file in
    the empty conf.d, rollbacks, a restart that fails on a bad value (undone, and the service up
    again), paths outside the app and private keys refused. sshd's guard: kept within the window,
    then with ctrlpanel killed before confirming, after which the timer put the old file back on
    its own. It now runs on every family, with nginx, HAProxy and the OpenSSH server running:
    Debian 12 and Ubuntu 22.04 (31 checks), Fedora 41 and AlmaLinux 9.9 (30), Arch (31). It found
    two things on the way:
    - On RHEL 9 and Fedora, nginx's files were listed as "local", not the package's, and their
      changes unknown: they belong to nginx-core (which has /usr/sbin/nginx), while the unit is
      the nginx metapackage's and /etc/nginx is nginx-filesystem's. The packages with an app's
      programs now count too, where they are named for the app (so a unit running /bin/sh
      doesn't bring in bash's files).
    - A new file nginx doesn't include was written, passed `nginx -t`, was reloaded, and changed
      nothing (Arch's nginx.conf includes no conf.d). The preview now says so, from the include
      lines of `nginx -T`, and suggests the include to add.
  - `tests/e2e/e2e-manage.sh`: 47 checks. An account added with groups, sudo, shell and full
    name (locked until a password is set), its groups and shell changed and rolled back,
    deleted (home kept) and brought back with the same UID and byte-identical account files;
    root, a system account and a bad name refused; a group added, deleted and both rolled back.
    A tmpfs fstab entry added and mounted, unmounted, mounted, removed and rolled back; an entry
    with a UUID that doesn't exist refused with findmnt's reason and its mount point removed
    again. A package searched, previewed with apt's dry run, installed from apt's cache (the
    container has no network) and rolled back. ufw rules added and kept, deleted without keeping
    (rolled back), deleted and kept, a rule from a network, a duplicate and a bad port refused.
    It now runs on every family, each booted with systemd: Debian 12, Ubuntu 22.04 (with ufw:
    47), Fedora 41, AlmaLinux 9.9 and Arch (38 each; the admin group is wheel there, the
    package checks ask rpm or pacman, and the firewall rules run where ufw is active,
    firewall_matrix.py covering the other firewalls). It found dnf 4's install preview counting
    its table's column header as a package ("installs 2 package(s): Package bc" on AlmaLinux 9):
    the preview now reads only the rows under the transaction's headings, on dnf 4 and dnf5.
  - `tests/e2e/e2e-rpm.sh`: dnf through ctrlpanel on AlmaLinux 9.9 (dnf 4, 20 checks) and
    Fedora 41 (dnf5, 22): search, the install preview from dnf's dry run, install and remove with
    their rollbacks, versionlock holds read back by the report, refresh, a pending security update
    (expat put back to the release's version) flagged in the report and by
    `upd-pending-security`, that check's fix, and the automatic-updates fix with its rollback.
    It found that dnf5 broke four things: it refuses `--` after install and remove (every install
    and removal failed on Fedora 41 on), prints search results tab-separated (search found
    nothing), adds a header row and a type column to `updateinfo` (the header was counted as an
    advisory, and the package column misread), and prints versionlock as `Package name:` blocks
    (holds weren't recognised). All four are fixed, dnf 4 still passes, and the automatic-updates
    fix now works on dnf5 too (dnf5-plugin-automatic, a drop-in that applies security updates,
    dnf5-automatic.timer) where it used to stop with instructions.
  - `tests/e2e/e2e-rhel-checks.sh`: the RHEL family's own tools on AlmaLinux 9.9 (26 checks) and
    Fedora 41 (30, from a minimal image without update-crypto-policies): the crypto policy check
    and fix (LEGACY to DEFAULT, OpenSSH's back end following, rollback; on Fedora also read from
    the state file and fixed by installing the tool first), auditd not applicable in a container,
    and grubby on two synthetic boot entries: removing `console=tty0` keeps `console=ttyS0`, a new
    `crashkernel=` value replaces the old one, a new console goes last, every rollback byte for
    byte, an out-of-order rollback keeping the later change (and the consoles in order), a removed
    kernel's entry not brought back, the default entry and its rollback, and a menu timeout change
    failing cleanly. It found that grubby's `--args=k=v` drops every `k` first: rolling back the
    removal of `console=tty0` also deleted `console=ttyS0,115200`, adding a console dropped the
    others, and a rollback put a removed parameter at the end of the line (the last `console=` is
    the one /dev/console uses). Fixed as above. Fedora's minimal image also has no
    update-crypto-policies: the check now reads the state file, and the fix installs the tool.
  - `ui_click_test.py` in booted Fedora 41 and AlmaLinux 9.9 containers: 653 actions on AlmaLinux,
    each with a visible reaction; on Fedora the misses were the test's own (on views without a
    toolbar it took the sidebar's app mark, ○ on Fedora's rpm row, for a toggle and clicked the
    sidebar's border) and one click on the Dashboard's `l` while six runs shared the CPU; with
    the test fixed, those sections passed again on their own (323 actions).
  - `tests/e2e/e2e-arch.sh`: Arch booted with systemd 262 (81 checks; it needs a cgroup2
    hierarchy, which a container on a cgroup v1 host mounts itself, see tests/e2e/README.md): the
    Startup paths (rc.local through the rc-local.service written for systemd 260 and later, which
    also ran /etc/rc.local at a real boot of the container), the hardening fixes checked with the
    system's tools, the umask fix and root logins checked through real SSH logins (Arch's `su -`
    doesn't go through pam_umask), and pacman with the Arch Linux Archive and the security
    tracker: an older curl (AVG-2895) flagged by arch-audit, listed by checkupdates, and gone after
    a full upgrade. It found three things:
    - Every SSH check was an error on an Arch system whose sshd had never started: Arch makes the
      host keys at sshd's first start, and `sshd -T` stops without them. The audit now reads
      `sshd -G` (sshd(8): "Parse and print configuration file"), whose output matched `sshd -T`
      line for line on OpenSSH 10.6p2, and the files where an older OpenSSH has no `-G`.
    - checkupdates stops without fakeroot, which pacman-contrib only suggests ("fakeroot: for
      checkupdates"): Packages said so only as checkupdates' own error. It now names the fix,
      and Recommended offers fakeroot.
    - `pkg hold` and the Installed tab's `h` didn't hold anything on Arch, though the man page
      said IgnorePkg: they now edit IgnorePkg (repeated IgnorePkg lines add up, as
      `pacman-conf IgnorePkg` shows), and the holds are read back from pacman-conf.
  - `tests/e2e/e2e-repos.sh`: the repository catalog on Debian 12 (27 checks) and 13 (31), Ubuntu
    22.04 (25) and 24.04 (25), Arch (11), Fedora 41 (11) and AlmaLinux 9.9 (26), each read back by the package manager
    itself (`apt-get update` and `apt-cache policy`, `dnf makecache` and `repolist`,
    `pacman-conf`): components, pockets and source packages on and off, multiverse on Ubuntu
    22.04's per-component lines, CRB, updates-testing, multilib, the testing pair and kde-unstable
    above them, and EPEL (CRB first, then epel-release), every rollback byte for byte. Third-party
    repositories were added with keys downloaded and checked against the published fingerprints,
    and the package manager then verified them: apt checked the signed InRelease of Microsoft's,
    PGDG's, Chrome's and HashiCorp's repositories; dnf checked Microsoft's signed repomd, and a
    package from HashiCorp, ELRepo and RPM Fusion verified against only the key ctrlpanel wrote
    (`rpmkeys -K` with a database of its own: `digests signatures OK`, and `NOT OK` with no key).
    With another vendor's key in place of Microsoft's, apt reported the bad signature (while
    exiting 0, so the test reads its output). The other way round, Ubuntu's mirrors sometimes
    served an index of another size than their signed InRelease said ("File has unexpected
    size"), failing `apt-get update` with nothing of ctrlpanel's at fault: the test reads apt's
    errors for what each step proves (no signature error, the pocket or the Sources indexes there)
    and prints them when it fails.
  - The repository catalog again after adding 21 vendors (2026-12-10), with `e2e-repos.sh` in
    containers of Debian 12 (205 checks) and 13 (212), Ubuntu 22.04 (207), 24.04 (207) and 26.04
    (190), Fedora 41 (86) and 44 (118), AlmaLinux 8 (215), 9 (211) and 10 (200), Rocky 8 (215),
    CentOS Stream 9 (176) and Arch (11): every third-party repository offered on each release was
    added, read by apt (its signed Release, then listed by `apt-cache policy`) or by dnf (every
    section, and its smallest package verified by `rpmkeys -K` against only the key ctrlpanel
    wrote), its key refreshed, removed, and the removal and the addition rolled back, the files
    byte for byte as before. `repo_urls.py` fetched the 334 URLs (keys, Release files, repomd,
    metalinks, mirror lists) the catalog would use on every release and CPU it offers: 1959 checks.
    The runs found: Debian 13's sqv refused the armored copy of a binary vendor key (Zabbix,
    deb.sury.org, Tailscale) because its base64 had no padding; MySQL's apt repository has no
    arm64 build, PGDG has none for Fedora 43 or aarch64, ELRepo none for el8 aarch64; AlmaLinux
    10's `epel-release` can be its own x86-64-v2 rebuild at epel.repo.almalinux.org, which the
    catalog didn't recognise as EPEL; the ondrej/php PPA's 26.04 suite is signed but empty. All
    fixed. On AlmaLinux 8 and Rocky 8, PostgreSQL's repository turned the postgresql module off
    and dnf then offered postgresql18-server; removing it reset the module. `repos_ui.py` (9
    checks) drove Packages › Catalog: the key's expiry in the row and in `i`, `K` refreshing a
    stale key, `t` removing the entry.
  - The second pass of checks (2026-12-11, 18 checks from a gap analysis against CIS, the DISA
    STIGs, KSPP and intrusion reports) with `e2e-persist.sh`, which plants an inert stand-in for
    each and puts it back: 45 checks each on Ubuntu 22.04, 24.04 and 26.04 and Debian 12 and 13,
    42 each on AlmaLinux 8, 9 and 10, Fedora 44 and Arch (no shadow group), and 52 on a Fedora 44
    VM with SELinux enforcing (io_uring fixed and rolled back; the audit lock fixed, locked after
    a reboot, rolled back, unlocked after the next), with no SELinux denials. The audit in 13
    stock images found nothing beyond the expected. The sweep caught three bugs before they
    shipped: rpm refused the file-owner query (`%{NAME}` inside a file iterator; `%{=NAME}`
    repeats it), which left a few single-file packages in the map and made every other file look
    unowned, so a map that doesn't know `ls` now counts as no answer; Arch's stock
    system-services stack uses pam_permit on purpose, so only login stacks are judged; and a
    hidden directory merely mentioned in a command (`rm -f /var/lib/rpm/.rebuilddb`) counted
    against it, so only where the program that runs lives is judged now. On the VM, augenrules
    refuses to rebuild locked audit rules, so the check reads rules.d, what the next boot loads.
  - The repository key check (`upd-repo-keys`, 2026-12-10) with `e2e-checks.sh` in containers of
    Debian 12 and Ubuntu 22.04 (19 checks each), Fedora 41 and AlmaLinux 9.9 (18) and Arch (15):
    it passed as shipped, failed on a repository whose only key had expired (a test key made with
    GnuPG's clock set to 2020), warned on an apt entry without Signed-By, on a key in trusted.gpg.d
    that no package installed and on a dnf key over plain HTTP, and passed again once they were
    gone. As shipped it also passed on Debian 13, Ubuntu 24.04 and 26.04, Fedora 44, AlmaLinux 8
    and 10, Rocky 8 and CentOS Stream 9; with Kubernetes' repository added it warned that the
    key expires on 2026-12-29.
  - `upd-repo-keys` again (2026-12-10) after it learned subkeys: a key that only certifies,
    whose one signing subkey expired in 2020, fails the check on Debian 12, Ubuntu 22.04,
    Fedora 41 and AlmaLinux 9.9 (gpgv reports that subkey's signatures as EXPKEYSIG, which apt
    refuses, though the primary key is valid); `e2e-checks.sh` passed 20, 20, 19, 19 and 15 (Arch)
    checks in the booted containers and 18 each in plain Debian 13 and Ubuntu 24.04 containers,
    where Kubernetes' repository added through the catalog got a finding naming
    `ctrlpanel pkg repo refresh kubernetes`.
  - The `upd-repo-keys` fix (2026-12-10), with `e2e-repos.sh` in containers of Debian 12 (219
    checks) and 13 (226) and Ubuntu 22.04 (221), 24.04 (221) and 26.04 (204): Docker's key put in
    trusted.gpg.d by hand and Tailscale's in /etc/apt/trusted.gpg, with entries naming no key, were
    moved to /etc/apt/keyrings and named with Signed-By; apt then verified each repository with
    that keyring alone and the check passed; every rollback was byte for byte. On apt 3 (Debian 13,
    Ubuntu 26.04), which no longer reads /etc/apt/trusted.gpg, Tailscale's repository failed, the
    check failed, and the fix found the signer in the index apt had refused (lists/partial) and
    repaired it. The runs found that Tailscale's entry (`.../stable/debian trixie main`) had been
    taken for Debian's own archive by its shape, so turning a component on would have edited it;
    entries are now judged by their keyring and the Origin apt recorded. They also found Ubuntu's
    keyserver serving the same PPA key laid out differently between two requests: a refresh now
    compares the keys, not the files. `repos_ui.py` (9 checks) drove the Catalog with an expired
    stored key.
  - The keys rpm trusts (2026-12-10), with `e2e-repos.sh` on Fedora 44 (rpm 6.0, 127 checks) and
    41 (rpm 4.20, 95), AlmaLinux 8 (rpm 4.14, 224), 9 (220) and 10 (rpm 4.19, 209), Rocky 8 (224)
    and CentOS Stream 9 (185): every release passed as shipped (AlmaLinux 8 has two keys imported,
    created in 2021 and 2023, and its key files name both). Removing
    Grafana's repository through the catalog took the key rpm had imported for it out of rpm's
    trust, and the rollback imported it again; with only its repository file deleted, the check
    warned and the fix took the key out, its rollback importing it again. rpm 6 deprecates erasing
    gpg-pubkey packages (`rpmkeys --delete` instead); rpm 4.19 has `--delete` but takes a package
    name, so `rpm -e` is used up to rpm 5.
  - `tests/e2e/firewall_matrix.py`: 63 checks over seven firewalls, each in a container of its
    own with NET_ADMIN (nothing installed, Debian's nftables default, a hand-written nftables
    ruleset, Arch's nftables.conf, iptables with INPUT DROP, ufw, and firewalld running on
    Fedora 41 without systemd). The firewalld one adds a port, a deny with protocol any, a rule
    from a network, a change not kept, a delete and its rollback, and checks runtime and
    permanent each time and that `firewall-cmd --reload` keeps them. It found that rich rules
    always carried `family="ipv4"` (a deny didn't cover IPv6) and that protocol any wrote a tcp
    rule only (UDP stayed open); both are fixed. Rule sets: on ufw, `fw preset listening` with a
    web server on 8000 and a loopback-only listener (8000 and SSH allowed, the other not), `web
    only` (80 and 443 added; 8000 and a stray 9999 removed; SSH kept) and its rollback; on
    firewalld, the mail preset (SSH, already a service, not added again) and `mail only` (mdns and
    the stray ports go; ssh and dhcpv6-client stay) and its rollback.
  - `tests/e2e/e2e-autofs.sh`: 27 checks each on Debian 12 (autofs 5.1.8) and Fedora 41 (5.1.9):
    a new automount directory (its files 0644, the mount point in `automount -m`), a bind share
    and an NFS share verified through `automount -m`, a direct mount, the refusals (the same
    mount point or key again, a system directory, a key, location or options that would read as
    something else), removals with rollbacks that restore the files byte for byte, the warnings
    (an executable map, which `automount -m` then calls a program map; a map others can write; a
    mount point listed twice), and an unprivileged user. The kernel had no autofs, so `autofs
    start` failed there, and the rollback left the service disabled as before; the two checks of
    a share mounted on use were skipped. That failure found an engine bug: `systemctl enable
    --now` that enabled a unit and then failed to start it left the unit enabled after the
    rollback. A failed `enable`/`disable`/`mask --now` step now has its inverse run too, which
    fixes the same case in the security fixes that use it (auditd, firewalld, usbguard and
    others).
  - `tests/e2e/e2e-flatpak.sh`: 24 checks with Flatpak 1.16.1 on Fedora 41, against a tiny local
    repository the test builds (an app, and a runtime committed with ostree): an unsigned remote
    over the network refused, a local one added and listed, what it offers, an install (with its
    runtime), refusals for a second install, deleting the remote in use and removing the runtime
    the app needs, each rollback (the install, a removal, and a deleted remote, whose
    configuration comes back byte for byte), unused runtimes, update, and an unprivileged user
    who can list but not change.
  - `tests/e2e/e2e-net6.sh`: IPv6 through each tool, in booted Docker containers with veth
    pairs: NetworkManager 1.50.3 on Fedora 41 (14 checks) and 1.36.6 on Ubuntu 22.04 (14),
    netplan 0.107.1 in front of systemd-networkd (15) and systemd-networkd 249 (12) on Ubuntu
    22.04, classic ifupdown 0.8.41 (16) and ifupdown2 3.0.0 (16) on Debian 12. Static, off and
    automatic, each read back from the tool (nmcli's properties, the YAML and the `.network` file
    netplan renders, networkd's journal, `ifquery`, `ifup -a -s`); an IPv4 change leaves IPv6
    alone; a change not kept is rolled back; ifupdown comes up again with the off hook. The
    containers' kernel had IPv6 turned off, so the address checks on the link (10) were skipped
    and the changes that add an IPv6 address ran as dry runs (their diffs checked) everywhere
    but NetworkManager.
  - `tests/e2e/e2e-net.sh`: 47 checks in a copy of the container with netplan and
    NetworkManager installed (veth pairs in its own network namespace): who configures which
    interface; systemd-networkd set and kept, not kept (rolled back), edited, down and up;
    netplan set (the address replaced, one default route, the file stays 0600), the keep timer
    firing on its own after ctrlpanel was killed, an edit with a typo refused by `netplan
    generate`; NetworkManager set through nmcli (on Ubuntu it saves to netplan) and not kept;
    an interface added (a netplan file of its own) and removed. And 14 checks with classic
    ifupdown in another copy: a stanza changed with its other options kept, not kept, a bad
    method refused by `ifquery`, a stanza added in interfaces.d and removed (with `ifdown` first),
    and Proxmox VE's pending `interfaces.new` refusing a change.
  - `tests/e2e/e2e-hooks.sh`: 70 checks of the less common places. A hand-wired `.wants` link is
    removed and restored as the same link (`systemctl show -p Wants` agrees); an enabled template
    instance is listed and switched; a SysV script goes through update-rc.d (S links become K
    links) and back; a transient unit is stopped, one-way. Generators are checked by
    daemon-reload not running them; profile.d by a login shell; /etc/ssh/sshrc and the motd
    scripts by real SSH logins (pam_motd's /run/motd.dynamic); ld.so.preload by ldd; ifupdown
    hooks by `run-parts --test`; udev rules, NetworkManager and cloud-init scripts by name and
    mode. A CRLF cron.d file without a final newline is edited and rolled back byte for byte.
    The same suite ran on Debian 12, Ubuntu 22.04 (74 checks each), Fedora 41 (68), AlmaLinux
    9.9 (68) and Arch (63): SysV scripts through chkconfig and `/etc/rc.d/init.d` on Fedora and
    RHEL (which found that ctrlpanel only knew Debian's `/etc/init.d` as a script's source), and
    listed as not run on Arch's systemd 262; motd scripts only on Debian, where pam_motd runs
    them; network hooks listed as run by nothing where no ifup, NetworkManager or
    networkd-dispatcher is installed.
- Ubuntu 26.10 with real systemd 261 (no SysV or rc-local generators):
  - `tests/e2e/e2e-guests.sh`: 100 checks with real Docker 29, Podman 5.8, LXC 7, libvirt 12's LXC
    driver, at, anacron and grub-common. Restart policies are judged by restarting docker.service
    and podman-restart.service (what runs at boot): a container set to start comes back, one
    switched off or stopped by hand stays down, one that never ran is refused. Podman's own
    `--filter should-start-on-boot=true` agrees. Quadlets are judged by the generator's boot
    links after daemon-reload, LXC by `lxc-autostart -L` (boot groups, order), libvirt by
    `virsh dominfo`. A held at job doesn't run past its time and runs once restored; an
    anacron line switched off is unknown to anacron. The GRUB default entry is written with
    grub-editenv (a failing grub-editenv is reported, where grub-set-default exits 0), a pending
    grub-reboot is left alone, and GRUB_DEFAULT mode runs the menu generator. SysV scripts are
    listed as not run, and rc.local runs through the replacement unit.
  - `tests/e2e/ui_click_test.py`: every section, every tab, every toolbar toggle and every key
    in the hint bar, by mouse and by keyboard, each of which must show a reaction (a dialog, a
    status message or any change on screen). It runs the panel with `--dry-run`, a no-op
    `$EDITOR`, and answers every dialog with Esc, so it changes nothing; it needs only pyte, no
    containers: `python3 tests/e2e/ui_click_test.py target/release/ctrlpanel [SECTIONS]`.
  - `tests/e2e/tui_test.py`: 83 checks of the full-screen panel through a pseudo-terminal and the
    pyte terminal emulator: enable a unit from Startup and confirm, roll back from Security (`u`)
    and from the history list (`z`, Enter), cancel a preview, stop ssh.socket and roll back from
    the keep dialog, start a Docker container at boot from VMs & containers, edit an LXC order and
    a default boot entry up to the preview, enable the firewall from Security and see it on
    Network › Firewall without a refresh (and again after the rollback), an ifupdown interface
    changed through Network › Interfaces' form, kept, a bad value refused in the form, the
    details, the change rolled back from Security, an account added from the Users form and
    rolled back, Storage › fstab, Kernel's Could load and
    Preload views, an app section found at start (a oneshot unit with its own /etc directory):
    edit its file in a scripted editor, apply, a change that stops it undone, a new file, both
    rolled back from Security, then help, the 60x17 minimum and quitting. Each step is checked on
    screen and on the system.
  - `tests/e2e/e2e-startup.sh` again: 113 checks (the systemd 255 rc.local part doesn't apply).
- `tests/e2e/term_gone.py`, 4 checks: a panel started with SIGHUP ignored ends when its terminal
  goes away, and so does a loop left in the shell of its terminal panel.
- `tests/e2e/e2e-interrupt.py`, 28 checks on Ubuntu 24.04 and 26.10 and AlmaLinux 9 and 10: a
  change killed with SIGKILL during a slow `systemctl stop` is listed as interrupted, the panel
  warns at start, and the rollback undoes the finished step and names the cut-off one. Ctrl-C to
  the process group stops the change and rolls it back. Closing the panel's terminal while it
  applies a change lets the change finish and be recorded, then the panel exits instead of
  spinning. A second change waits 15 seconds for the first, then refuses. SIGTERM restores the
  terminal. Output into a closed pipe ends with SIGPIPE, not a panic.
- `tests/e2e/cli_matrix.py`: 231 cases, every command-line form with valid, invalid, missing,
  oversized and hostile arguments (escape sequences, `-` prefixes, 5,000-character ids), run as
  root and as an unprivileged user in seven systems: Ubuntu 24.04 and 26.10, AlmaLinux 9 and 10,
  and Debian 12, Debian 13 and Fedora 45 without systemd. No panics, no hangs, the documented exit
  status, JSON that parses, a reason for every refusal, and nothing recorded in the history.
- `tests/e2e/tui_fuzz.py`: the full-screen panel under random keys, mouse reports (SGR and
  X10), broken and truncated escape sequences, invalid UTF-8, pastes, Ctrl and Alt combinations
  and resize storms down to 1x1, with TERM set to xterm-256color, xterm, linux, screen,
  tmux-256color and vt100, and LANG to C, POSIX, C.UTF-8 and en_US.UTF-8. As root it runs with
  `--dry-run`; as nobody without it. 180 sessions (about 100,000 inputs) in the same seven
  systems and on the build host: no panic, no exit, no spinning, and q still quits. It found two
  bugs, both fixed: a malformed report (`ESC [ <` followed by a byte that can't be in it) made
  crossterm hold back every later key, q included (patched, see below), and Ctrl-Q and Ctrl-Y
  acted as q and y. The interruption tests found a third: a hung-up terminal left the panel
  spinning.
- AlmaLinux 9.9 and 10.3: `tests/e2e/e2e-apps-rpm.sh`, 6 checks each. The images have no server
  software and the mirrors weren't reachable, so a unit running vi stands in: it is traced to
  vim-minimal with `rpm -qf`, /etc/virc comes from `rpm -qc`, a change to it shows through
  `rpm -V`, and an edit (no check command: the unit restarts) and its rollback work.
- AlmaLinux 9.9 with systemd 252: `tests/e2e/e2e-alma.sh`, 55 checks: units, rc.local through
  `/etc/rc.d/rc.local` and the generator, the default target, profile.d and sh.local, modules-load.d,
  and hardening fixes judged through PAM (`su -` for umask and core limits), login shells
  (TMOUT), findmnt (/dev/shm, including the fstab it created and removed again),
  `systemd-analyze cat-config` (journald) and /proc/sys. AlmaLinux 10.3 with systemd 257: the
  same suite, 50 checks (its image has no su, so the five PAM checks through `su -` are skipped).
- Without systemd (the Debian 12 and 13 and Fedora 45 container images, run with
  `systemd-nspawn --as-pid2`): beyond the matrix and the panel fuzz, the audit marks kernel,
  module and clock checks N/A (the container is found from `container=`, /run/host and PID 1's
  environment, since systemd-detect-virt isn't there), the dashboard says the platform is
  unknown rather than bare metal, and `startup target` says it can't tell instead of printing
  nothing. Services says systemd isn't running there, and a unit's popup reads its file and
  drop-ins from systemd's unit directories instead of showing systemctl's refusal.
- `tests/e2e/e2e-deploy.sh`: deployment, in all seven systems (58 to 65 checks each). install.sh
  installs, reinstalls, upgrades from 0.4.1 and downgrades to it, refuses a binary that doesn't
  match SHA256SUMS and a non-root system install, installs `--user` as nobody, under `--prefix`
  and into `DESTDIR`, removes what a later run no longer installs, survives being cut short,
  leaves a planted path in its file list alone, keeps the history on `--uninstall` and deletes it
  only on `--purge --yes`. The bash completion is loaded and asked for commands, units and check
  ids; on Ubuntu 24.04 with zsh 5.9 and fish 3.7 installed, so are theirs. The .deb (Ubuntu,
  Debian 12 and 13) and .rpm (AlmaLinux 9 and 10, Fedora 45) are installed, verified with
  `dpkg --verify` and `rpm -V`, used for a real change, removed with the history kept, and purged.
  Fedora 45's RPM 6.1 refuses the unsigned .rpm with `rpm -i` and dnf installs it; a copy signed
  with a throwaway key installs with plain `rpm -i` on all three RPM systems once the key is
  imported. Also checked: the PKGBUILD's steps, run the way makepkg does (on Ubuntu), the Ansible
  playbook against localhost, the sudoers example with sudo, and the auditd rules with auditctl.
- For 0.6.4 the suites of `sweep.py` ran on nine distributions, for 0.6.6 those that its changes
  touch, and for 0.7.1 those of the live list and of its closer look. The results, and how to run each suite:
  [tests/e2e/README.md](tests/e2e/README.md).

## Blind spots and limits

- Network › Connections, Traffic and `net connections` ask the kernel once a second and read no packets, unless
  they are told to [look closer](#looking-closer). Not in them until then: protocols and names, UDP that a program
  sends without connecting its socket, and the program of a connection that went out and was over before the next
  look. Never in them: ICMP, so no tunnel through ping. What else a list can lack, and why, is in
  [docs/OPTIONS.md](docs/OPTIONS.md#what-a-list-of-connections-may-lack).
- Every supported release has been exercised in containers booted with systemd (Debian 12 and 13,
  Ubuntu 22.04 to 26.04, AlmaLinux 8 to 10, Rocky 8, CentOS Stream 9 and 10, Fedora 41 and 44,
  Amazon Linux 2023, Arch) and the kernel features in QEMU (Ubuntu 24.04, Debian 12, Fedora 44,
  AlmaLinux 9),
  not on production servers or bare metal, and only on x86-64. Proxmox's own tools and CachyOS
  are untested.
- Deployment: the PKGBUILD hasn't been built with makepkg on Arch, the Vector example hasn't run,
  nothing ran on a Proxmox host, and no system as old as glibc 2.17 ran the binary (its symbol
  versions were checked instead). Signing used a throwaway key; publishing needs your own keys.
- SELinux labels are kept across rewrites (tested with the `security.selinux` attribute on ext4).
  The kernel suites ran with SELinux enforcing on Fedora 44 and AlmaLinux 9 in QEMU; in the
  containers the other suites ran without it.
- crossterm 0.29.0 is vendored with two small fixes (`vendor/crossterm-0.29.0`, every change
  marked "ctrlpanel patch"; the diff is `vendor/crossterm-0.29.0.ctrlpanel.patch`): one to its
  parser, and one that ends the panel when its terminal is gone (it read the end of the file for
  ever). Upstream's current code parses mouse reports the same way. Drop the patch when a release
  fixes both.
- A dropped SSH session can't turn the terminal's mouse reporting off: the panel is gone
  before it could. The terminal window then keeps reporting, and the shell of the next session
  in that window prints sequences like `0;34;12M`. The panel asks only for clicks and the wheel
  (xterm modes 1000 and 1006, not every motion as crossterm's default does), so that happens on
  a click or a scroll, not on every mouse movement. `reset`, or
  `printf '\e[?1000l\e[?1002l\e[?1003l\e[?1006l\e[?1015l'`, turns it off; so does a new window.
- Inside containers, kernel, module, audit and clock checks are N/A, so the host must be
  audited separately.
- Checks read effective configuration where a tool reports it (`sshd -T`, `systemd-sysctl`
  rules, `modprobe --showconfig`, `auditctl -l`). Match blocks in sshd_config are not evaluated
  (`sshd -T` without `-C` shows the global settings).
- The world-writable and setuid scan walks local disk filesystems with a budget of 500,000
  entries; on bigger systems it says that the results are partial.
- PAM: password history (pam_pwhistory) and `nullok` are reported, not changed, because they
  live in the distribution's generated stack files; lockout is turned on only through
  pam-auth-update or authselect, so a hand-edited stack gets guidance instead.
- Per-disk tuning rules name the disk as the kernel does (sda, nvme0n1), and those names can
  change between boots when disks are added or removed.
- The SSH access list (`ssh-access-list`) and passwordless sudo (`sudo-auth-required`) are
  reported only: an automatic fix could lock people or automation out.
- Apps: discovery, package data (dpkg, rpm, pacman) and edits ran for real with nginx, HAProxy,
  sshd and a local unit on every distribution (`e2e-apps.sh`), and Activity against real servers on
  Ubuntu 24.04, Debian 12 and AlmaLinux 9. Of the 23 check commands in the profiles, `nginx -t`,
  `haproxy -c`, `sshd -t`, `httpd -t` and PHP-FPM's `-t` ran through Apps; the others come from
  each program's manual (Docker's `--validate`, Caddy's `validate`,
  Fail2Ban's `-t` and Vector's `validate --no-environment` were checked against their current
  documentation). Apache's `a2ensite`/`a2dissite` toggles are unit-tested, not run. The editor
  runs as the sudo user when there is one; under `su -` or a root login it runs as root.
- Loader and module checks: the module inventory was run against a real Ubuntu 24.04 module tree
  (linux-modules-6.8.0-151, depmod run on it) with planted problems, and loading, unloading and
  blocking modules on real kernels in QEMU (`e2e-modules.sh`); the hidden-module and taint logic is
  unit-tested. The cross-view of `/proc` was checked to agree on clean systems; it
  wasn't tested against a real process-hiding library (that would mean running one).
- The GRUB password, the /tmp mount, mandatory access control and extra UID 0 accounts are
  audit-only, with guidance. They need judgment, or a reboot.
- Package upgrades and clean-ups are one-way. ufw applies `/etc/ufw/sysctl.conf` when enabled
  and doesn't revert it when disabled (the preview says so).
- The firewall fix covers ufw and firewalld. A ruleset of your own in nftables or iptables isn't
  rewritten: rules can be added to it, and of its rules only those ctrlpanel added can be changed or
  deleted.
- Accounts, fstab, packages and firewall rules ran for real on every distribution
  (`e2e-manage.sh`), dnf 4 and dnf5 in `e2e-rpm.sh` too, pacman in `e2e-arch.sh` and firewalld in
  `firewall_matrix.py`. An account's password is never typed into a form: `p` in Users hands the
  terminal to `passwd`. A package rollback reinstalls the current version
  from the repositories, not necessarily the one removed, and leaves what it pulled in until
  autoremove. The rule form takes a port, a source and an interface. ufw rules with application
  profiles or routing (`route`) are listed and can be deleted, or changed on the command line as
  ufw writes them (`fw edit N as RULE`).
- Network interfaces: netplan in front of systemd-networkd, systemd-networkd on its own and
  NetworkManager (its netplan storage on Ubuntu) ran for real on Ubuntu 24.04, and classic
  ifupdown too, with veth pairs; `netplan apply` needs udev, which containers don't run, so the
  test answers `udevadm control` and `trigger` with a shim. ifupdown2 3.0.0 ran in a Debian 12
  container for `e2e-net6.sh` (its `ifup -a -s` check, `ifreload -a`, a stanza without a family,
  IPv4 and IPv6 in one stanza), not on a Proxmox host; `tests/e2e/e2e-net.sh` there covers the
  rest. NetworkManager keyfiles ran on Fedora 41 (NetworkManager 1.50) for the IPv6 suite only;
  versions before 1.40 (no `nmcli --offline` check) weren't run. systemd 249 (Ubuntu 22.04) names
  networkctl's setup state `SetupState`, which is read too. The
  form sets IPv4, IPv6 and static routes, and `b` makes a bridge or a bond; VLANs, Wi-Fi and a
  bridge's or a bond's other options are edited in the file (`e`). IPv6
  was checked in containers whose kernel had IPv6 turned off (`ipv6.disable=1`): what each tool
  reads back (nmcli's properties on NetworkManager 1.36 and 1.50, netplan 0.107's rendered
  `.network` file, systemd-networkd 249, ifupdown 0.8.41 and ifupdown2 3.0.0, `ifquery`,
  `ifup -a -s`), with the changes that add an address as dry runs there, since networkd and
  ifupdown fail a link they can't give an IPv6 address; `tests/e2e/e2e-net6.sh` also checks
  the addresses on the link where the kernel has IPv6. DHCPv6 on ifupdown needs an `inet6 dhcp`
  stanza (`e`); automatic there is router advertisements only. A
  change undone by its keep timer after the session dropped is listed as "not confirmed: its safety
  timer undid it"; rolling it back finishes the job. netplan rewrites a
  file it changes in its own layout, so comments in it are lost (the preview says so).
- Startup: users outside /etc/passwd (LDAP, SSSD) aren't listed. Per-user units, rootless
  Podman, user quadlets and libvirt session guests are shown or left out, not changed. Users'
  own shell files (~/.bashrc, ~/.profile) and X session scripts aren't listed.
  update-grub, `proxmox-boot-tool`, bootctl, qm, pct and Incus haven't run under ctrlpanel (the
  containers have no boot loader or Proxmox), so those changes are implemented from their
  documentation and unit-tested only; GRUB's grub-editenv, grubby, Docker, Podman, quadlets, LXC,
  libvirt's LXC driver, at and anacron ran for real. libvirt's QEMU driver is read the same way
  as its LXC driver but wasn't exercised. Limine and the kernel command line of systemd-boot
  outside Proxmox are shown only. Inside a container the "running" kernel command line is the
  host's.

## Layout

```text
src/main.rs            CLI and entry point
src/app.rs             TUI shell: layout, dialogs, background apply/rollback, keep-or-revert
src/ui.rs              theme, filterable tables, text panes
src/views/*.rs         one file per section
src/engine.rs          plans, preview/diff, apply with backups, rollback, audit log, the lock and
                       the signal handling while a change runs
src/security/          catalog.rs (the checks), mod.rs (kinds, context, fixes), checks.rs, pro.rs, baseline.rs,
                       extra.rs and persist.rs (custom checks), sudoers.rs and admins.rs (who can become
                       root), pamstack.rs, script.rs (what a shell script runs), learn.rs (what to read
                       about a check), tests.rs
src/cleanup.rs         clean-up estimates and plans
src/sys/*.rs           collectors: proc, systemd, net, storage, users, kernel, packages;
                       apps.rs (discovered apps, their configuration and edit plans), preload.rs
                       (loader hijacks, direct system calls), modules.rs (what could load)
src/sys/conns.rs, who.rs, sockdiag.rs, connfilter.rs, closer.rs, ctrack.rs, connhook.rs   the live list of connections:
                       its table and threads, whose a socket is, the kernel's socket tables, the words that filter,
                       the closer look, translated addresses, and the eBPF program that notes who makes a socket
src/sys/pktsock.rs, capworker.rs, caprights.rs, capwire.rs, caplook.rs, netcap.rs, pcapfile.rs   packets: the
                       socket, the process without rights that reads them and what it may still do, what it says,
                       Capture's side of it, and capture files
src/sys/decode.rs, proto.rs, hello.rs, quic.rs, flow.rs   what a packet is, the 21 protocols, the names in TLS
                       and QUIC, and packets added up into connections
src/editor.rs          the sudoedit-style editor hand-off; textedit.rs the panel's own editor, term.rs the
                       F12 terminal
src/investigate.rs     the `investigate` and `guide` commands; sys/forensics/ the time line, one file in
                       depth, the shell histories, the indicators and the evidence archive
src/settings_cmd.rs    the `settings` command; sys/sysset.rs the settings themselves
src/connections_cmd.rs, capture_cmd.rs   the `net connections` and `net capture` commands
src/report.rs, report/ the Markdown reports, one process among them; md.rs draws them in the panel
src/guide.rs, refs.rs  the Help box's text (docs/GUIDE.md), and the references that open
src/sysprofile.rs      system profiles
src/glyphs.rs, logo.rs, meters.rs, progress.rs   symbols, the mark, the header's meters, long jobs
src/sys/startup/       units.rs, items.rs, hooks.rs (generators, anacron, at, login and network
                       hooks), guests.rs (VMs and containers), boot.rs (loader, parameters, entries):
                       collectors and plan builders; nothing in sys/ changes the system by itself
src/distro.rs, fsys.rs, util.rs
src/fuzz_tests.rs      randomized parser, reader and plan tests
src/doc_tests.rs       the man page, completions, OPTIONS.md and the READMEs against the program
tests/e2e/             systemd-nspawn harness: agent, e2e scripts, fixtures, the TUI test, the CLI
                       matrix, the interruption tests, the panel fuzzer, the deployment tests,
                       screen capture
assets/                the logo: logo.svg (the mark), wordmark.svg (mark and name; light and dark
                       pages), logo-64.png to logo-512.png; docs/make_logo.py writes them, and
                       src/logo.rs draws the same mark in the About box with half-block characters,
                       and a three-row version of it (its sliders and knobs) at the header's left
docs/                  DEPLOY.md (with deployment.svg and its generator), GUIDE.md (the Help box's text),
                       OPTIONS.md, UI-STANDARD.md, make_logo.py
packaging/             install.sh, release.sh, the man page, completions, deb/, rpm/, arch/,
                       ansible/, examples/ (sudoers, auditd, Vector, cloud-init), the SBOM and
                       license scripts, the source tarball script
vendor/                crossterm 0.29.0 with the input parser fix, and the patch itself
dist/                  the release: binary (glibc 2.17 or newer), .deb, .rpm, source tarball,
                       SBOM, third-party licenses, SHA256SUMS
.cargo/config.toml     asks the linker for a GNU build id (zig's linker leaves it out)
LICENSE                MIT
```

## References

- ComplianceAsCode content, controls and rules: https://github.com/ComplianceAsCode/content
- sysctl.d(5): https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html
- sshd_config(5) (first obtained value wins, Include): https://man.openbsd.org/sshd_config
- Kernel Self Protection Project, recommended settings: https://kspp.github.io/Recommended_Settings
- systemd-analyze security: https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html
- logger(1), `--journald`: https://man7.org/linux/man-pages/man1/logger.1.html
- CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks ; DISA STIGs: https://public.cyber.mil/stigs/
- systemctl(1) (enable, disable, mask, `--global`, set-default): https://www.freedesktop.org/software/systemd/man/latest/systemctl.html
- Desktop Application Autostart Specification (Hidden, user beats system): https://specifications.freedesktop.org/autostart/latest/
- modules-load.d(5) (/etc overrides, /dev/null masks, comments): https://www.freedesktop.org/software/systemd/man/latest/modules-load.d.html
- systemd-rc-local-generator(8): https://man7.org/linux/man-pages/man8/systemd-rc-local-generator.8.html ; its removal in systemd 260, quoted from the release notes: https://www.theregister.com/2026/03/18/systemd_260/
- Boot loader interface (`LoaderInfo`, vendor UUID 4a67b082-0a4c-41cf-b6c7-440b29bb8c4f): https://systemd.io/BOOT_LOADER_INTERFACE/ ; efivarfs attribute prefix: https://docs.kernel.org/filesystems/efivarfs.html
- Proxmox VE host boot loader (GRUB vs systemd-boot, /etc/kernel/cmdline, proxmox-boot-tool refresh): https://pve.proxmox.com/wiki/Host_Bootloader
- RHEL 9 kernel command line with grubby: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_monitoring_and_updating_the_kernel/configuring-kernel-command-line-parameters_managing-monitoring-and-updating-the-kernel
- Debian cron(8) (/etc/cron.d naming, ownership): https://manpages.debian.org/cron
- MITRE ATT&CK v20.1, Persistence: https://attack.mitre.org/tactics/TA0003/ ; Container Service: https://attack.mitre.org/techniques/T1543/005/ ; Dynamic Linker Hijacking: https://attack.mitre.org/techniques/T1574/006/
- systemd.generator(7) (directories, /dev/null and empty-file masks, skipped non-executables): https://www.freedesktop.org/software/systemd/man/latest/systemd.generator.html
- udev(7) (rules files, RUN, PROGRAM): https://www.freedesktop.org/software/systemd/man/latest/udev.html
- bootctl(1) (`list --json`, `set-default`): https://www.freedesktop.org/software/systemd/man/latest/bootctl.html
- sshd(8), SSHRC (~/.ssh/rc, /etc/ssh/sshrc): https://man.openbsd.org/sshd
- ld.so(8) (/etc/ld.so.preload): https://man7.org/linux/man-pages/man8/ld.so.8.html
- NetworkManager-dispatcher(8): https://networkmanager.dev/docs/api/latest/NetworkManager-dispatcher.html
- anacrontab(5) (period names, job lines): https://manpages.debian.org/anacrontab.5 ; at(1) and atd(8): https://manpages.debian.org/at.1 , https://manpages.debian.org/atd.8
- run-parts(8) (default and `--lsbsysinit` names; the `--lsbsysinit` rules were also checked by running it): https://manpages.debian.org/run-parts ; pam_motd: https://manpages.debian.org/pam_motd
- podman-systemd.unit(5) (search path, [Install], ServiceName=, drop-ins, templates): https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html ; podman-update(1) and `--restart`: https://docs.podman.io/en/latest/markdown/podman-update.1.html
- Podman's ShouldStartOnBoot (v5.8.6): https://github.com/containers/podman/blob/v5.8.6/libpod/container_api.go
- Docker restart policies: https://docs.docker.com/engine/containers/start-containers-automatically/ ; moby's daemon restore (`ShouldRestart() && HasBeenStartedBefore`): https://github.com/moby/moby/blob/8b0c45e42959ea5322cfb33bfb97a40ed64d4a07/daemon/daemon.go#L581
- lxc-autostart(1) (BOOTGROUPS, NULL group, order): https://linuxcontainers.org/lxc/manpages/man1/lxc-autostart.1.html ; lxc.container.conf(5) (`lxc.start.auto`, `lxc.start.order` lower first, `lxc.group`): https://linuxcontainers.org/lxc/manpages/man5/lxc.container.conf.5.html
- virsh(1) (`autostart`, `--disable`): https://www.libvirt.org/manpages/virsh.html
- qm(1) and pct(1) (`--onboot`, `--startup`, `--delete`): https://pve.proxmox.com/pve-docs/qm.1.html , https://pve.proxmox.com/pve-docs/pct.1.html ; HA guests skip start on boot and boot order: https://pve.proxmox.com/pipermail/pve-devel/2017-February/025350.html
- Incus instance options (`boot.autostart`, `boot.autostart.priority`): https://linuxcontainers.org/incus/docs/main/reference/instance_options/
- GRUB environment block (saved_entry): https://www.gnu.org/software/grub/manual/grub/html_node/Environment-block.html
- linux-pam pam_umask (UMASK from login.defs; v1.5.1 as in RHEL 9): https://github.com/linux-pam/linux-pam/blob/v1.5.1/modules/pam_umask/pam_umask.c
- Repository catalog: Debian archive areas https://www.debian.org/doc/debian-policy/ch-archive.html#archive-areas and https://wiki.debian.org/SourcesList ; sources.list(5) https://manpages.debian.org/trixie/apt/sources.list.5.en.html ; Ubuntu's archive https://documentation.ubuntu.com/project/how-ubuntu-is-made/concepts/package-archive/ ; Fedora https://docs.fedoraproject.org/en-US/quick-docs/fedora-repositories/ and its third-party set https://docs.fedoraproject.org/en-US/workstation-working-group/third-party-repos/ ; AlmaLinux https://wiki.almalinux.org/repos/AlmaLinux.html ; Rocky https://docs.rockylinux.org/10/teams/rel_eng/repo/ ; Arch https://wiki.archlinux.org/title/Official_repositories ; dnf5 config-manager (overrides) https://dnf5.readthedocs.io/en/latest/dnf5_plugins/config-manager.8.html ; each third-party fingerprint's source is cited at its entry in src/sys/repocat.rs
- OpenPGP fingerprints and packet format (v4 and v6, and the sample keys the tests use): RFC 9580 https://www.rfc-editor.org/rfc/rfc9580.html

## About

AIP Linux Control Panel (ctrlpanel). Copyright (c) 2026 TRUValue Information Security, MIT
License (see [LICENSE](LICENSE)). Website: https://truv.is ; contact: truvis.thornton@truv.is ;
GitHub: https://github.com/Truvis/AIP-LinuxControlPanel . The panel's Settings › About (`A`, or a
click on the mark at the top left), `ctrlpanel --help` and `man ctrlpanel` carry the same.
