# Coverage of common administration tasks

How much of an administrator's everyday work the panel covers, measured against a published
list: the study points of Red Hat's RHCSA exam, EX200, which Red Hat bases on RHEL 10
([objectives](https://www.redhat.com/en/services/training/ex200-red-hat-certified-system-administrator-rhcsa-exam?section=objectives)).
The objectives are paraphrased here; the page has Red Hat's wording. Every change listed is
previewed and can be rolled back unless it says one-way.

Status: **panel** (a screen and keys), **cli** (`ctrlpanel ...`), **terminal** (the F12
terminal: a shell inside the panel, for work that is typing by nature), **open** (not yet).

## Essential tools

| Objective | Where | Status |
|---|---|---|
| Shell syntax, redirection, grep and regular expressions, shell scripts | the F12 terminal | terminal |
| Remote access with SSH; logging in, switching users | the F12 terminal; Users shows logins, failed logins, SSH keys | terminal, panel |
| Archives (tar, gzip, bzip2) | the F12 terminal | terminal |
| Create, edit, copy, move and delete files and directories; links | the panel's editor (`e` on any configuration file); the rest in the F12 terminal | panel (edit), terminal |
| Permissions (ugo/rwx) | Storage › Disk usage: mode and owner per entry, `p` permissions, `o` owner, `i` details (ACL, SELinux context, capabilities) | panel |
| System documentation (man, info, /usr/share/doc) | `?` in each section; references on every hardening check; the F12 terminal | panel, terminal |

## Software

| Objective | Where | Status |
|---|---|---|
| Repository access | Packages › Sources: each repository on or off, its file edited; Packages › Catalog and `pkg repos` / `pkg repo on\|off\|refresh`: the distribution's repositories by name (default or not, what each holds) and 28 third-party ones added and removed with fingerprint-pinned keys, their expiry shown and refreshed, and a release series chosen or changed for MariaDB, MySQL, PostgreSQL, Elastic and Kubernetes | panel, cli |
| Install and remove packages | Packages: `f` find, `i` install, `x` remove, `l` install a package file, `h` hold | panel, cli |
| Flatpak remotes and applications | Packages › Flatpak: add and delete remotes (Flathub filled in), browse what a remote offers, install, remove, update; `ctrlpanel flatpak` | panel, cli |
| Updates | Packages › Updates: `U` all, `S` security only; the Dashboard shows what is pending | panel, cli |

## Operating a running system

| Objective | Where | Status |
|---|---|---|
| Boot, reboot, shut down | Dashboard `b` (now or scheduled; logged-in users told), `ctrlpanel power` | panel, cli |
| Boot into a target; the default target | Startup › Boot: the default target, entries, kernel parameters, timeout | panel, cli |
| Interrupting the boot to get in | at the console, before any panel runs | out of scope |
| Find and stop CPU- or memory-heavy processes | Processes: sort by CPU or memory; the process popup's TERM, KILL | panel, cli |
| Process scheduling (nice, policy, I/O class, CPUs) | the process popup's priority form (`p`), `ctrlpanel proc set` | panel, cli |
| Tuning profiles | Tuning › Profiles: built-in tuned profiles and your own | panel, cli |
| Logs and the journal; keeping the journal across reboots | Logs: files, rules, sources, the journal explorer; the journald Storage check sets it persistent | panel |
| Start, stop and check network services | Services: start, stop, restart, status, logs; Network › Listening | panel, cli |
| Copy files between machines securely | the F12 terminal (scp, sftp, rsync over SSH) | terminal |

## Local storage and file systems

| Objective | Where | Status |
|---|---|---|
| GPT partitions: list, create, delete | Storage › Disks: `t` table, `n` partition, `d` delete (the old table saved for rollback); `ctrlpanel disk` | panel, cli |
| Physical volumes, volume groups, logical volumes: create and delete | Storage › Volumes and swap: `P`, `g`, `a`, `l`, `x`; `ctrlpanel pv`, `vg`, `lv` | panel, cli |
| Extend a logical volume | Volumes and swap `e`, `ctrlpanel lv grow` | panel, cli |
| Mount at boot by UUID or label | Storage › fstab `n` (UUID=, LABEL=), checked with findmnt --verify | panel, cli |
| Swap: add without disturbing the system | Volumes and swap `n` (a swap file), `ctrlpanel swap add` | panel, cli |
| Make VFAT, ext4 and XFS file systems; mount and unmount | Storage › Disks `f`, `m`, `u`; fstab `m` | panel, cli |
| Mount NFS | fstab `n` with host:/export and type nfs | panel, cli |
| autofs | Storage › Automount: `n` a new automount directory (an indirect map), `a` a share in it, `d` a direct mount, `x` remove, `s` start autofs; `ctrlpanel autofs` | panel, cli |
| Software RAID (md) | Storage › RAID: arrays and members with their health, rebuild and check progress; `c`/`p`/`s` check, repair, stop; `x` take a member out; `a` add a disk; `w` record in mdadm.conf; `m` start the monitor; `S` check on a schedule; checks `stor-md-*`; `ctrlpanel raid` | panel, cli |
| Btrfs | Storage › Btrfs: space as btrfs allocates it, device error counters, last scrub, snapshots; `c`/`s` scrub, `b` balance, `n` snapshot, `x` delete a snapshot, `z` reset counters; checks `stor-btrfs-*`; Troubleshooting; `ctrlpanel btrfs` | panel, cli |
| Backups | Storage › Backups: jobs found in systemd and cron (restic, borg, borgmatic, rsnapshot, duplicity, rclone sync and more; snapshots and agents), last success and failure from the journal, schedule, destination and whether it is on this machine; `r` run now, `t` timer on/off, `l` log, `e` edit; checks `stor-backup-*`; Troubleshooting; `ctrlpanel backups` | panel, cli |
| Diagnose and correct permission problems | Storage › Disk usage `i`, `p`, `o` | panel |

## Deploying and maintaining

| Objective | Where | Status |
|---|---|---|
| Scheduled tasks: at, cron, systemd timers | Startup › Scheduled `n`: a timer or a cron entry, hourly to monthly, custom, or once at a date and time | panel |
| Services at boot | Startup › At boot, Services `e`/`d`, `ctrlpanel startup enable` | panel, cli |
| Default boot target | Startup › Boot `t`, `ctrlpanel startup target` | panel, cli |
| Time service client | Dashboard: NTP on or off, time zone, time sync status; the NTS hardening check | panel, cli |
| Packages from a repository or a local file | Packages `i`, `l` | panel, cli |
| The boot loader | Startup › Boot: kernel parameters, default entry, timeout (GRUB, grubby, systemd-boot) | panel, cli |

## Networking

| Objective | Where | Status |
|---|---|---|
| IPv4 addresses | Network › Interfaces: the settings form, for NetworkManager, netplan, systemd-networkd, ifupdown and ifupdown2, behind the keep timer | panel, cli |
| IPv6 addresses | Network › Interfaces: the form's IPv6 field (keep, automatic, static with addresses and a gateway, off), for the same five tools; `net set ... ipv6` | panel, cli |
| Host name and name resolution | Dashboard `h`; Network › Routes & DNS: the resolver settings, /etc/hosts | panel, cli |
| Network services at boot | Startup › At boot | panel, cli |
| Restrict access with the firewall | Network › Firewall and Rules, for firewalld, ufw, nftables or iptables; `ctrlpanel fw` | panel, cli |

## Users and groups

| Objective | Where | Status |
|---|---|---|
| Create, delete and change accounts | Users: `n`, `x`, `g` groups, `s` shell, `L`/`U` lock | panel, cli |
| Passwords and password aging | Users: `p` password, `e` aging and expiry | panel |
| Groups and membership | Users › Groups | panel, cli |
| Privileged access | Users › sudo rules: `e` edits sudoers, checked with visudo | panel |

## Security

| Objective | Where | Status |
|---|---|---|
| Firewall with firewalld | Network › Firewall and Rules | panel, cli |
| Default permissions (umask) | the acct-umask hardening check and its fix | panel, cli |
| Key-based SSH | Users › SSH keys: add, remove, fix permissions; `ctrlpanel sshkey` | panel, cli |
| SELinux enforcing or permissive | Security › Controls › SELinux `m`, `ctrlpanel mac mode` | panel, cli |
| SELinux file and process contexts | Disk usage `i` (a file's), the process popup (a process's) | panel |
| Restore default file contexts | Disk usage `r` | panel |
| SELinux port labels | Security › Controls › SELinux `P`, `ctrlpanel mac port` | panel, cli |
| SELinux booleans | Security › Controls › SELinux, `ctrlpanel mac bool` | panel, cli |
| Troubleshooting resource problems (USE method: errors, saturation, utilization) | Troubleshoot (`!`), `ctrlpanel troubleshoot` | panel, cli |
| Performance history (sar): what the machine did earlier, day by day; turning recording on, how often, how long | Troubleshoot › History, `ctrlpanel troubleshoot history` | panel, cli |
| A time line of everything that happened, from login records, logs, packages, files and the kernel; export for Timesketch and mactime | Investigate › Timeline, `ctrlpanel investigate timeline`, `bodyfile` | panel, cli |
| What was typed: shell and database histories against what intruders do | Investigate › Commands, `ctrlpanel investigate commands` | panel, cli |
| One file in depth: content, checksums, times, package, who uses it, what starts it | Investigate › Files, `ctrlpanel investigate file` | panel, cli |
| Looking for the indicators of a report | Investigate › Indicators, `ctrlpanel investigate sweep` | panel, cli |
| Collecting evidence in the order of volatility, and checking it later | Investigate › Evidence, `ctrlpanel investigate collect`, `verify` | panel, cli |
| Settings of the system's own services: SSH server, password rules and lockouts, journald, logind, sleep, resolved, timesyncd, coredump, service time-outs, unattended-upgrades and dnf-automatic, system-wide crypto policy | Tuning › System settings, `ctrlpanel settings` | panel, cli |
| What a page is for and what to mind, with references that open | `?`, `ctrlpanel guide` | panel, cli |
| Rootkit detection (hidden processes, sockets, modules, eBPF programs and helpers, ftrace hooks, kprobes, patched loader, mounts in every namespace, masquerading processes, cleared logs and login records, taint resets, trojaned binaries, hidden sockets in container namespaces, netfilter hooks, io_uring, NSS, polkit, D-Bus and dispatcher persistence, boot chain, unpackaged and backdated programs) | Kernel › Rootkit scan (`S` deep), the `rk-*` Security checks, `ctrlpanel scan [deep]` | panel, cli |
| SELinux file-context rules (semanage fcontext) | Security › Controls › SELinux `F`, `ctrlpanel mac fcontext` | panel, cli |
| SELinux permissive domains | Security › Controls › SELinux `D`, `ctrlpanel mac permissive` | panel, cli |
| SELinux policy modules | Security › Controls › SELinux `M`, `ctrlpanel mac module` | panel, cli |
| AppArmor profiles: modes, disable, edit, new, remove | Security › Controls › AppArmor, `ctrlpanel mac profile`, `mac new-profile` | panel, cli |
| LSM order (lsm=) | Security › Controls › AppArmor or SELinux `L`, `ctrlpanel mac lsm` | panel, cli |

## Still open

Nothing in the list: every objective has a screen, a command, or (for work that is typing by
nature: shell syntax, archives, scripts) the F12 terminal.

## Beyond the RHCSA list: LFCS

The Linux Foundation's LFCS exam
([domains and competencies](https://training.linuxfoundation.org/certification/linux-foundation-certified-sysadmin-lfcs/))
asks for some things the RHCSA list doesn't. Most of the rest are above.

| Competency | Where | Status |
|---|---|---|
| Configure static routing | Network › Interfaces: the Static routes field, for NetworkManager, netplan, systemd-networkd, ifupdown and ifupdown2, behind the keep timer; `net set ... routes` | panel, cli |
| User resource limits; environment profiles | Users › Login: /etc/security/limits.d and /etc/profile.d files, new and edited | panel |
| Filesystem automounters; remote filesystems | Storage › Automount (autofs), Storage › fstab (NFS, CIFS) | panel, cli |
| Monitor storage performance | Dashboard Disk I/O, Processes › Disk I/O | panel |
| Configure bridge and bonding devices | Network › Interfaces `b`: a bridge (STP off) or a bond (its mode, MII monitoring) of the selected interfaces through NetworkManager, netplan, systemd-networkd, ifupdown (bridge-utils, ifenslave) or ifupdown2, behind the keep timer; the members and a bond's mode in the table and details; `x` removes one; `net bridge`, `net bond`, `net remove` | panel, cli |
| Packet filtering, port redirection and NAT | Network › Firewall and Rules; Network › Forwarding: port forwards (to a port here or another machine), masquerading and IPv4 forwarding through firewalld, ufw, nftables or iptables, behind the keep timer; `fw forward`, `fw masquerade`, `fw ipforward` | panel, cli |
| Reverse proxies and load balancers | an app's Config view edits nginx's or HAProxy's files | terminal |
| LDAP user and group accounts | Users › Directory: where accounts come from, SSSD's domains and PAM wiring; `j` joins an LDAP directory through SSSD (packages, sssd.conf, authselect or pam-auth-update, home directories at first login, StartTLS or ldaps with the certificate checked), behind the keep timer; `x` leaves, `l` looks a user up; the acct-ldap-tls check; `ldap`, `ldap join`, `ldap leave`, `ldap lookup` | panel, cli |
| Network block devices | Storage › Network disks: NBD devices (nbd-client, /etc/nbdtab, connected at boot through nbd@.service) and iSCSI targets (iscsiadm: discovery that saves nothing, login, node.startup), their disks and mounts; `n` connects an NBD export, `s` logs in to an iSCSI target, `c` and `d` connect or disconnect now keeping the configuration, `x` disconnects or logs out and forgets it (not while mounted), `b` at boot; `netdisk` | panel, cli |
