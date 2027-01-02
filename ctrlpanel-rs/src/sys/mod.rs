// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Collectors for every view, and the plan builders for changing things (startup, interfaces,
//! accounts, fstab, packages, firewall rules, apps, preload). Nothing in here changes the
//! system: changes are plans that the engine previews and applies. The exceptions are small
//! and on purpose: `apps::prepare` creates sshd's empty runtime directory (as systemd would) so
//! its checks can run, and `ifaces` stages a copy of /etc/netplan in a temporary directory.

// Installed server software found from what systemd runs, with its configuration files.
pub mod apps;
// Apps › Activity: each app's live figures, insights and controls.
pub mod appstats;
pub mod autostart;
// Network interface configuration through whichever tool owns each interface.
pub mod ifaces;
// The timer that undoes a change by itself unless it is kept in time.
pub mod keep;
// Accounts, /etc/fstab, packages and firewall rules, through the system's own tools.
// The host firewall as it is (which manager, does anything drop) and rules for raw nftables and
// iptables.
// A file's permissions, owner, ACL and SELinux context, and the changes that correct them.
pub mod fileperm;
pub mod firewall;
pub mod fwrules;
pub mod manage;
/// Software RAID (md arrays, mdadm).
pub mod mdraid;
/// Port forwarding and masquerading through the firewall in charge.
pub mod nat;
/// Backups: the jobs found, their last success, whether they are due.
pub mod backups;
/// Btrfs: space, device errors, scrub, balance, snapshots.
pub mod btrfs;
// Kernel internals: version, command line, taint, security modules, lockdown.
pub mod kernel;
// Editing a configuration file the panel shows: write, check, reload.
pub mod confedit;
pub mod controls;
// Hardware health: temperatures (hwmon) and SMART.
pub mod hw;
// Signs that a running process hides what it is (rootkit and implant tradecraft).
pub mod suspect;
// Where logs go and what goes into them: journald, rsyslog or syslog-ng, auditd, logrotate.
pub mod logging;
// Logs sent off the host: every way they leave, and forwarding the panel sets up (rsyslog, journal-upload).
pub mod logfwd;
// The files a text refers to (scripts, includes), for the popups to open in turn.
pub mod links;
// A set of processes as a tree with their activity, and the raw /proc files of one.
pub mod proctree;
// The kernel's list of sockets, asked over netlink, and its messages when one closes.
pub mod sockdiag;
// What a process has open: its own files, those of its threads, and the sockets of its io_urings.
pub mod fds;
// Which program holds a socket, and the container it runs in, from /proc.
pub mod who;
// The live list of connections: rows that open, move data and close.
pub mod conns;
// The closer look at them: packets, and who makes each socket.
pub mod closer;
// The words that pick connections.
pub mod connfilter;
// What each kernel parameter does (own-words descriptions keyed to the kernel docs).
pub mod sysctl_docs;
// Reboot and power off, now or scheduled; whether a reboot or a service restart is needed.
pub mod power;
// The public keys that may log in to each account: list, add, remove, fix permissions.
pub mod sshkeys;
pub mod sshpairs;
// Password aging, setting a password through passwd, and the failed-login counter.
pub mod aging;
// TLS certificates in use here and CAs added to the trust store.
pub mod certs;
// A new scheduled job: a systemd timer or a cron.d entry.
pub mod schedule;
// Recommended tools: what each adds, and the package that provides it.
pub mod recommend;
// Repositories (on, off) and package holds.
pub mod repos;
/// OpenPGP key fingerprints, to check a repository signing key against the published one.
pub mod pgp;
/// The repositories each distribution ships, and common third-party ones, by name.
pub mod repocat;
/// What each third-party repository in the catalog writes, per release.
pub mod repovendor;
// Flatpak remotes, apps and runtimes.
pub mod flatpak;
// autofs: the master map, mount points and their maps.
pub mod auditrules;
pub mod autofs;
// Firewall rule sets: presets by task, and one built from what listens.
pub mod fwpresets;
// Docker and Podman containers and libvirt VMs.
pub mod containers;
// SELinux and AppArmor.
pub mod mac;
pub mod macsum;
// LVM volumes (grow) and swap (add a swap file).
pub mod volumes;
// Disks and partitions: the map, new tables and partitions, file systems.
pub mod disks;
// A service's resource limits as a drop-in.
pub mod svclimits;
// The system language, keyboard and time sync status.
pub mod locale;
// Network tools, fail2ban, core dumps, hardware.
pub mod diag;
// Disk I/O and system activity counters for the Dashboard.
pub mod diskio;
// How a process is scheduled and limited (nice, policy, I/O class, affinity, OOM, limits).
pub mod sched;
// What is wrong right now, worst first: errors, saturation, utilization.
pub mod troubleshoot;
// Performance history: what sysstat (sar) recorded, day by day; turning it on, how often, how long.
pub mod perfhist;
// Common kernel settings, curated: value now, default, what each does; set by plan.
pub mod tuning;
/// Settings of the system's services: SSH, passwords, journal, power, DNS, updates.
pub mod sysset;
// Kernel modules: loaded, loadable, and the configuration that decides it.
pub mod modules;
// Interfaces, addresses, routes, DNS and listening sockets.
pub mod net;
// Network › Diagnose: layered checks per interface, path, compare, TCP details, history
pub mod netdiag;
pub mod geo;
pub mod mmdb;
// What a packet says: the decoders, and the head of a packet for the list of connections.
pub mod decode;
// Which protocol a payload is: one table of recognisers.
pub mod proto;
// The Initial packets of QUIC, which hold the name of the site.
pub mod quic;
// A TLS ClientHello put together from its pieces.
pub mod hello;
// Packets added up into connections.
pub mod flow;
// The packet socket, and the kernel's connection tracking.
pub mod pktsock;
pub mod ctrack;
// The process that decodes packets without any rights, and what it says to the panel.
pub mod caprights;
pub mod capwire;
pub mod capworker;
pub mod caplook;
// The eBPF program that says which process makes each socket.
pub mod connhook;
pub mod netcap;
pub mod rdap;
pub mod netegress;
pub mod netmetrics;
pub mod pcapfile;
pub mod netmon;
// Network › Diagnose › Speed test and LAN test (curl, iperf3)
pub mod speedtest;
// Package manager adapters for apt, dnf and pacman.
pub mod packages;
// What the dynamic linker loads besides a program's own libraries.
pub mod preload;
// what an investigation needs: a time line, evidence, one file's facts, shell histories, indicators
pub mod forensics;
// The system's tools, core libraries and PAM modules checked against their packages.
pub mod pkgverify;
// /proc readers: CPU, memory, load, processes.
pub mod proc;
// The rootkit scan: cross-views of processes, sockets, eBPF, ftrace, files and taint.
pub mod rootscan;
// More rootkit cross-views: the kernel log, taint resets, eBPF helpers, kprobes, hidden
// modules, mount namespaces, the loader, login records.
pub mod hiding;
// The third set: sockets in every network namespace, netfilter hooks, io_uring, NSS, polkit,
// D-Bus, the boot chain, unpackaged programs.
pub mod footholds;
// Everything that starts automatically, and how to change it.
pub mod startup;
// Block devices, mounts and disk usage.
pub mod storage;
// Units, timers, unit details and the journal.
pub mod systemd;
// Accounts, groups and sudo rules.
pub mod users;
/// Directory accounts: nsswitch sources, SSSD as an LDAP client (join, leave, look up).
pub mod directory;
/// Network block devices: NBD (nbd-client) and iSCSI (iscsiadm).
pub mod netdisk;
/// Shares: NFS exports and Samba shares served here, and other machines' shares mounted here.
pub mod shares;
pub mod smart;
