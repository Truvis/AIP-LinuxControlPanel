// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! ctrlpanel: a Linux control panel for the terminal. Manage services, what starts at boot,
//! logs, network, storage, users, packages and the kernel; audit and harden the system; clean
//! up disk space. Every change is previewed, backed up, logged and reversible where possible.
//!
//! With no command it starts the full-screen panel ([`app`]); with one, it runs that command
//! and exits, so whatever the panel does can be scripted. Commands that change something build
//! the same plans the panel builds and go through [`apply`] here: preview, confirmation (or
//! `--yes`), apply, and for a guarded change the keep-or-roll-back prompt.

// ctrlpanel reads /proc, /sys and systemd and changes Linux configuration files; on any other
// system it would build into something that can only fail, so say so at build time.
#[cfg(not(target_os = "linux"))]
compile_error!("ctrlpanel manages Linux systems (systemd, /proc, /sys); build and run it on Linux");

// The full-screen panel: event loop, dialogs, changes applied in the background.
mod app;
// Clean-ups that reclaim disk space with the distribution's own tools.
mod cleanup;
// The ctrlpanel mark, drawn with half-block characters (assets/logo.svg in vectors).
mod logo;
// The live meters in the header: CPU, memory, load, disk and network rates, temperature.
mod meters;
// Markdown reports: the full snapshot and each section on its own.
mod report;
// System profiles: areas of the configuration exported to a file, and loaded as one change.
mod sysprofile;
// documents a text names, and opening them
mod refs;
// the guide to every page (docs/GUIDE.md)
mod guide;
// what a background job is doing, and whether it was given up on
mod progress;
// `ctrlpanel investigate` and `ctrlpanel guide`
mod investigate;
// `ctrlpanel settings`
mod settings_cmd;
// `ctrlpanel net connections`.
mod connections_cmd;
// The terminal panel: a shell in a pseudo-terminal at the bottom of the screen.
mod term;
// Editing a file in the user's editor, the way sudoedit does it.
mod editor;
// The inline editor's text buffer (cursor, keys, scrolling).
mod textedit;
// Which distribution family this is, and what differs between the families.
mod distro;
// Plans: preview, apply, roll back, and the change history.
// Symbols every terminal can show: the frame drawn, its glyphs swapped where it can't.
mod glyphs;
mod engine;
// File access through a root directory, so the tests can use a temporary tree.
mod fsys;
// The hardening audit: the checks, their catalog and their fixes.
mod security;
// Reading the system for every view, and the plan builders for changing it.
mod sys;
// The theme and the widgets the views share.
mod ui;
// Markdown as terminal lines: reports and other .md files shown formatted.
mod md;
// Running commands safely, sanitizing untrusted text, formatting, time.
mod util;
// One module per section of the panel.
mod views;

// Randomized, hostile input for every parser and file reader: none may panic.
#[cfg(test)]
mod fuzz_tests;
// The man page, the completions and docs/OPTIONS.md must keep up with --help.
#[cfg(test)]
mod doc_tests;

use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;
use std::sync::mpsc::channel;
use std::time::Duration;

use distro::{Distro, Family};
use engine::{Engine, Pk, Plan};
use security::{catalog, Ctx, Status};

/// The `--help` text. doc_tests checks that the man page, the completions and
/// docs/OPTIONS.md name everything it names, so this is the reference for the command line.
const HELP: &str = "\
ctrlpanel: a Linux control panel for the terminal

USAGE
  ctrlpanel [--dry-run]                       start the full-screen panel
  ctrlpanel audit [--json] [--fail-only]      run the hardening audit (exit 2 if anything fails)
  ctrlpanel fix ID... [--yes] [--dry-run]     preview and apply fixes for the given checks
  ctrlpanel fix --failed [--yes] [--dry-run]  fix every failing check that is safe in bulk
  ctrlpanel rollback ID|latest [--yes]        undo a recorded change
  ctrlpanel history [--json]                  list recorded changes
  ctrlpanel cleanup [--json]                  show what each clean-up task would free
  ctrlpanel cleanup run TASK [--yes]          preview and run one clean-up task
  ctrlpanel checks [--markdown]               list every hardening check and its references
  ctrlpanel report [full|summary|security|firewall|network|users|services|packages|storage|hardware|certificates|modules|tuning]
                                              a Markdown report of the machine, or one section of it,
                                              on standard output (diagrams in Mermaid)
  ctrlpanel report process PID                everything about one process, for an incident: signs,
                                              parents and children, network, executable SHA-256 and
                                              package, open files, memory map, environment (values
                                              only for variables that change what it loads), raw /proc
  ctrlpanel profile list                      saved system profiles (/etc/ctrlpanel/system-profiles)
  ctrlpanel profile show FILE                 what a profile holds
  ctrlpanel profile export NAME [AREA...]     save areas of this machine's configuration as a profile:
                                              tuning, checks, modules, holds, limits, firewall (all by
                                              default)
  ctrlpanel profile load FILE [firewall]      bring this machine to a profile as one change; firewall:
                                              its firewall rules, as a change that waits to be kept
  ctrlpanel settings [--all] [--json]         settings of the system's services: SSH server, passwords and
                                              lockouts, journal, lid and power key, sleep, DNS, time, crash
                                              dumps, time-outs, automatic updates, encryption policy (--all:
                                              also those this system doesn't have)
  ctrlpanel settings show NAME [--json]       one: what it does, its values, what sets it, the manual
  ctrlpanel settings set NAME VALUE           change one (NAME: logind.HandleLidSwitch)
  ctrlpanel settings default NAME             take the panel's value back
  ctrlpanel tune [--json]                     kernel settings: the value now, the default, what boot sets
  ctrlpanel tune suggest [--json]             suggestions for this machine, with the evidence and the advice
  ctrlpanel tune check [--json]               values here the panel doesn't offer or describe (a distribution's own)
  ctrlpanel tune apply [--yes]                apply every suggestion, now and at boot, as one change
  ctrlpanel tune set SETTING VALUE [--yes]    change one setting now and at boot (SETTING: a sysctl key, a
                                              /sys setting's name, or io_scheduler:DISK, read_ahead_kb:DISK)
  ctrlpanel tune profiles [--json]            the built-in and saved tuning profiles
  ctrlpanel tune profile NAME [--yes]         apply a profile, now and at boot, as one change
  ctrlpanel tune buffers MBIT RTT_MS [--yes]  TCP buffer limits for a link of MBIT Mbit/s and RTT_MS ms
                                              round trip (ESnet's cases; limits are only raised)
  ctrlpanel completions bash|zsh|fish         print the shell completion script
  ctrlpanel manpage                           print the manual page (roff: ctrlpanel manpage | man -l -)

  ctrlpanel preload [--json]                  preload libraries, LD_PRELOAD and LD_AUDIT in settings and
                                              running programs, hidden processes (exit 2 on an alert)
  ctrlpanel preload off                       turn /etc/ld.so.preload off (rename it; rollback restores it)
  ctrlpanel temps [--json]                    every temperature sensor: its level (good, warm, hot, critical)
                                              and each limit with where it comes from (the hardware's own,
                                              or ~ for ctrlpanel's rule of thumb): hwmon, thermal zones,
                                              batteries, NVIDIA GPUs, the BMC (IPMI) and SMART drives
  ctrlpanel smart [DRIVE] [--wake] [--json]   SMART health of every drive, or everything about one: its own
                                              verdict, temperature, bad sectors, wear, self-tests, every
                                              attribute and log; a spun-down drive isn't woken without
                                              --wake (Storage › Disk health; exit 2 when one is failing)
  ctrlpanel smart test DRIVE short|long       start a self-test: the drive runs it on its own
  ctrlpanel smart abort DRIVE                 stop the self-test running on a drive
  ctrlpanel smart on DRIVE                    turn SMART on (ATA and SCSI drives)
  ctrlpanel troubleshoot [SECONDS] [--json]   what is wrong right now, worst first, with where to look next:
                                              errors, then saturation, then utilization, from a SECONDS-long
                                              sample (default 3; exit 2 on a critical finding)
  ctrlpanel troubleshoot history [DAY] [--json]
                                              performance history (sysstat's sar): a day's samples of
                                              CPU, memory, load, the busiest disk and the network, with
                                              peaks and restarts; DAY: the newest (default), today,
                                              yesterday, -N (days back) or YYYY-MM-DD
  ctrlpanel troubleshoot history days [--json]
                                              the days recorded
  ctrlpanel troubleshoot history on|off       start or stop recording (sysstat's timers; ENABLED in
                                              /etc/default/sysstat on Debian and Ubuntu)
  ctrlpanel troubleshoot history every MIN    a sample every MIN minutes: 1 2 5 10 15 20 30 60
  ctrlpanel troubleshoot history keep DAYS    keep DAYS days (sysstat's HISTORY)
  ctrlpanel investigate timeline [FROM [TO]] [csv] [--json]
                                              what happened, from logins, sudo, accounts, packages, services,
                                              jobs, files and the kernel, on one line of time; FROM and TO:
                                              2026-12-24, 2026-12-24T10:00, or how long ago (90m, 6h, 3d;
                                              default 1d); csv: for Timesketch or a spreadsheet
  ctrlpanel investigate bodyfile              every file's times for mactime (The Sleuth Kit)
  ctrlpanel investigate commands [--all] [--json]
                                              commands in the shell histories that deserve a look, or all
  ctrlpanel investigate files [--json]        files that deserve a look by where they are; exit 3 when there
                                              is no alert and a part was left out
  ctrlpanel investigate file PATH [--json]    one file in depth: content, checksums, all its times, package,
                                              who uses it, what starts it, telling text inside
  ctrlpanel investigate sweep FILE|-|INDICATOR... [--json]
                                              look for the checksums, addresses, domains, paths and file
                                              names of a report (also hxxp://evil[.]example, 203.0.113[.]9:80);
                                              nothing is sent anywhere (paths to look for, as they stand:
                                              sweep path /tmp/x '/tmp/a b'); exit 0: no alert, but there can be
                                              finds to review; 3: no alert, and a part was left out
  ctrlpanel investigate collect [DIR] [case ID] [by NAME] [why TEXT] [files off] [secrets on] [--json]
                                              copy the evidence into one archive, what disappears first
                                              first, with checksums and a log of every step (default DIR:
                                              /var/lib/ctrlpanel/evidence)
  ctrlpanel investigate list [DIR] [--json]   the evidence archives there
  ctrlpanel investigate verify ARCHIVE [--json]
                                              check an archive against its manifest
  ctrlpanel guide [SECTION [PAGE]]            what each page of the panel is for, what to look for, what to
                                              do and what to mind, with references
  ctrlpanel controls [--json]                 security controls: auditd, AppArmor, SELinux, fail2ban and
                                              AIDE, each installed or not, its state and its rules
  ctrlpanel controls install TOOL             install one: auditd, apparmor, fail2ban, aide
  ctrlpanel controls auditd [rules|mine|files|samples]
                                              the loaded audit rules, your own (the default file
                                              50-ctrlpanel-custom.rules), the files in /etc/audit/rules.d,
                                              or the sample sets: ctrlpanel's, one per kind of attack, and
                                              the distribution's
  ctrlpanel controls auditd add SAMPLE...     add sample rule files to rules.d and load them (augenrules)
  ctrlpanel controls auditd pick SAMPLE [KEY...]
                                              copy a sample's rules (or those with these keys), with their
                                              comments, into the default file and load them
  ctrlpanel controls auditd watch PATH [PERMS] [KEY]
                                              record access to a file or folder (PERMS of r w x a, default
                                              wa; x alone: a program being run) in the default file
  ctrlpanel controls auditd rule add -- RULE...
                                              add one rule as written (auditctl(8) syntax) to the default
                                              file (the -- keeps its -a, -F and -S words out of the options)
  ctrlpanel controls auditd rule remove KEY   take a rule (by key or text) and its comment out of it
  ctrlpanel controls auditd get-samples       bring the sample rule sets back where dpkg leaves
                                              /usr/share/doc out (minimized images)
  ctrlpanel controls auditd stig              add the STIG set: 10-base-config, 30-stig, 31-privileged,
                                              99-finalize
  ctrlpanel controls auditd privileged        rules for this machine's setuid, setgid and file-capability
                                              programs (31-privileged.rules)
  ctrlpanel controls auditd syscalls-on       turn system-call recording back on where rules.d has
                                              `-a task,never` (Fedora's default)
  ctrlpanel controls auditd remove FILE       take a file out of rules.d and load the rest
  ctrlpanel controls fail2ban [jails]         the jails, what each bans, and the ones that are off
  ctrlpanel controls fail2ban on|off JAIL     turn a jail on or off (jail.d/60-ctrlpanel-JAIL.local)
  ctrlpanel controls fail2ban unban JAIL IP   let an address in again
  ctrlpanel controls aide [rules]             AIDE's database, schedule and what it watches
  ctrlpanel controls aide check               run AIDE's check now (exit 2 when something changed)
  ctrlpanel controls aide update              accept the system as it is as the new baseline
  ctrlpanel autostart [--json]                whether the panel opens on SSH logins, and for whom
  ctrlpanel autostart on all|USER|@GROUP...   open it on interactive SSH logins for everyone, or for these
                                              users and groups (a hook for sh, bash, zsh and fish logins)
  ctrlpanel autostart off                     stop opening it on SSH logins
  ctrlpanel autostart me on|off               for your own account only: opt out (off) or back in (on)
  ctrlpanel autostart allowed [USER]          exit 0 if the panel opens for USER (default: you); the hook asks
  ctrlpanel scan [deep] [--json]              rootkit scan: mounts over /proc/PID, sockets hidden from
                                              /proc/net, eBPF and packet filters, ftrace hooks, known
                                              files, hidden directory entries, taint, immutable files;
                                              deep adds every PID and port probed and the system's tools,
                                              libraries and PAM modules verified (exit 2 on an alert)
  ctrlpanel modules [--all] [--json]          module settings, problems, modprobe.d commands, modules that
                                              aren't from the kernel package (--all: every module; exit 2
                                              on an alert)
  ctrlpanel modules idle [--all] [--json]     what uses each loaded module (references, modules that need
                                              it, devices it drives, mounts); the idle ones by default
  ctrlpanel modules block|unblock MODULE...   stop modules from loading, or undo that (ctrlpanel's own
                                              modprobe.d file only); the preview names the modules
                                              that need them and so can't load either
  ctrlpanel modules load|unload MODULE...     load or unload modules now (modprobe); unloading also
                                              unloads the modules that hold them, holders first, and
                                              refuses one held by anything else (a device, a mount)
  ctrlpanel modules tree MODULE               what a module requires and what uses it, as trees
  ctrlpanel modules add MODULE [KEY=VALUE...] [--now] [--boot]
                                              load a module now (--now) and/or at every boot (--boot,
                                              /etc/modules-load.d, parameters in /etc/modprobe.d);
                                              neither flag means both

  ctrlpanel apps [--json]                     installed server software found from running and enabled
                                              services, with where its configuration lives
  ctrlpanel apps show APP [--json]            one app: units, ports, configuration files and whether
                                              they differ from the package
  ctrlpanel apps stats APP [SECONDS] [--json] what the app is doing: its own figures (requests, queries,
                                              connections, queues, cache hits) as rates over SECONDS
                                              (default 2), what they mean against its limits, its
                                              sessions, servers or queue (exit 2 on a critical finding)
  ctrlpanel apps act APP ACTION [ROW]         an app's action on a row of `apps stats`: kill-query, kill,
                                              cancel, terminate, drain, maint, ready, flush, deliver,
                                              hold, release, delete, freeze, thaw, flush-cache, reload,
                                              sick, auto, unban, kick, close-share, stop, start, purge
  ctrlpanel apps setup APP status-page|control
                                              turn on what `apps stats` offers: nginx's or Apache's
                                              status page (local only), Unbound's control socket
  ctrlpanel apps check APP                    run the app's own configuration check (nginx -t, sshd -t...)
  ctrlpanel apps edit APP FILE                edit a configuration file in $EDITOR, then check, reload,
                                              and undo the change if either fails
  ctrlpanel apps reload APP                   check the configuration, then reload (or restart) the app

  ctrlpanel net [--json]                      network interfaces, the tool that configures each one
                                              (NetworkManager, netplan, systemd-networkd, ifupdown) and
                                              its IPv4 settings
  ctrlpanel net show IFACE [--json]           one interface, with its tool's own view of it
  ctrlpanel net set IFACE dhcp|static [ADDR/PREFIX[,...]] [gw IP|none] [dns IP[,...]|none]
                                              [mtu N|default] [ipv6 keep|auto|static|off]
                                              [addr6 ADDR6/PREFIX] [gw6 IP6]
                                              [routes 'NET/PREFIX via IP [metric N], ...'|none]
                                              change its settings through its tool (what isn't given
                                              stays; IPv6 only when asked; static routes, IPv4 and
                                              IPv6, replace the ones there); keep the change within 180
                                              seconds or it is undone
  ctrlpanel net add IFACE dhcp|static ...     configure an interface nothing configures yet
  ctrlpanel net edit IFACE                    edit the file behind it in $EDITOR, then check and apply it
  ctrlpanel net remove IFACE                  remove its configuration (a bridge or bond: the device
                                              and its members' place in it too)
  ctrlpanel net bridge NAME [MEMBER...] dhcp|static ADDR/PREFIX [gw IP] [dns IP]|none
                                              make a bridge of the members (STP off) with the host's
                                              usual tool; they lose their own addresses
  ctrlpanel net bond NAME MEMBER... [mode MODE] dhcp|static ...|none
                                              make a bond (MODE: active-backup, the default,
                                              balance-rr, balance-xor, broadcast, 802.3ad,
                                              balance-tlb or balance-alb; link monitoring every 100 ms)
  ctrlpanel net up|down IFACE                 bring it up or down the way its tool does
  ctrlpanel net diagnose [IFACE] [target HOST] [--json]
                                              check an interface layer by layer (link, address, route,
                                              gateway, DNS, IPv4, IPv6, web and captive portal, path MTU,
                                              clock, proxy, errors); the first failure is the verdict
                                              (exit 2 when a layer fails)
  ctrlpanel net speed [IFACE] [server URL|cloudflare] [size small|normal|large] [streams N] [--json]
                                              speed test: latency at rest, download and upload over
                                              several connections, latency under load, loss (uses up
                                              to 50 MB down and 20 MB up at the normal size)
  ctrlpanel net path HOST [IFACE] [--json]    loss and latency per hop (mtr), else the hops (tracepath)
  ctrlpanel net compare [target HOST] [--json] the quick checks on every interface, side by side
  ctrlpanel net lan HOST [IFACE] [port N] [seconds N] [streams N] [reverse] [--json]
                                              iperf3 to another machine running iperf3 -s
  ctrlpanel net lan serve [IFACE] [port N] [--json]
                                              wait for one iperf3 test from another machine
  ctrlpanel net tcp [--json]                  TCP health per connection: RTT, retransmits, window
  ctrlpanel net history [--json]              past diagnoses, speed, path and LAN tests
  ctrlpanel net monitor [status] [--json]     network monitoring: on or off, last sample, alerts now
  ctrlpanel net monitor on|off                a sample of every interface each minute (a systemd
                                              timer, or cron) with the alert rules; off keeps the data
  ctrlpanel net monitor keep DAYS             days of samples kept (30 by default)
  ctrlpanel net usage [IFACE] [range 1h|6h|24h|7d|30d] [--json]
                                              traffic per interface from the samples: averages, the
                                              busiest minute, totals, errors, drops, time without carrier
  ctrlpanel net alerts [--json]               the alert rules and whether each is alerting now
  ctrlpanel net alerts log [--json]           alerts as they started and ended (also in the journal,
                                              journalctl -t ctrlpanel-netmon)
  ctrlpanel net alerts add RULE...            add a rule: rate IFACE rx|tx|any above MBPS[%] [for MIN],
                                              errors|drops IFACE above N [for MIN], down IFACE [for MIN],
                                              flap IFACE above N in MIN, gateway loss above PCT [for MIN],
                                              dns NAME [for MIN], internet [for MIN] (IFACE * for each),
                                              egress new-program|new-port PROGRAM|new-dest PROGRAM
                                              [after DAYS] (a program, a port or an address new
                                              to the egress profile once DAYS of learning are over)
  ctrlpanel net alerts remove N               remove rule N (as net alerts numbers them)
  ctrlpanel net sample [--dry-run] [--json]   take one sample now (what the timer runs each minute)
  ctrlpanel net egress [PROGRAM] [--json]     the egress profile: each program that connects out, its
                                              unit, ports and destinations with first and last seen
                                              (root reads it; others get the counts)
  ctrlpanel net metrics                       the monitor's metrics in Prometheus's text format
  ctrlpanel net monitor prometheus on [listen ADDR:PORT] [allow ADDR|CIDR...]
                                              serve them at http://ADDR:PORT/metrics (127.0.0.1:19100
                                              by default): a systemd socket starts a sandboxed
                                              `net metrics --http` for each scrape; others refused
  ctrlpanel net monitor prometheus off        stop serving them
  ctrlpanel net monitor textfile [DIR|off]    write DIR/ctrlpanel_net.prom at each sample for
                                              node_exporter's textfile collector (DIR found from its
                                              command line when left out)
  ctrlpanel net capture [IFACE|any] [seconds N] [count N] [snap BYTES] [size MB] [write FILE]
                        [promisc] [quiet] [filter WORDS...] [--json]
                                              capture packets (root): a line each (DNS names, TLS
                                              server names, HTTP hosts, DHCP, ARP, ICMP, QUIC, SSH)
                                              with the local program, then the conversations, names
                                              and hosts; write saves a pcap (0600); 30 s unless told
                                              (seconds 0: until Ctrl-C); filter: host A, net A/N,
                                              port N, portrange N-M, src/dst, tcp udp icmp arp dns
                                              tls http dhcp ssh quic ntp, and/or/not, ( )
  ctrlpanel net capture read FILE [count N] [quiet] [filter WORDS...] [--json]
                                              the same from a pcap or pcapng file (any user)
  ctrlpanel net connections [all] [filter WORDS...] [--json]
                                              every connection now, from the kernel itself: age
                                              (- if it was there already), program, direction,
                                              other end, state, rates, round trip, container, and
                                              where the other end is (net geoip); all: also those
                                              between this machine's own programs. Each filter
                                              word must hold:
                                              process: pid: unit: user: container: port: sport:
                                              dport: host: src: dst: state: proto: where: is:out
                                              (is:in, is:local, is:ipv6), or any text; not turns
                                              one round (dport:443 not dst:10.0.0.0/8). Without
                                              root other users' programs and what is inside
                                              containers are missing; the last line says so
  ctrlpanel net connections watch [all] [seconds N] [filter WORDS...] [--json]
                                              a line as each opens and closes, with how long it
                                              lasted and what went over it, until Ctrl-C or for N
                                              seconds, then a sum; --json: an event a line, with
                                              the names of the Elastic Common Schema (for a SIEM)
  ctrlpanel net geoip [ADDRESS|NAME...] [--json]
                                              where addresses are: country, AS number and its
                                              holder, network, from GeoIP databases on this machine
                                              (nothing is sent); with none named, the databases
  ctrlpanel net geoip update|remove           download DB-IP's free Country and ASN Lite databases
                                              (CC BY 4.0) into /var/lib/ctrlpanel-net/geoip, or
                                              remove them (root)
  ctrlpanel net whois ADDRESS|AS-NUMBER|DOMAIN [--json]
                                              the registry's record over RDAP (HTTPS): holder,
                                              network, abuse contact, dates; private, reserved and
                                              documentation addresses are answered without asking

  ctrlpanel netdisk [--json]                  network block devices: NBD devices (nbd-client) and
                                              iSCSI targets (iscsiadm), their disks and mounts
  ctrlpanel netdisk nbd connect HOST EXPORT [port N] [device nbdN] [noboot]
                                              connect an NBD export as /dev/nbdN (kept in /etc/nbdtab,
                                              connected at boot unless noboot)
  ctrlpanel netdisk nbd disconnect DEVICE     disconnect it and take it out of /etc/nbdtab
  ctrlpanel netdisk iscsi discover PORTAL     the targets a portal offers (nothing saved)
  ctrlpanel netdisk iscsi login PORTAL TARGET [noboot]
                                              log in to a target (node.startup automatic unless noboot)
  ctrlpanel netdisk iscsi logout TARGET       log out of a target and forget it
  ctrlpanel netdisk boot DEVICE|TARGET on|off connect (log in) at boot, or not
  ctrlpanel netdisk up DEVICE|TARGET          connect (log in) now, as configured
  ctrlpanel netdisk down DEVICE|TARGET        disconnect (log out) for now; the configuration stays

  ctrlpanel ldap [--json]                     where accounts come from (nsswitch.conf), SSSD's domains and
                                              how they reach their server, the PAM wiring, nslcd
  ctrlpanel ldap join SERVER BASE [tls starttls|ldaps|none] [ca FILE] [name NAME] [nohome] [nocache]
                                              join an LDAP directory through SSSD: the packages,
                                              sssd.conf, NSS and PAM (authselect or pam-auth-update),
                                              home directories at first login; keep it within 180
                                              seconds, after a directory user logs in, or it is undone
  ctrlpanel ldap leave NAME                   remove an SSSD domain (with none turned on, sssd stops)
  ctrlpanel ldap lookup USER                  look a user up the way logins do (getent passwd, id)
  ctrlpanel ldap flush                        clear SSSD's cache, so the next lookup asks the server

  ctrlpanel user add NAME [shell PATH] [groups G,...] [name FULL-NAME] [admin]
                                              add an account (no password: set one with passwd)
  ctrlpanel user del NAME                     delete an account (its home directory stays)
  ctrlpanel user groups NAME G,...|none       set its supplementary groups
  ctrlpanel user shell NAME PATH              set its login shell
  ctrlpanel user lock|unlock NAME             lock or unlock an account's password (not root)
  ctrlpanel user reset NAME                   reset its failed logins (faillock)
  ctrlpanel group add|del NAME                add or delete a group
  ctrlpanel fstab [--json]                    /etc/fstab entries and whether they are mounted
  ctrlpanel fstab add DEVICE MOUNTPOINT TYPE [OPTIONS] [--now]
                                              add an entry (findmnt checks the file first);
                                              --now also mounts it
  ctrlpanel fstab remove MOUNTPOINT|DEVICE    remove an entry (unmounting it first)
  ctrlpanel fstab edit                        edit /etc/fstab in $EDITOR, then findmnt checks it
  ctrlpanel fstab mount|umount MOUNTPOINT|DEVICE   mount or unmount an entry (swap: on or off)
  ctrlpanel pkg search TERM                   search package names (apt-cache, dnf, pacman)
  ctrlpanel pkg install|remove PACKAGE        install or remove a package, previewed with a dry run
  ctrlpanel pkg install /path/FILE            install a package file on this machine (.deb, .rpm,
                                              .pkg.tar.zst); the rollback removes it, if it
                                              wasn't installed before
  ctrlpanel pkg hold|unhold PACKAGE           keep a package at its version, or let it update again
  ctrlpanel pkg repos [--json]                the distribution's repositories (on by default or not,
                                              what each holds) and common third-party ones
  ctrlpanel pkg repo on|off ID                turn one on or off; a third-party one is added with its
                                              signing key, refused unless it has the pinned fingerprint
  ctrlpanel pkg repo on ID SERIES             add one with a release series (MariaDB 11.4, Kubernetes
                                              1.36), or move one ctrlpanel added to that series
  ctrlpanel pkg repo refresh ID               fetch a third-party repository's key again (a vendor
                                              extends an expiring key), checked against the same pin
  ctrlpanel pkg refresh                       refresh the package metadata (apt-get update, dnf makecache)
  ctrlpanel pkg upgrade [security|full]       refresh the metadata, then upgrade (full: may remove packages)
  ctrlpanel pkg repair                        finish an install that was cut short ('dpkg was interrupted')
  ctrlpanel pkg recommended [--json]          tools that let the panel show more, and which are missing
  ctrlpanel pkg recommended install           install the missing ones (one change; rollback removes them)
  ctrlpanel flatpak [--json]                  Flatpak remotes, installed apps and runtimes
  ctrlpanel flatpak available REMOTE [--json] the apps a remote offers
  ctrlpanel flatpak remote-add NAME LOCATION [unsigned]
                                              add a remote (a .flatpakrepo or https:// URL; unsigned:
                                              local repositories only); `flatpak remote-add flathub`
                                              alone adds Flathub
  ctrlpanel flatpak remote-delete NAME        delete a remote nothing is installed from
  ctrlpanel flatpak install REMOTE APP-ID [BRANCH]
                                              install an app (and its runtime); rollback removes it
  ctrlpanel flatpak remove APP-ID [BRANCH]    remove an app or runtime; rollback installs it again
  ctrlpanel flatpak update                    update every app and runtime (not rolled back)
  ctrlpanel flatpak unused                    remove runtimes no app uses
  ctrlpanel autofs [--json]                   autofs mount points, their maps and shares, and what needs
                                              attention (executable maps, files others can write)
  ctrlpanel autofs add-dir MOUNT NAME [SECONDS]
                                              a new automount directory with its map /etc/auto.NAME
                                              (SECONDS: how long a share stays mounted unused)
  ctrlpanel autofs add MOUNT KEY LOCATION [OPTIONS]
                                              a share under a mount point: MOUNT/KEY from LOCATION
                                              (server:/export, or :/path with fstype=bind)
  ctrlpanel autofs add-direct PATH LOCATION [OPTIONS]
                                              a direct mount at PATH
  ctrlpanel autofs remove MOUNT [KEY]         remove a share (KEY), or a mount point and its empty map
  ctrlpanel autofs start                      start autofs, and start it at boot
  ctrlpanel raid [--json]                     software RAID: md arrays, their members, rebuilds and
                                              checks, whether mdadm.conf names them, what watches them
  ctrlpanel raid check|repair|idle MD         start a check (counts copies that differ) or a repair of
                                              an array, or stop it
  ctrlpanel raid remove MD DEV                take a member out (an active one is failed first; refused
                                              when the array would stop); rollback adds it back
  ctrlpanel raid add MD DEV                   add a disk: rebuilt into a degraded array, else a spare
  ctrlpanel raid conf                         record the arrays in mdadm.conf (Debian: and the initramfs)
  ctrlpanel raid monitor                      start mdadm's monitor, with the configuration it needs
  ctrlpanel raid schedule                     check the arrays on a schedule (checkarray, mdcheck or
                                              raid-check, as the package provides)
  ctrlpanel btrfs [--json]                    btrfs file systems: space as btrfs allocates it (data,
                                              metadata, unallocated), device error counters, the last
                                              scrub, a balance running, subvolumes and snapshots
  ctrlpanel btrfs scrub|scrub-cancel MOUNT    start a scrub in the background, or cancel the one running
  ctrlpanel btrfs balance MOUNT [USAGE]       relocate the data chunks up to USAGE% used (default 50; 0
                                              frees empty ones), giving their space back (one-way)
  ctrlpanel btrfs snapshot MOUNT NAME         a read-only snapshot of the subvolume at MOUNT, as
                                              MOUNT/.snapshots/NAME; rollback deletes it
  ctrlpanel btrfs delete SNAPSHOT             delete a snapshot (one-way; subvolumes are refused)
  ctrlpanel btrfs reset MOUNT                 reset the device error counters once their cause is dealt
                                              with (one-way)
  ctrlpanel backups [--json]                  the backup jobs found (systemd timers and services, cron)
                                              for restic, borg, borgmatic, rsnapshot, duplicity,
                                              rclone and others: last success and failure, schedule,
                                              where they write, overdue or failing
  ctrlpanel backups run JOB                   run a job now (its service, or a cron line's command in a
                                              transient service), in the background
  ctrlpanel backups enable|disable JOB        turn a job's timer on (enable --now) or off
  ctrlpanel logs forward [--json]             every way logs leave this machine: rsyslog and syslog-ng
                                              network rules, the journal's uploader, auditd's remote
                                              plugin, log-shipping agents
  ctrlpanel logs forward add HOST[:PORT] [udp|tcp|tls] [CAFILE]
                                              send a copy of every message to a collector with rsyslog
                                              (TCP by default; TCP and TLS queue on disk while it is
                                              down; TLS checks the collector's certificate against
                                              CAFILE)
  ctrlpanel logs forward remove HOST|journal  stop a forward the panel set up
  ctrlpanel logs forward upload URL [KEY CERT CA]
                                              upload the journal with systemd-journal-upload (https
                                              needs this machine's key and certificate and the CA)
  ctrlpanel logs forward test                 log a test message (logger) to look for on the collector
  ctrlpanel shares [--json]                   what this machine serves over NFS and SMB (Samba), other
                                              machines' shares mounted here, and what is risky about them
  ctrlpanel shares nfs add PATH CLIENTS [rw|ro] [OPTIONS]
                                              export PATH to CLIENTS (hosts, 10.0.0.0/24, *.example.com,
                                              @netgroup, * for everyone; comma-separated), read-only by
                                              default, in /etc/exports.d/ctrlpanel.exports
  ctrlpanel shares nfs remove PATH [CLIENT]   stop exporting PATH (to CLIENT), the panel's exports only
  ctrlpanel shares smb add NAME PATH [rw|ro] [USERS|guest]
                                              share PATH as NAME with Samba: for USERS (user names and
                                              @groups, comma-separated), anyone with a Samba password, or
                                              guests without one
  ctrlpanel shares smb remove NAME            stop sharing NAME, the panel's shares only
  ctrlpanel shares smb password USER          set USER's Samba password (smbpasswd asks for it)
  ctrlpanel shares mount nfs HOST:/PATH DIR   mount another machine's NFS export at DIR (fstab, automount)
  ctrlpanel shares mount smb //HOST/SHARE DIR [USER|guest] [OWNER]
                                              mount an SMB share at DIR as USER (the password is asked for
                                              and kept in a root-only credentials file) or as guest; files
                                              owned by OWNER here
  ctrlpanel shares unmount DIR                unmount a share and forget it (its fstab line and credentials)
  ctrlpanel shares remount DIR                reconnect a share that stopped answering (unmount, mount again)
  ctrlpanel fw status [--json]                is there a firewall: whether incoming IPv4 and IPv6 are
                                              dropped by default, judged from the loaded rules, who is
                                              in charge (ufw, firewalld, nftables, iptables, nothing),
                                              what else has rules (Docker, fail2ban) and what needs
                                              attention
  ctrlpanel fw setup                          turn a firewall on where none is in charge (SSH stays
                                              reachable; undone unless kept), or install ufw or
                                              firewalld first
  ctrlpanel fw [--json]                       the rules added to the firewall in charge (ufw, firewalld;
                                              for nftables and iptables, the ones ctrlpanel added)
  ctrlpanel fw rules [IFACE] [--json]         every packet filter rule, by interface (none: the rules
                                              that name no interface), in the order checked, with who
                                              made it (ctrlpanel, wg-quick, a rules file, Docker...)
  ctrlpanel fw add ACTION PORT [tcp|udp|any] [from ADDRESS] [on IFACE]
                                              add a rule (ACTION: allow, deny, reject, limit), for
                                              traffic coming in on IFACE if given;
                                              keep it within 180 seconds or it is undone
  ctrlpanel fw edit N ACTION PORT [tcp|udp|any] [from ADDRESS] [on IFACE]
                                              change rule N in place (deleted and added in one change,
                                              with the same keep-or-revert guard)
  ctrlpanel fw edit N as RULE...              change rule N to RULE as the tool writes it (ufw: the
                                              words after `ufw`; firewalld: port, service or rich rule)
  ctrlpanel fw delete N                       delete rule N of `ctrlpanel fw`, with the same keep
  ctrlpanel fw preset                         the rule sets: presets by task, and what listens now
  ctrlpanel fw preset NAME|listening [from ADDRESS] [only]
                                              allow a preset's ports, or those of the services
                                              listening now (client and ephemeral ports skipped);
                                              SSH is always allowed; only: remove the other allow
                                              rules, so everything else incoming is denied
  ctrlpanel fw nat [--json]                   port forwards and masquerading through the firewall in
                                              charge, other NAT rules (left alone), IPv4 forwarding
  ctrlpanel fw forward add|remove tcp|udp PORT TO [in IFACE]
                                              forward connections for PORT to TO: ADDRESS:PORT of
                                              another machine, or :PORT of this one; with the same keep
                                              prompt as rules
  ctrlpanel fw masquerade add|remove [IFACE]  connections leaving through IFACE take its address
                                              (firewalld: the zone's, no IFACE)
  ctrlpanel fw ipforward on|off               IPv4 forwarding, kept across reboots
  ctrlpanel fw bans [--json]                  addresses fail2ban has banned, by jail
  ctrlpanel fw unban JAIL ADDRESS             lift a fail2ban ban (rollback bans it again)
  ctrlpanel service start|stop|restart UNIT   start, stop or restart a unit now (start and stop roll back)
  ctrlpanel service limits UNIT [memory SIZE|none] [cpu PERCENT|none] [tasks N|none] [nice N|none]
                                              [nofile N|none]
                                              resource limits as a drop-in (what isn't given stays;
                                              restart the service to apply them)

  ctrlpanel sshkey USER [--json]              a user's authorized SSH keys with their fingerprints
  ctrlpanel sshkey add USER KEY...            add a public key line (checked, with the right permissions)
  ctrlpanel sshkey remove USER FINGERPRINT    remove a key (not the one this session logged in with)
  ctrlpanel sshkey fix USER                   fix the owner and permissions of ~/.ssh, the keys file and
                                              each key pair (0600, the .pub 0644)
  ctrlpanel sshkey pairs [USER] [--json]      key pairs in each ~/.ssh (or USER's): type, fingerprint,
                                              passphrase or not, permissions; with this server's host keys
  ctrlpanel sshkey new USER [TYPE] [NAME]     make a key pair for USER (TYPE ed25519, the default, rsa,
                                              ecdsa or ecdsa384); ssh-keygen asks for its passphrase in
                                              the terminal, as USER, so ctrlpanel never sees it
  ctrlpanel sshkey import USER [NAME] [PUBFILE]
                                              import a private key read from stdin (OpenSSH, PEM or
                                              PKCS#8; pasted at a terminal it isn't echoed), with its .pub
  ctrlpanel sshkey export USER NAME [PATH]    print a key's public half; with PATH, copy the private key
                                              there as a new 0600 file
  ctrlpanel sshkey passphrase USER NAME       set or change a key's passphrase (ssh-keygen -p, as USER)
  ctrlpanel sshkey delete USER NAME           delete a key pair for good (no copy is kept)
  ctrlpanel sshkey hostkeys [--json]          this server's host keys: fingerprints, known_hosts and
                                              SSHFP lines for clients to check it by
  ctrlpanel ca trust|untrust FILE             add a CA certificate to the system trust store, or remove one
  ctrlpanel mac [--json]                      SELinux or AppArmor: mode, booleans or profiles
  ctrlpanel mac summary [--json]              SELinux or AppArmor in words: mode, changes, today's denials and their fixes
  ctrlpanel mac bool NAME on|off              set an SELinux boolean (now and at boot)
  ctrlpanel mac mode enforcing|permissive     SELinux mode, now and at boot
  ctrlpanel mac profile NAME complain|enforce|disable|enable|remove|edit|local
                                              an AppArmor profile's mode; disable (no load at boot); remove one ctrlpanel
                                              made; edit it or its local/ overrides (checked, then loaded)
  ctrlpanel mac new-profile NAME PROGRAM      a new AppArmor profile for PROGRAM, in complain mode
  ctrlpanel mac port [add|remove TYPE PROTO PORT]
                                              SELinux port labels, or label a port / remove a local label
  ctrlpanel mac fcontext [add PATH TYPE [FILETYPE] | set PATH TYPE | remove PATH]
                                              SELinux file-context rules (local), relabelling the files
  ctrlpanel mac permissive [add|remove DOMAIN] SELinux permissive domains
  ctrlpanel mac module [enable|disable|remove NAME | install FILE]
                                              SELinux policy modules
  ctrlpanel mac lsm [set ORDER | reset]       the kernel's security modules; lsm= at boot
  ctrlpanel swap add PATH SIZE                a swap file (SIZE such as 2G), on now and at boot
  ctrlpanel disk [--json]                     disks, partitions, free space and what is in use (Storage › Disks)
  ctrlpanel disk table DISK gpt|dos           a new, empty partition table (type the disk's name, or --yes)
  ctrlpanel disk part DISK SIZE|all [linux|swap|efi]
                                              a partition in the first free stretch that holds SIZE
                                              (all: the largest)
  ctrlpanel disk format PART ext4|xfs|btrfs|vfat|swap [LABEL]
                                              a file system: one-way (type the partition's name, or --yes)
  ctrlpanel disk delete PART                  delete a partition (type its name, or --yes); a rollback
                                              writes the old table back
  ctrlpanel disk mount PART DIR [OPTIONS] [--boot]
                                              mount it now; --boot adds an /etc/fstab line by UUID too
  ctrlpanel disk umount PART|DIR              unmount it (the system's own mount points are refused)
  ctrlpanel disk remount DIR                  mount it again in place with its /etc/fstab options
  ctrlpanel pv [--json] | pv add DEV | pv remove DEV
                                              LVM physical volumes: list, make one of an empty device, stop
  ctrlpanel vg [--json] | vg add NAME DEV... | vg extend VG DEV | vg remove VG
                                              volume groups: list, create, add a physical volume, remove
  ctrlpanel lv [--json] | lv add VG NAME [SIZE|all] | lv remove VG/LV
                                              logical volumes: list, create, remove (type its name, or --yes)
  ctrlpanel lv grow VG/LV SIZE                grow a logical volume and its file system by SIZE
  ctrlpanel container [--json]                Docker and Podman containers and libvirt VMs
  ctrlpanel container start|stop|restart NAME start, stop or restart one
  ctrlpanel container policy NAME POLICY      a Docker restart policy: no, always, unless-stopped,
                                              on-failure
  ctrlpanel container rm NAME                 delete a stopped container
  ctrlpanel power reboot|poweroff [now|+MINUTES|HH:MM] [MESSAGE...]
                                              reboot or power off, now or later (logged-in users are told)
  ctrlpanel power cancel                      cancel a scheduled reboot or power off
  ctrlpanel system [--json]                   host name, time zone, NTP, locale, keymap, and whether a
                                              reboot or a service restart is needed
  ctrlpanel system hostname NAME              set the host name (hostnamectl)
  ctrlpanel system timezone ZONE              set the time zone (timedatectl list-timezones)
  ctrlpanel system ntp on|off                 network time synchronization
  ctrlpanel system locale LANG                the system language, such as en_US.UTF-8 (localectl)
  ctrlpanel system keymap MAP                 the console keyboard layout, such as us or de
  ctrlpanel system restart-services           restart the services that run replaced files
  ctrlpanel proc PID [--json]                 a process's priority, policy, I/O class, CPUs, OOM
                                              adjustment and open-files limit
  ctrlpanel proc signal PID SIGNAL            send a signal (TERM, KILL, HUP, STOP, CONT, a name or a
                                              number); not to PID 1 or a reused PID
  ctrlpanel proc set PID KEY VALUE...         change them: nice, policy, rt, io, io-level, cpus, oom,
                                              nofile (for as long as it runs)

  ctrlpanel startup [--all] [--json]          what starts at boot, at login and on a schedule
  ctrlpanel startup boot [--json]             boot time, slowest units, boot loader, kernel command line
  ctrlpanel startup enable UNIT [--now]       start a unit at boot (--now: also start it now)
  ctrlpanel startup disable UNIT [--now]      stop starting a unit at boot (--now: also stop it now)
  ctrlpanel startup mask|unmask UNIT          block a unit from starting at all, or lift the block
  ctrlpanel startup on|off ID                 turn an autostart app, rc.local, a boot module, a generator,
                                              a login, sshrc or motd script, a udev rule, ld.so.preload,
                                              a network or cloud-init hook, lingering, a cron or anacron
                                              line or an at job on or off (IDs come from `ctrlpanel startup`)
  ctrlpanel startup target graphical|multi-user   boot into the desktop or the console
  ctrlpanel startup timeout SECONDS           GRUB boot menu timeout
  ctrlpanel startup param add|remove PARAM    kernel command line (GRUB, grubby, Proxmox systemd-boot)
  ctrlpanel startup entries [--json]          boot entries, and which one boots by default
  ctrlpanel startup default N|ID              boot this entry by default (GRUB, grubby, bootctl,
                                              proxmox-boot-tool kernel pin)
  ctrlpanel startup guests [--json]           VMs and containers that start with the host
  ctrlpanel startup guest on|off ID           start a VM or container at boot, or not
  ctrlpanel startup order ID SPEC             startup order (Proxmox: order=N,up=S,down=S; LXC: N)

OPTIONS
  -n, --dry-run   show previews but change nothing
  -y, --yes       don't ask before applying (what could lock you out still needs a confirmation within
                  180 seconds, or it is rolled back: the firewall, port forwards, network interfaces,
                  SSH and encryption settings, joining a directory, stopping the SSH server or networking)
      --now       with startup enable/disable: also start or stop the unit now; with fstab add:
                  also mount it
      --all       leave nothing out: with startup every unit file, not only those that start at boot;
                  with modules every module; with settings also those this system doesn't have; with
                  investigate commands every command
  -h, --help      this help
  -V, --version   version
  --              end of options: what follows is an argument even if it starts with -
                  (a negative number is one without it: proc set PID nice -5)

EXIT STATUS
  0 done; 1 refused, failed, cancelled, rolled back or a usage error; 2 something was found:
  audit                       a failing check
  preload, scan, modules      an alert
  troubleshoot, apps stats    a critical finding
  smart                       a failing drive
  net diagnose                a layer that fails
  shares                      a risk, or a mounted share that doesn't answer
  controls aide check         a file added, removed or changed
  investigate                 commands, files, file, sweep: an alert; verify: an archive that was changed
3 investigate sweep, files: no alert, but not everything was looked at (the last line says what)

Changes are recorded in /var/lib/ctrlpanel/changes and the journal (journalctl -t ctrlpanel).
One change runs at a time. A change cut off part-way (killed, power lost) is listed as interrupted
in the history and can still be rolled back; Ctrl-C stops a change between steps and undoes it.
Supported and tested: Debian 12 and 13, Ubuntu 22.04 to 26.04, AlmaLinux and Rocky 8 to 10,
CentOS Stream 9 and 10, Fedora 41 and 44, Amazon Linux 2023, Arch (Proxmox's own tools and
CachyOS untested). Linux only.
";

/// The product's full name, for the About box.
pub const PRODUCT: &str = "AIP Linux Control Panel";
/// The company that holds the copyright.
pub const COMPANY: &str = "TRUValue Information Security";
/// Who to write to about it.
pub const CONTACT: &str = "truvis.thornton@truv.is";

/// Version, copyright, license and where to find the company and the project: shown by the
/// panel's About box (A, or a click on About in the header), at the end of its help, and after
/// --help. The website and GitHub links come from Cargo.toml (homepage, repository).
pub const ABOUT: [(&str, &str); 6] = [
    ("Version", concat!("ctrlpanel ", env!("CARGO_PKG_VERSION"))),
    ("Copyright", "(c) 2026 TRUValue Information Security"),
    ("License", "MIT License"),
    ("Website", env!("CARGO_PKG_HOMEPAGE")),
    ("Contact", CONTACT),
    ("GitHub", env!("CARGO_PKG_REPOSITORY")),
];

/// The options. They can appear anywhere on the command line, before or after the command.
struct Opts {
    /// -n, --dry-run: preview only.
    dry: bool,
    /// -y, --yes: apply without asking (a guarded change still needs "keep").
    yes: bool,
    /// --json: machine-readable output from the listing commands.
    json: bool,
    /// --fail-only: the audit lists only failing and warning checks.
    fail_only: bool,
    /// --failed: `fix` picks every failing check that is safe to fix in bulk.
    failed: bool,
    /// --markdown: `checks` prints the Markdown tables of the docs, with the references.
    markdown: bool,
    /// --now: startup enable or disable also start or stop the unit; fstab add also mounts.
    now: bool,
    /// --all: startup lists every unit file, modules lists every module.
    all: bool,
    /// --boot: modules add makes the module load at every boot.
    boot: bool,
    /// --wake: smart reads a spun-down drive too (it spins up).
    wake: bool,
    /// --http: `net metrics` answers one HTTP request on standard input and output.
    http: bool,
}

/// Whether an argument is an option: it starts with a dash, and is neither a dash alone nor a negative
/// number (a nice value, `troubleshoot history -1` for yesterday).
fn is_option(a: &str) -> bool {
    a.len() > 1 && a.strip_prefix('-').is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_digit()))
}

/// Whether the command `words` has option `opt`, for the options that not every command has (--yes
/// and --dry-run are taken anywhere).
fn takes(opt: &str, words: &[&str]) -> bool {
    match (opt, words) {
        ("--json", ["audit" | "history" | "cleanup" | "temps" | "scan" | "system" | "preload" | "pv" | "vg" | "lv" | "container" | "disk" | "mac" | "tune" | "startup" | "apps" | "net" | "fstab" | "fw" | "flatpak" | "autofs" | "raid" | "btrfs" | "backups" | "shares" | "netdisk" | "ldap" | "controls" | "autostart" | "modules" | "troubleshoot" | "smart"])
        | ("--json" | "--all", ["settings"]) | ("--json", ["settings", "show", _])
        | ("--json", ["investigate", "timeline" | "commands" | "files" | "file" | "sweep" | "collect" | "list" | "verify", ..])
        | ("--json", ["startup" | "apps" | "net" | "fstab" | "fw" | "flatpak" | "autofs" | "raid" | "btrfs" | "backups" | "shares" | "netdisk" | "controls" | "preload" | "modules" | "disk", "list"])
        | ("--json", ["scan", "deep"] | ["tune", "suggest" | "check" | "profiles"] | ["proc", _] | ["ldap", "show"] | ["autostart", "status"])
        | ("--json", ["mac", "summary" | "port" | "fcontext" | "permissive" | "module" | "lsm"])
        | ("--json", ["startup", "boot" | "entries" | "guests"] | ["apps", "show" | "stats", ..] | ["flatpak", "available", _])
        | ("--json", ["pkg", "search", ..] | ["pkg", "repos" | "recommended"] | ["logs", "forward"] | ["logs", "forward", "list"])
        | ("--json", ["fw", "status" | "nat" | "bans"] | ["fw", "rules", ..] | ["modules", "idle"] | ["modules", "tree", _])
        | ("--json", ["controls", "auditd"] | ["controls", "auditd", "summary" | "rules" | "mine" | "files" | "samples"])
        | ("--json", ["controls", "fail2ban"] | ["controls", "fail2ban", "jails"] | ["controls", "aide"] | ["controls", "aide", "rules" | "check"])
        | ("--json", ["net", "show" | "diagnose" | "speed" | "path" | "compare" | "lan" | "tcp" | "history" | "usage" | "sample" | "egress" | "capture" | "whois" | "connections", ..])
        | ("--json", ["net", "alerts" | "monitor"] | ["net", "alerts", "log"] | ["net", "monitor", "status"])
        | ("--fail-only", ["audit"])
        | ("--failed", ["fix"])
        | ("--markdown", ["checks"])
        | ("--now", ["startup", "enable" | "disable", ..] | ["modules", "add", ..] | ["fstab", "add", ..])
        | ("--all", ["investigate", "commands"])
        | ("--all", ["startup" | "modules"] | ["startup" | "modules", "list"] | ["modules", "idle"])
        | ("--boot", ["modules", "add", ..] | ["disk", "mount", ..])
        | ("--wake", ["smart"])
        | ("--http", ["net", "metrics"]) => true,
        // where addresses are, but not the download or its removal
        ("--json", ["net", "geoip", rest @ ..]) => !matches!(rest, ["update" | "remove"]),
        // a user's keys, and a drive: anything but the words that change something
        ("--json", ["sshkey", what, ..]) => !matches!(*what, "add" | "remove" | "fix" | "new" | "import" | "export" | "passphrase" | "delete"),
        ("--json" | "--wake", ["smart", drive]) => !matches!(*drive, "test" | "abort" | "on"),
        // a day, or a sample's length
        ("--json", ["troubleshoot", what, rest @ ..]) => *what != "history" || !matches!(rest, ["on" | "off" | "every" | "keep", ..]),
        _ => false,
    }
}

/// Parse the options, refuse control characters in arguments, detect the distribution, and
/// run the command (or the panel when there is none).
fn main() -> ExitCode {
    // Output into a pipe that closed early (ctrlpanel checks | head) ends the program quietly,
    // as with other command-line tools, instead of a panic in println!.
    // SAFETY: setting a signal disposition before any thread starts.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    // As root, a known PATH and none of the variables that make programs load code from
    // elsewhere, before any program is started (see util::harden_root_env).
    // SAFETY: no other thread exists yet.
    if util::is_root() {
        let _ = unsafe { util::harden_root_env() };
    }
    let mut o = Opts { dry: false, yes: false, json: false, fail_only: false, failed: false, markdown: false, now: false, all: false, boot: false, wake: false, http: false };
    let mut pos: Vec<String> = Vec::new();
    // env::args() panics on an argument that isn't valid Unicode, as a file's name can be: such an argument
    // is refused with a sentence, and the names that the lists of Investigate print can be typed.
    let mut given: Vec<String> = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(a) => given.push(a),
            Err(a) => {
                eprintln!("an argument that isn't text (UTF-8): {}; `investigate file` takes a name with such a byte written as \\xff", util::sanitize(&a.to_string_lossy()));
                return ExitCode::from(1);
            }
        }
    }
    let mut args = given.into_iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            // everything after -- is an argument, even if it starts with - (the -.mount unit)
            "--" => {
                pos.extend(args.by_ref());
                break;
            }
            "-n" | "--dry-run" => o.dry = true,
            "-y" | "--yes" => o.yes = true,
            "--json" => o.json = true,
            "--fail-only" => o.fail_only = true,
            "--failed" => o.failed = true,
            "--markdown" => o.markdown = true,
            "--now" => o.now = true,
            "--all" => o.all = true,
            "--boot" => o.boot = true,
            "--wake" => o.wake = true,
            "--http" => o.http = true,
            "-h" | "--help" => {
                print!("{HELP}\nABOUT\n");
                for (k, v) in ABOUT {
                    println!("  {k:<11} {v}");
                }
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("ctrlpanel {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            s if is_option(s) => {
                eprintln!("unknown option {}; see `ctrlpanel --help` (put arguments that start with - after --)", util::sanitize(s));
                return ExitCode::from(1);
            }
            _ => pos.push(a),
        }
    }
    // No legitimate unit, item or entry name contains control characters; refusing them keeps
    // pasted junk and escape sequences out of plans and out of the messages that echo arguments.
    if let Some(a) = pos.iter().find(|a| a.chars().any(char::is_control)) {
        eprintln!("arguments can't contain control characters (newlines, tabs, escape sequences): {}{}", util::sanitize(a), if pos.first().is_some_and(|p| p == "investigate") { "; a name with one is written as `investigate files` prints it, \\x0a for a newline" } else { "" });
        return ExitCode::from(1);
    }
    // An option the command doesn't have is refused, not left out: a script that asks for --json and
    // gets text, with exit status 0, takes it for the answer.
    let words: Vec<&str> = pos.iter().map(String::as_str).collect();
    let given = [("--json", o.json), ("--fail-only", o.fail_only), ("--failed", o.failed), ("--markdown", o.markdown), ("--now", o.now), ("--all", o.all), ("--boot", o.boot), ("--wake", o.wake), ("--http", o.http)];
    if let Some((opt, _)) = given.iter().find(|(opt, on)| *on && !takes(opt, &words)) {
        let what = if words.is_empty() { "the panel".to_string() } else { format!("`ctrlpanel {}`", util::sanitize(&words[..words.len().min(2)].join(" "))) };
        eprintln!("{opt} isn't an option of {what}; see `ctrlpanel --help`");
        return ExitCode::from(1);
    }
    if o.dry {
        util::set_dry_run();
    }
    let d = distro::detect();
    // The first word left is the command, the rest are its arguments.
    let rest = pos.get(1..).unwrap_or(&[]);
    match pos.first().map(String::as_str) {
        None => tui(d, o.dry),
        Some("audit") => audit(&d, &o),
        Some("fix") => fix(&d, rest, &o),
        Some("rollback") => rollback(rest.first().map(String::as_str), &o),
        Some("history") => history(&o),
        Some("cleanup") => clean(&d, rest, &o),
        Some("checks") => list_checks(&o),
        Some("report") if rest.first().is_some_and(|r| r == "process") => match rest {
            [_, pid] => match pid.parse::<i32>().map_err(|_| format!("not a process ID: {}", util::sanitize(pid))).and_then(|p| report::process::build(&d, p, None)) {
                Ok(md) => {
                    print!("{md}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            },
            _ => {
                eprintln!("usage: ctrlpanel report process PID");
                ExitCode::from(1)
            }
        },
        Some("report") => match (rest, report::build(&d, rest.first().map_or("full", String::as_str))) {
            ([_, extra, ..], _) => {
                eprintln!("unexpected argument {}; see `ctrlpanel --help`", util::sanitize(extra));
                ExitCode::from(1)
            }
            (_, Ok(md)) => {
                print!("{md}");
                ExitCode::SUCCESS
            }
            (_, Err(e)) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        Some("tune") => tune_cmd(&d, rest, &o),
        Some("settings") => settings_cmd::settings_cmd(&d, rest, &o),
        Some("profile") => profile_cmd(&d, rest, &o),
        Some("startup") => startup_cmd(&d, rest, &o),
        Some("preload") => preload_cmd(rest, &o),
        Some("troubleshoot") => troubleshoot_cmd(&d, rest, &o),
        Some("investigate") => investigate::investigate_cmd(&d, rest, &o),
        Some("guide") => investigate::guide_cmd(rest),
        Some("temps") => temps_cmd(&o),
        Some("smart") => smart_cmd(rest, &o),
        Some("controls") => controls_cmd(&d, rest, &o),
        Some("autostart") => autostart_cmd(&d, rest, &o),
        Some("scan") => scan_cmd(&d, rest, &o),
        Some("modules") => modules_cmd(&d, rest, &o),
        Some("apps") => apps_cmd(&d, rest, &o),
        Some("net") => net_cmd(&d, rest, &o),
        Some("ldap") => ldap_cmd(&d, rest, &o),
        Some("netdisk") => netdisk_cmd(&d, rest, &o),
        Some("flatpak") => flatpak_cmd(&d, rest, &o),
        Some("autofs") => autofs_cmd(&d, rest, &o),
        Some("raid") => raid_cmd(&d, rest, &o),
        Some("btrfs") => btrfs_cmd(&d, rest, &o),
        Some("backups") => backups_cmd(&d, rest, &o),
        Some("logs") => logs_cmd(&d, rest, &o),
        Some("shares") => shares_cmd(&d, rest, &o),
        Some(c @ ("user" | "group" | "fstab" | "pkg" | "fw")) => manage_cmd(&d, c, rest, &o),
        Some("service") => service_cmd(rest, &o),
        Some("system") => system_cmd(rest, &o),
        Some("proc") => proc_cmd(rest, &o),
        Some(c @ ("sshkey" | "ca" | "mac" | "swap" | "lv" | "vg" | "pv" | "container" | "power")) => admin_cmd(&d, c, rest, &o),
        Some("disk") => disk_cmd(&d, rest, &o),
        Some("completions") => completions(rest),
        Some("manpage") => manpage(rest),
        Some(other) => {
            eprintln!("unknown command {}; see `ctrlpanel --help`", util::sanitize(other));
            ExitCode::from(1)
        }
    }
}

/// The man page and completion scripts, built in so a copied binary can install them.
const MANPAGE: &str = include_str!("../packaging/ctrlpanel.1");
/// The completion scripts by shell name, for `ctrlpanel completions SHELL`.
const COMPLETIONS: [(&str, &str); 3] = [
    ("bash", include_str!("../packaging/completions/ctrlpanel.bash")),
    ("zsh", include_str!("../packaging/completions/_ctrlpanel")),
    ("fish", include_str!("../packaging/completions/ctrlpanel.fish")),
];

/// Print the completion script for bash, zsh or fish.
fn completions(rest: &[String]) -> ExitCode {
    match rest {
        [shell] => match COMPLETIONS.iter().find(|(name, _)| name == shell) {
            Some((_, script)) => {
                print!("{script}");
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("no completions for {}: choose bash, zsh or fish", util::sanitize(shell));
                ExitCode::from(1)
            }
        },
        [] => {
            eprintln!("which shell? ctrlpanel completions bash|zsh|fish");
            ExitCode::from(1)
        }
        [_, extra, ..] => {
            eprintln!("unexpected argument {}; see `ctrlpanel --help`", util::sanitize(extra));
            ExitCode::from(1)
        }
    }
}

/// Print the roff man page (read it with `ctrlpanel manpage | man -l -`).
fn manpage(rest: &[String]) -> ExitCode {
    if let Some(extra) = rest.first() {
        eprintln!("unexpected argument {}; see `ctrlpanel --help`", util::sanitize(extra));
        return ExitCode::from(1);
    }
    print!("{MANPAGE}");
    ExitCode::SUCCESS
}

/// Start the panel, after checking that there is a terminal to draw on.
fn tui(d: Distro, dry: bool) -> ExitCode {
    // Both must be a terminal: keys are read from stdin and the screen is drawn on stdout.
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        eprintln!("ctrlpanel: the panel needs a terminal; see `ctrlpanel --help` for the command-line interface");
        return ExitCode::from(1);
    }
    // TERM=dumb (Emacs shells, some CI consoles) can't move the cursor or draw the screen
    if std::env::var("TERM").is_ok_and(|t| t == "dumb") {
        eprintln!("ctrlpanel: TERM=dumb can't show the panel; use a terminal emulator, or the command line (`ctrlpanel --help`)");
        return ExitCode::from(1);
    }
    // Said before the panel takes the screen, so it is still there after quitting.
    if d.family == Family::Other {
        eprintln!("ctrlpanel: {} isn't a supported family; views work, but package and hardening features are limited", d.name);
    }
    let mut notice = None;
    loop {
        let sh = app::Shared { distro: d.clone(), is_root: util::is_root(), dry_run: dry, summary: Default::default(), notice: notice.take() };
        match app::run_tui(sh) {
            Ok(false) => return ExitCode::SUCCESS,
            // Asked from the panel ("Root needed"): run it again as root, with the same arguments,
            // through sudo (or doas), which asks for the password on the terminal the panel just
            // gave back. A refusal brings the read-only panel back with the reason.
            Ok(true) => {
                let Some(helper) = app::root_helper() else {
                    notice = Some("neither sudo nor doas is installed: log in as root (su -) to make changes".into());
                    continue;
                };
                // this binary; after an upgrade in place its old path reads "... (deleted)", so
                // the one on PATH then
                let exe = std::env::current_exe().ok().filter(|p| p.exists()).unwrap_or_else(|| "ctrlpanel".into());
                println!("ctrlpanel: restarting as root with {helper}");
                // Without a terminal of its own (su -c, setsid) the helper can't ask for a
                // password: -n makes it fail at once instead, unless it needs none.
                let tty = app::has_tty();
                let mut cmd = std::process::Command::new(helper);
                if !tty {
                    cmd.arg("-n");
                }
                match cmd.arg("--").arg(&exe).args(std::env::args_os().skip(1)).status() {
                    Ok(s) if s.success() => return ExitCode::SUCCESS,
                    Ok(_) if !tty => notice = Some(format!("{helper} can't ask for a password: this session has no terminal of its own (su -c, setsid); log in over SSH or run `{helper} ctrlpanel` from a login shell. Still read-only")),
                    Ok(s) => notice = Some(format!("{helper} didn't start the panel as root ({}): still read-only", s.code().map_or("stopped by a signal".to_string(), |c| format!("exit {c}")))),
                    Err(e) => notice = Some(format!("{helper} couldn't run ({e}): still read-only")),
                }
            }
            Err(e) => {
                eprintln!("ctrlpanel: {e}");
                return ExitCode::from(1);
            }
        }
    }
}

// ------------------------------------------------------------------------------- output

/// Colour only on a terminal, and never when NO_COLOR is set (see no-color.org).
fn color_on() -> bool {
    io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

/// Wrap text in an ANSI SGR code ("32" green, "31;1" bold red...) when colour is on. Text for a
/// column is filled with spaces first, here: a width around paint() counts the escape codes too.
fn paint(s: &str, code: &str) -> String {
    if color_on() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

/// A check status as a five-column coloured label.
fn status_paint(s: Status) -> String {
    let code = match s {
        Status::Pass => "32",
        Status::Fail => "31;1",
        Status::Warn => "33",
        Status::Error => "35",
        Status::Info => "36",
        Status::Na => "2",
    };
    paint(&format!("{:<5}", s.label()), code)
}

/// Print a plan's preview, coloured as in the panel.
fn print_preview(engine: &Engine, plan: &Plan) {
    println!("{}", paint(&plan.title, "1"));
    for l in engine.preview(plan) {
        let code = match l.kind {
            Pk::Add => "32",
            Pk::Del => "31",
            Pk::Cmd => "36",
            Pk::Warn if l.text.starts_with("! CHECK FIRST") => "31;1",
            Pk::Warn => "33",
            Pk::Ctx => "2",
            Pk::Info => "0",
        };
        println!("  {}", paint(&l.text, code));
    }
}

/// Ask a yes-or-no question; anything but y or yes, or the end of input, is no.
fn ask(q: &str) -> bool {
    print!("{q} [y/N] ");
    let _ = io::stdout().flush();
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s).is_ok() && matches!(s.trim(), "y" | "Y" | "yes")
}

/// What a command without a plan would do, in a dry run: what sends traffic, waits, or writes a file
/// of its own.
fn dry(what: &str) -> ExitCode {
    println!("would {what}");
    println!("{}", paint("dry run: nothing was changed", "33"));
    ExitCode::SUCCESS
}

/// Apply with confirmation; handle the firewall keep-or-revert prompt.
///
/// The plan is snapshotted first, so the apply refuses if a file changes while the person
/// reads the preview. A guarded change (firewall, SSH, network) then waits `keep.secs` for
/// "keep" on stdin; anything else, or silence, rolls it back, and the exit status is 1.
fn apply(engine: &Engine, plan: &Plan, o: &Opts) -> ExitCode {
    let mut plan = plan.clone();
    engine.snapshot(&mut plan);
    let plan = &plan;
    print_preview(engine, plan);
    if o.dry {
        println!("{}", paint("dry run: nothing was changed", "33"));
        return ExitCode::SUCCESS;
    }
    if !o.yes && !ask("Apply this change?") {
        println!("cancelled: nothing was changed");
        return ExitCode::from(1);
    }
    match engine.apply(plan) {
        Ok(rec) => {
            if rec.undoable() {
                println!("{} {}  (change {}; undo with `ctrlpanel rollback {}`)", paint("applied:", "32;1"), rec.title, rec.id, rec.id);
            } else {
                println!("{} {}  (change {}; it can't be undone)", paint("applied:", "32;1"), rec.title, rec.id);
            }
            for w in &rec.warnings {
                println!("{} {w}", paint("warning:", "33;1"));
            }
            // the panel offers to restart what reads the file; here it is said, --yes or not
            for u in &plan.restart {
                println!("{} {u} runs with what it read before: ctrlpanel service restart {u}", paint("note:", "33"));
            }
            // a command that needs the terminal (passwd, smbpasswd): run it now, as the panel does
            if let Some((cmd, args)) = plan.then_run.split_first() {
                let ok = std::process::Command::new(cmd).args(args).status().is_ok_and(|s| s.success());
                engine.terminal_done(&rec.id);
                if !ok {
                    eprintln!("{} {} didn't finish; the change itself stays (undo it with `ctrlpanel rollback {}`)", paint("note:", "33"), cmd, rec.id);
                    return ExitCode::from(1);
                }
            }
            if let Some(k) = &plan.keep {
                use sys::keep;
                if !keep::rearm(&k.unit) {
                    println!("{}", paint(&format!("the change took longer than its {}s: the safety timer has undone it, rolling back the rest", k.secs), "33"));
                    keep::wait_out(&k.unit);
                    if let Err(e) = engine.rollback(&rec.id) {
                        eprintln!("rollback: {e}");
                    }
                    return ExitCode::from(1);
                }
                println!("{}", paint(&format!("Open a NEW session and check that you can still connect. Type 'keep' within {}s or the change is rolled back.", k.secs), "33;1"));
                print!("> ");
                let _ = io::stdout().flush();
                let (tx, rx) = channel();
                // read_line can't time out, so it runs on a thread and the answer is awaited with a
                // deadline. After the deadline the thread stays blocked on stdin until the program ends.
                std::thread::spawn(move || {
                    let mut s = String::new();
                    let _ = io::stdin().lock().read_line(&mut s);
                    let _ = tx.send(s);
                });
                let yes = rx.recv_timeout(Duration::from_secs(k.secs)).is_ok_and(|s| matches!(s.trim(), "keep" | "k" | "y" | "yes"));
                let cancelled = if yes { keep::cancel(&k.unit) } else { Ok(()) };
                let late = cancelled == Err(keep::NotKept::Undone);
                // Kept: the timer that would undo it is stopped; note the confirmation in the history.
                if yes && !late {
                    println!("{}", if let Err(keep::NotKept::StillArmed(why)) = cancelled { format!("kept, but stopping {} failed: {why}", k.unit) } else { paint("kept; the automatic revert is cancelled", "32") });
                    if let Err(e) = engine.confirm(&rec.id) {
                        eprintln!("the change stays, but the history doesn't record that it was kept: {e}");
                    }
                } else {
                    // Not confirmed: roll back now, then stop the timer, which stays armed until the rollback
                    // has run.
                    println!("{}", paint(if late { keep::TOO_LATE } else { "not confirmed: rolling back" }, "33"));
                    keep::wait_out(&k.unit);
                    let r = engine.rollback(&rec.id);
                    if !k.unit.is_empty() {
                        let _ = util::run(&["systemctl", "stop", &k.unit]);
                    }
                    return match r {
                        // 1 either way: the change didn't stay.
                        Ok(_) => ExitCode::from(1),
                        Err(e) => {
                            eprintln!("rollback: {e}");
                            ExitCode::from(1)
                        }
                    };
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e}", paint("failed:", "31;1"));
            ExitCode::from(1)
        }
    }
}

// ------------------------------------------------------------------------------- commands

/// Run every check and print the results by category, or as JSON. The exit status is 2 when
/// any check fails, so scripts and CI jobs can act on it; warnings don't count.
fn audit(d: &Distro, o: &Opts) -> ExitCode {
    let ctx = Ctx::system(d.family);
    let cat = catalog::all();
    let findings = security::audit(&ctx, &cat);
    if o.json {
        let v: Vec<serde_json::Value> = cat
            .iter()
            .zip(&findings)
            .filter(|(_, f)| !o.fail_only || matches!(f.status, Status::Fail | Status::Warn))
            .map(|(c, f)| {
                serde_json::json!({
                    "id": c.id, "title": c.title, "category": c.category, "severity": c.severity,
                    "status": f.status, "detail": f.detail, "items": f.items, "refs": c.refs,
                    "fixable": security::fixable(c, f), "bulk": c.bulk,
                })
            })
            .collect();
        let out = serde_json::json!({
            "host": util::read_trim("/proc/sys/kernel/hostname"), "distro": d.name, "family": d.family,
            "root": ctx.is_root, "container": ctx.in_container, "score": security::score(&cat, &findings), "checks": v,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("{} on {} ({})", paint("Hardening audit", "1"), d.name, d.family.label());
        if !ctx.is_root {
            println!("{}", paint("not root: some checks can't read what they need and report ERROR", "33"));
        }
        if ctx.in_container {
            println!("{}", paint("container: checks that only the host can answer (kernel, modules, audit, clock) report N/A", "33"));
        }
        // each area once, in the order the catalog first names it
        let mut areas = Vec::new();
        for c in &cat {
            if !areas.contains(&c.category) {
                areas.push(c.category);
            }
        }
        let mut rows: Vec<_> = cat.iter().zip(&findings).collect();
        rows.sort_by_key(|(c, _)| areas.iter().position(|a| *a == c.category));
        let mut last = None;
        for (c, f) in rows {
            if o.fail_only && !matches!(f.status, Status::Fail | Status::Warn) {
                continue;
            }
            if last != Some(c.category) {
                println!("\n{}", paint(c.category.title(), "35;1"));
                last = Some(c.category);
            }
            println!("  {} {:<24} {}", status_paint(f.status), c.id, paint(&f.detail, "2"));
        }
        let counts = security::checks::status_counts(&findings);
        let summary: Vec<String> = counts.iter().filter(|(_, n)| *n > 0).map(|(s, n)| format!("{n} {}", s.label())).collect();
        println!("\n{}  score {}", summary.join(", "), security::score(&cat, &findings).map(|s| format!("{s}%")).unwrap_or_else(|| "-".into()));
        println!("details and fixes: `ctrlpanel` (Security), or `ctrlpanel fix ID`");
    }
    if findings.iter().any(|f| f.status == Status::Fail) { ExitCode::from(2) } else { ExitCode::SUCCESS }
}

/// Plan and apply the fixes for the named checks, or with --failed for every failing check
/// marked safe in bulk. The fixes go into one plan, so they are previewed, applied and rolled
/// back together.
fn fix(d: &Distro, ids: &[String], o: &Opts) -> ExitCode {
    let cat = catalog::all();
    let ctx = Ctx::system(d.family);
    let selected: Vec<&security::Check> = if o.failed {
        let findings = security::audit(&ctx, &cat);
        cat.iter().zip(&findings).filter(|(c, f)| c.bulk && security::fixable(c, f)).map(|(c, _)| c).collect()
    } else {
        let mut v = Vec::new();
        for id in ids {
            match cat.iter().find(|c| c.id == id) {
                Some(c) => v.push(c),
                None => {
                    eprintln!("unknown check {id} (ctrlpanel checks lists them)");
                    return ExitCode::from(1);
                }
            }
        }
        v
    };
    if selected.is_empty() {
        eprintln!("nothing to fix: name check IDs, or use --failed");
        return ExitCode::from(1);
    }
    let ctx = Ctx::system(d.family);
    // A new context above, so the fixes start from fresh readings rather than the audit's
    // cached ones.
    match security::plan_fix(&ctx, &selected) {
        Ok(plan) => apply(&Engine::new(fsys::Root::default(), o.dry), &plan, o),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

/// Show what rolling a change back does, ask, and do it. "latest" is the newest change that
/// can still be rolled back.
fn rollback(id: Option<&str>, o: &Opts) -> ExitCode {
    let Some(id) = id else {
        eprintln!("usage: ctrlpanel rollback ID|latest");
        return ExitCode::from(1);
    };
    if !util::is_root() && !o.dry {
        eprintln!("rollback needs root");
        return ExitCode::from(1);
    }
    let engine = Engine::new(fsys::Root::default(), o.dry);
    if let Err(e) = engine.history_access() {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    let rec = if id == "latest" { engine.history().into_iter().find(engine::Record::undoable) } else { engine.history().into_iter().find(|r| r.id == id) };
    let Some(rec) = rec else {
        eprintln!("no such change (ctrlpanel history lists them)");
        return ExitCode::from(1);
    };
    println!("{} {}  ({})", paint("Roll back:", "1"), rec.title, rec.id);
    for l in app::undo_lines(&engine, &rec) {
        println!("  {}", if l.starts_with('!') { paint(&l, "33") } else { l });
    }
    if o.dry {
        println!("{}", paint("dry run: nothing was changed", "33"));
        return ExitCode::SUCCESS;
    }
    if !o.yes && !ask("Roll back?") {
        println!("cancelled: nothing was changed");
        return ExitCode::from(1);
    }
    match engine.rollback(&rec.id) {
        Ok(_) => {
            println!("{}", paint("rolled back", "32"));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

/// List the recorded changes, newest first, or as JSON.
fn history(o: &Opts) -> ExitCode {
    let engine = Engine::new(fsys::Root::default(), false);
    if let Err(e) = engine.history_access() {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    let recs = engine.history();
    if o.json {
        println!("{}", serde_json::to_string_pretty(&recs).unwrap_or_default());
        return ExitCode::SUCCESS;
    }
    if recs.is_empty() {
        println!("no recorded changes");
    }
    for r in recs {
        let state = if r.rolled_back.is_some() { paint(&r.state(), "2") } else { paint(&r.state(), "32") };
        println!("{}  {}  {}  {}  [{}]", r.time, paint(&r.id, "36"), r.title, state, r.actor);
    }
    ExitCode::SUCCESS
}

/// Without a task, estimate what each clean-up would free; `run TASK` plans and applies one.
fn clean(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    match rest.first().map(String::as_str) {
        None => {
            let est: Vec<(cleanup::Task, cleanup::Estimate)> = cleanup::TASKS.iter().map(|t| (*t, cleanup::estimate(t, d.family))).collect();
            if o.json {
                let v: Vec<serde_json::Value> = est.iter().map(|(t, e)| serde_json::json!({"id": t.id, "title": t.title, "bytes": e.bytes, "available": e.available, "ready": e.ready, "detail": e.detail, "items": e.items})).collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else {
                for (t, e) in &est {
                    let size = e.size_label();
                    println!("  {:<16} {}  {}", t.id, paint(&format!("{size:>10}"), if e.ready { "32" } else { "2" }), e.detail);
                }
                println!("run one with: ctrlpanel cleanup run TASK");
            }
            ExitCode::SUCCESS
        }
        Some("run") => {
            let Some(t) = rest.get(1).and_then(|id| cleanup::task(id)) else {
                eprintln!("usage: ctrlpanel cleanup run TASK  (tasks: {})", cleanup::TASKS.iter().map(|t| t.id).collect::<Vec<_>>().join(", "));
                return ExitCode::from(1);
            };
            if !util::is_root() && !o.dry {
                eprintln!("clean-ups need root");
                return ExitCode::from(1);
            }
            match cleanup::plan(&t, d.family) {
                Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Some(x) => {
            eprintln!("unknown cleanup command {x}");
            ExitCode::from(1)
        }
    }
}

/// System profiles: list, show, export areas to a file, load one as a change.
fn profile_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    let fail = |m: String| {
        eprintln!("{m}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let arg = |i: usize| rest.get(i).cloned().unwrap_or_default();
    let changes = matches!(rest.first().map(String::as_str), Some("export" | "load"));
    if changes && !util::is_root() && !o.dry {
        return fail("exporting and loading profiles need root (or --dry-run to preview)".into());
    }
    match rest.first().map(String::as_str) {
        Some("list") => {
            let l = match sysprofile::list(sysprofile::DIR) {
                Ok(l) => l,
                Err(e) => return fail(e),
            };
            if l.is_empty() {
                println!("no profiles in {}; save one with: ctrlpanel profile export NAME", sysprofile::DIR);
            }
            for (path, p) in l {
                println!("{:<24} from {:<20} {}  {}", p.name, p.host, p.created, path);
            }
            ExitCode::SUCCESS
        }
        Some("show") => match sysprofile::read_any(&arg(1)) {
            Ok(p) => {
                println!("{}", serde_json::to_string_pretty(&p).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Some("export") => {
            let name = arg(1);
            let areas: Vec<&str> = if rest.len() > 2 { rest[2..].iter().map(String::as_str).collect() } else { sysprofile::AREAS.iter().map(|a| a.0).collect() };
            if let Some(bad) = areas.iter().find(|a| !sysprofile::AREAS.iter().any(|x| x.0 == **a)) {
                return fail(format!("unknown area {}: {}", util::sanitize(bad), sysprofile::AREAS.iter().map(|a| a.0).collect::<Vec<_>>().join(", ")));
            }
            match sysprofile::export(&ctx, d.family, &name, &areas).and_then(|p| sysprofile::export_plan(&p, &format!("{}/{name}.json", sysprofile::DIR))) {
                Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
                Err(e) => fail(e),
            }
        }
        Some("load") => {
            let p = match sysprofile::read(&arg(1)) {
                Ok(p) => p,
                Err(e) => return fail(e),
            };
            let plan = match rest.get(2).map(String::as_str) {
                Some("firewall") => sysprofile::firewall_plan(&ctx, &p),
                Some(x) => return fail(format!("unexpected argument {}: the only option is firewall", util::sanitize(x))),
                None => sysprofile::load_plan(&ctx, d.family, &p),
            };
            match plan {
                Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
                Err(e) => fail(e),
            }
        }
        _ => fail("usage: ctrlpanel profile list | show FILE | export NAME [AREA...] | load FILE [firewall]".into()),
    }
}

/// Kernel tuning from the command line: list, suggest, set, apply suggestions or a profile.
/// Everything that changes goes through the engine like the panel's Tuning section, kept at boot.
fn tune_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::tuning as tn;
    let ctx = Ctx::system(d.family);
    let rows = tn::read(&ctx);
    let fail = |m: String| {
        eprintln!("{m}");
        ExitCode::from(1)
    };
    // the changing commands need root (a dry run only previews)
    let changes = matches!(rest.first().map(String::as_str), Some("apply" | "set" | "profile" | "buffers"));
    if changes && !util::is_root() && !o.dry {
        return fail("changing kernel settings needs root (or --dry-run to preview)".into());
    }
    let engine = || Engine::new(fsys::Root::default(), o.dry);
    let name = |r: &tn::Row| match &r.dev {
        Some(dv) => format!("{}:{dv}", r.knob().id()),
        None => r.knob().id().to_string(),
    };
    match (rest.first().map(String::as_str), rest.len()) {
        (None, _) => {
            if o.json {
                let v: Vec<serde_json::Value> = rows
                    .iter()
                    .map(|r| {
                        let k = r.knob();
                        serde_json::json!({"id": name(r), "name": r.label(), "category": k.category, "value": r.value, "default": k.default, "systemd": k.systemd, "boot": r.boot.as_ref().map(|b| &b.0), "boot_file": r.boot.as_ref().map(|b| &b.1), "changed": r.changed(), "choices": r.choices, "doc": k.doc})
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else {
                for r in &rows {
                    let now = r.value.clone().unwrap_or_else(|| "-".into());
                    let boot = r.boot.as_ref().map(|b| b.0.clone()).unwrap_or_default();
                    let shown = if r.changed() { paint(&now, "33") } else { now.clone() };
                    println!("  {:<9} {:<44} {}{}  default {}{}", r.knob().category, name(r), shown, " ".repeat(14usize.saturating_sub(now.chars().count())), r.knob().default, if boot.is_empty() { String::new() } else { format!(", at boot {boot}") });
                }
                println!("change one with: ctrlpanel tune set SETTING VALUE");
            }
            ExitCode::SUCCESS
        }
        // what on this system the panel doesn't offer or describe: a distribution's own value
        (Some("check"), 1) => {
            let c = tn::check(&rows);
            if o.json {
                println!("{}", serde_json::to_string_pretty(&c.iter().map(|(n, v, w)| serde_json::json!({"setting": n, "value": v, "issue": w})).collect::<Vec<_>>()).unwrap_or_default());
            } else if c.is_empty() {
                println!("every setting's value here is offered and described ({} settings read)", rows.iter().filter(|r| r.value.is_some()).count());
            } else {
                for (n, v, w) in &c {
                    println!("{n:<34} {v:<12} {w}");
                }
            }
            if c.iter().any(|(_, _, w)| w.starts_with("no description")) { ExitCode::from(1) } else { ExitCode::SUCCESS }
        }
        (Some("suggest"), 1) => {
            let s = tn::suggest(&rows, &tn::Facts::gather(&fsys::Root::default()));
            if o.json {
                let v: Vec<serde_json::Value> = s.iter().map(|x| serde_json::json!({"id": x.dev.as_ref().map_or(tn::KNOBS[x.knob].id().to_string(), |dv| format!("{}:{dv}", tn::KNOBS[x.knob].id())), "want": x.want, "now": rows.iter().find(|r| r.knob == x.knob && r.dev == x.dev).and_then(|r| r.value.clone()), "why": x.why, "source": x.source})).collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else if s.is_empty() {
                println!("nothing to suggest for what runs here");
            } else {
                for x in &s {
                    let id = x.dev.as_ref().map_or(tn::KNOBS[x.knob].id().to_string(), |dv| format!("{}:{dv}", tn::KNOBS[x.knob].id()));
                    let now = rows.iter().find(|r| r.knob == x.knob && r.dev == x.dev).and_then(|r| r.value.clone()).unwrap_or_default();
                    println!("  {id} = {}  (now {now})\n      {}\n      {}", paint(&x.want, "32"), x.why, paint(&x.source, "2"));
                }
                println!("apply them all with: ctrlpanel tune apply");
            }
            ExitCode::SUCCESS
        }
        (Some("apply"), 1) => {
            let s = tn::suggest(&rows, &tn::Facts::gather(&fsys::Root::default()));
            if s.is_empty() {
                println!("nothing to suggest for what runs here");
                return ExitCode::SUCCESS;
            }
            match tn::suggestions_plan(&ctx, &rows, &s, &format!("Apply {} tuning suggestions (now and at boot)", s.len())) {
                Ok(p) => apply(&engine(), &p, o),
                Err(e) => fail(e),
            }
        }
        (Some("set"), 3) => {
            let (want, value) = (rest[1].as_str(), rest[2].as_str());
            let Some(row) = rows.iter().find(|r| name(r) == want || (r.dev.is_none() && tn::knob_by_id(want) == Some(r.knob))) else {
                return fail(format!("unknown setting {}: see `ctrlpanel tune` for the names", util::sanitize(want)));
            };
            if row.value.is_none() {
                return fail(format!("{} isn't on this system", row.label()));
            }
            match tn::set_plan(&ctx, row, value, true) {
                Ok(p) => apply(&engine(), &p, o),
                Err(e) => fail(e),
            }
        }
        (Some("profiles"), 1) => {
            let ps = tn::profiles(&ctx);
            if o.json {
                let v: Vec<serde_json::Value> = ps.iter().map(|p| serde_json::json!({"name": p.name, "about": p.about, "source": p.source, "file": p.path, "values": p.values.iter().map(|(k, v)| (tn::KNOBS[*k].id(), v.clone())).collect::<std::collections::BTreeMap<_, _>>()})).collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else {
                for p in &ps {
                    println!("  {:<24} {}{}", p.name, p.about, if p.path.is_some() { "  (saved)" } else { "" });
                }
                println!("apply one with: ctrlpanel tune profile NAME");
            }
            ExitCode::SUCCESS
        }
        (Some("profile"), 2) => {
            let Some(p) = tn::profiles(&ctx).into_iter().find(|p| p.name == rest[1]) else {
                return fail(format!("no profile {}: see `ctrlpanel tune profiles`", util::sanitize(&rest[1])));
            };
            match tn::apply_profile_plan(&ctx, &rows, &p, true) {
                Ok(plan) => apply(&engine(), &plan, o),
                Err(e) => fail(e),
            }
        }
        (Some("buffers"), 3) => {
            let (Ok(mbit), Ok(rtt)) = (rest[1].parse::<u64>(), rest[2].parse::<u64>()) else {
                return fail("usage: ctrlpanel tune buffers MBIT RTT_MS  (e.g. 10000 50)".into());
            };
            let (bdp, ch) = match tn::bdp_changes(mbit, rtt) {
                Ok(x) => x,
                Err(e) => return fail(e),
            };
            if ch.is_empty() {
                println!("{mbit} Mbit/s at {rtt} ms needs {:.1} MiB of buffer: the kernel's defaults already cover it", bdp as f64 / 1_048_576.0);
                return ExitCode::SUCCESS;
            }
            let pairs: Vec<(usize, String)> = ch.iter().filter_map(|(k, v)| tn::knob_by_id(k).map(|i| (i, v.clone()))).collect();
            match tn::set_many_plan(&ctx, &rows, &pairs, true, &format!("TCP buffers for {mbit} Mbit/s at {rtt} ms (bandwidth-delay product {:.0} MiB)", bdp as f64 / 1_048_576.0)) {
                Ok(mut p) => {
                    p.notes.push(format!("values from ESnet's host tuning cases ({})", tn::ESNET));
                    apply(&engine(), &p, o)
                }
                Err(e) => fail(e),
            }
        }
        (Some(x @ ("suggest" | "apply" | "set" | "profiles" | "profile" | "buffers")), _) => fail(format!("wrong number of arguments for tune {x}; see `ctrlpanel --help`")),
        (Some(x), _) => fail(format!("unknown tune command {}; see `ctrlpanel --help`", util::sanitize(x))),
    }
}

/// List the checks; with --markdown, as the tables in the docs, with their CIS and STIG
/// references.
fn list_checks(o: &Opts) -> ExitCode {
    let cat = catalog::all();
    if o.markdown {
        let mut last = None;
        for c in &cat {
            if last != Some(c.category) {
                println!("\n### {}\n", c.category.title());
                println!("| ID | Check | Sev | Fix | CIS U24 | STIG U24 | CIS D12 | CIS R9 | STIG R9 | Also |");
                println!("|---|---|---|---|---|---|---|---|---|---|");
                last = Some(c.category);
            }
            let fix = if !c.has_fix() { "guidance" } else if c.bulk { "auto" } else { "auto, single" };
            let r = &c.refs;
            // A | inside a reference would end the table cell.
            let cell = |s: &str| if s.is_empty() { "".to_string() } else { s.replace('|', "/") };
            println!(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                c.id,
                c.title,
                c.severity.label(),
                fix,
                cell(r.cis_u24),
                cell(r.stig_u24),
                cell(r.cis_d12),
                cell(r.cis_r9),
                cell(r.stig_r9),
                cell(r.other)
            );
        }
        println!("\n{} checks.", cat.len());
    } else {
        for c in &cat {
            println!("{:<26} {:<7} {}", c.id, c.severity.label(), c.title);
        }
    }
    ExitCode::SUCCESS
}

// ------------------------------------------------------------------------------- startup

/// Apply a plan, or print why there is none and exit 1.
fn plan_or_fail(r: Result<Plan, String>, o: &Opts) -> ExitCode {
    match r {
        Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

/// A discovered app, named by its id, its package, or one of its units (with or without
/// ".service").
fn find_app(d: &Distro, id: Option<&String>) -> Result<sys::apps::App, String> {
    let id = id.ok_or("name an app: `ctrlpanel apps` lists them")?;
    let apps = sys::apps::discover(&Ctx::system(d.family));
    apps.iter()
        .find(|a| &a.id == id || a.package.split(", ").any(|p| p == id) || a.units.iter().any(|u| u.name == *id || u.name.trim_end_matches(".service") == id))
        .cloned()
        .ok_or_else(|| format!("no app {}: `ctrlpanel apps` lists them ({})", util::sanitize(id), apps.iter().map(|a| a.id.as_str()).collect::<Vec<_>>().join(", ")))
}

/// `apps stats`: the headline figures, what was found (worst first, each with its rule), the
/// lists, where it was all read from, and what could be set up.
fn print_stats(a: &sys::apps::App, x: &sys::appstats::Sample) {
    use sys::appstats::Level;
    let color = |l: Level| match l {
        Level::Crit => "1;31",
        Level::Warn => "33",
        Level::Note => "36",
        Level::Ok => "32",
    };
    println!("{} ({})", paint(&a.title, "1"), a.id);
    for g in &x.signals {
        println!("  {:<18} {}", g.label, if g.level > Level::Ok { paint(&g.text, color(g.level)) } else { g.text.clone() });
    }
    if !x.insights.is_empty() {
        println!();
    }
    for i in &x.insights {
        println!("  {} {}", paint(&format!("{:<5}", i.level.label()), color(i.level)), i.what);
        if i.level > Level::Ok {
            println!("        {}", paint(&i.why, "2"));
        }
        println!("        {}", paint(&format!("rule: {}", i.rule), "2"));
    }
    for l in x.lists.iter().filter(|l| !l.rows.is_empty()) {
        println!("\n{}", paint(&l.title, "1"));
        let w: Vec<usize> = (0..l.cols.len()).map(|c| l.rows.iter().map(|r| r.cells.get(c).map_or(0, |v| v.chars().count())).chain([l.cols[c].len()]).max().unwrap_or(0).min(48)).collect();
        let line = |cells: Vec<String>| cells.iter().enumerate().map(|(i, c)| format!("{:<1$}", util::ellipsize(c, w[i]), w[i])).collect::<Vec<_>>().join("  ").trim_end().to_string();
        println!("  {}", paint(&line(l.cols.clone()), "2"));
        for r in l.rows.iter().take(25) {
            let t = line(r.cells.clone());
            println!("  {}", if r.level > Level::Ok { paint(&t, color(r.level)) } else { t });
        }
        if l.rows.len() > 25 {
            println!("  {}", paint(&format!("... {} more (--json has them all)", l.rows.len() - 25), "2"));
        }
    }
    for e in &x.errors {
        println!("\n{}", paint(&format!("! {e}"), "33"));
    }
    for o in &x.offers {
        println!("{}", paint(&format!("+ {} (ctrlpanel apps setup {} {}: {})", o.what, a.id, o.id, o.cost), "36"));
    }
    println!("\n{}", paint(&format!("read from: {}", x.sources.join("; ")), "2"));
    let acts = sys::appstats::actions(&a.id);
    if !acts.is_empty() {
        println!("{}", paint(&format!("actions (ctrlpanel apps act {} ACTION ROW): {}", a.id, acts.iter().map(|(n, _, w)| format!("{n}: {w}")).collect::<Vec<_>>().join("; ")), "2"));
    }
}

/// The apps subcommands: list, show, check, reload and edit.
fn apps_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    match rest.first().map(String::as_str) {
        None | Some("list") => {
            let apps = sys::apps::discover(&Ctx::system(d.family));
            if o.json {
                println!("{}", serde_json::to_string_pretty(&apps).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if apps.is_empty() {
                println!("no apps found (no running or enabled services with their own configuration)");
            }
            for a in &apps {
                let state = match a.state() {
                    "running" => paint("running  ", "32"),
                    "on demand" => paint("on demand", "36"),
                    s => paint(&format!("{s:<9}"), "2"),
                };
                let changed = a.confs.iter().filter(|c| c.changed == Some(true)).count();
                let check = Some(a.checks().iter().map(|v| v.join(" ")).collect::<Vec<_>>().join(", ")).filter(|c| !c.is_empty()).unwrap_or_else(|| "-".into());
                println!("{} {:<26} {}  {} {}  {} files ({changed} changed)  check: {check}", paint(&format!("{:<20}", a.id), "36"), a.title, state, a.package, a.version, a.confs.len());
            }
            ExitCode::SUCCESS
        }
        Some("show") => {
            let a = match find_app(d, rest.get(1)) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let ports = sys::apps::ports(&a);
            if o.json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({"app": a, "ports": ports})).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            println!("{} ({})  {} {}", paint(&a.title, "1"), a.id, a.package, a.version);
            for u in &a.units {
                println!("  {:<28} {} ({}) {}  {}", u.name, u.active, u.sub, u.enabled, u.argv);
            }
            println!("  listening: {}", if ports.is_empty() { "nothing".to_string() } else { ports.join(", ") });
            for c in &a.confs {
                let state = match (c.missing, c.changed) {
                    (true, _) => paint(&format!("{:<14}", "missing"), "31"),
                    (_, Some(true)) => paint(&format!("{:<14}", "changed"), "33"),
                    _ => format!("{:<14}", c.origin.label()),
                };
                let link = c.link.as_ref().map(|t| format!(" -> {t}")).unwrap_or_default();
                println!("  {state} {}{link}", c.path);
            }
            ExitCode::SUCCESS
        }
        Some("stats") => {
            let a = match find_app(d, rest.get(1)) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let secs = match rest.get(2).map(|s| s.parse::<f64>()) {
                None => 2.0,
                Some(Ok(s)) if (0.0..=60.0).contains(&s) => s,
                _ => return fail("usage: ctrlpanel apps stats APP [SECONDS] [--json]  (SECONDS: 0 to 60, between the two reads rates come from)".into()),
            };
            // two reads: counters become rates, and the checks see what changed in between
            let mut sess = sys::appstats::Session::default();
            let _ = sys::appstats::read(&a, &mut sess);
            std::thread::sleep(std::time::Duration::from_secs_f64(secs));
            let x = sys::appstats::read(&a, &mut sess);
            if o.json {
                println!("{}", serde_json::to_string_pretty(&x).unwrap_or_default());
            } else {
                print_stats(&a, &x);
            }
            if x.level() == sys::appstats::Level::Crit { ExitCode::from(2) } else { ExitCode::SUCCESS }
        }
        Some(verb @ ("act" | "setup")) => {
            let a = match find_app(d, rest.get(1)) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let Some(what) = rest.get(2) else {
                let acts = sys::appstats::actions(&a.id);
                return fail(if verb == "act" {
                    if acts.is_empty() { format!("{} has no actions", a.title) } else { format!("usage: ctrlpanel apps act {} ACTION [ROW]; actions: {}", a.id, acts.iter().map(|(n, l, w)| format!("{n}{} ({w})", if l.is_empty() { String::new() } else { format!(" on {l}") })).collect::<Vec<_>>().join("; ")) }
                } else {
                    format!("usage: ctrlpanel apps setup {} status-page|control  (what `apps stats` offers)", a.id)
                });
            };
            if !util::is_root() && !o.dry {
                return fail("this needs root (try --dry-run to preview)".into());
            }
            let mut sess = sys::appstats::Session::default();
            // the read finds the app's socket, login and status page
            let _ = sys::appstats::read(&a, &mut sess);
            let plan = if verb == "act" { sys::appstats::action_plan(&a, what, rest.get(3).map_or("", String::as_str), &sess) } else { sys::appstats::offer_plan(&a, what, &sess) };
            plan_or_fail(plan, o)
        }
        Some("check") => {
            let a = match find_app(d, rest.get(1)) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let checks = a.checks();
            if checks.is_empty() {
                return fail(format!("{} has no configuration check command", a.title));
            }
            if o.dry {
                return dry(&format!("run {}", checks.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join(", then ")));
            }
            // Some checks need runtime state to exist first (sshd -t needs /run/sshd).
            sys::apps::prepare(&a);
            let mut ok = true;
            for argv in checks {
                let r = util::run_owned(&argv);
                print!("{}", r.out);
                eprint!("{}", r.err);
                println!("{}: {}", argv.join(" "), if r.ok() { "OK" } else { "FAILED" });
                ok &= r.ok();
            }
            if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        Some("reload") => {
            let a = match find_app(d, rest.get(1)) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            if !util::is_root() && !o.dry {
                return fail("reloading needs root (try --dry-run to preview)".into());
            }
            apply(&Engine::new(fsys::Root::default(), o.dry), &sys::apps::service_plan(&a, "reload"), o)
        }
        Some("edit") => {
            let a = match find_app(d, rest.get(1)) {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let Some(path) = rest.get(2) else { return fail("usage: ctrlpanel apps edit APP FILE".into()) };
            // Only the app's own configuration files, or a new file in one of its directories.
            let known = a.confs.iter().any(|c| &c.path == path);
            if !known && a.new_file_path(path, "").is_err() {
                return fail(format!("{} isn't one of {}'s configuration files or in its directories ({}); `ctrlpanel apps show {}` lists them", util::sanitize(path), a.title, a.dirs.join(", "), a.id));
            }
            // Private keys and other secrets are never opened, as they are never shown in the panel.
            if sys::apps::secret(path) {
                return fail(format!("{} looks like a private key or secret; edit it outside ctrlpanel", util::sanitize(path)));
            }
            if !util::is_root() && !o.dry {
                return fail("editing needs root (try --dry-run to preview)".into());
            }
            let root = fsys::Root::default();
            let (initial, existed) = match root.read(path) {
                Ok(b) => match String::from_utf8(b) {
                    Ok(t) => (t, true),
                    Err(_) => return fail(format!("{} isn't UTF-8 text", util::sanitize(path))),
                },
                Err(_) => (String::new(), false),
            };
            match editor::edit(path, &initial) {
                Ok(Some(new)) => apply(&Engine::new(root, o.dry), &sys::apps::edit_plan(&a, path, &new, existed), o),
                Ok(None) => {
                    println!("no changes");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        Some(other) => fail(format!("unknown apps command {}; see `ctrlpanel --help`", util::sanitize(other))),
    }
}

/// The autofs subcommands: list, add-dir, add, add-direct, remove and start.
fn autofs_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::autofs;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let st = autofs::read(&ctx);
    let verb = rest.first().map(String::as_str);
    let arg = |i: usize| rest.get(i).map(String::as_str).unwrap_or("");
    if !matches!(verb, None | Some("list")) && !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel autofs {} needs root (try --dry-run to preview)", util::sanitize(verb.unwrap_or(""))));
    }
    if !st.installed && !matches!(verb, None | Some("list")) {
        return fail(if d.family == Family::Arch { "autofs isn't installed: on Arch it is only in the AUR, which pacman doesn't use" } else { "autofs isn't installed (ctrlpanel pkg install autofs)" }.into());
    }
    let point = |m: &str| st.points.iter().find(|p| p.mount == m.trim_end_matches('/')).cloned().ok_or_else(|| format!("{} isn't an automount point; `ctrlpanel autofs` lists them", util::sanitize(m)));
    let plan = match verb {
        None | Some("list") => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if !st.installed {
                println!("autofs isn't installed");
                return ExitCode::SUCCESS;
            }
            println!("autofs {}, {}", if st.active { "running" } else { "not running" }, if st.enabled { "starts at boot" } else { "doesn't start at boot" });
            for w in &st.warnings {
                println!("{} {w}", paint("!", "33"));
            }
            for p in &st.points {
                println!("{:<24} {:<28} {:<12} {}{}", p.mount, p.map, p.source, p.file, if p.options.is_empty() { String::new() } else { format!("  ({})", p.options) });
                for e in st.entries.iter().filter(|e| p.source == "file" && e.map == p.map_file) {
                    let key = if p.mount == "/-" { e.key.clone() } else { format!("{}/{}", p.mount, e.key) };
                    println!("  {key:<32} {:<36} {}", e.location, e.options);
                }
            }
            return ExitCode::SUCCESS;
        }
        Some("add-dir") if rest.len() <= 4 => autofs::add_point_plan(&ctx, &st, arg(1), arg(2), arg(3)),
        Some("add") if rest.len() <= 5 => point(arg(1)).and_then(|p| autofs::add_entry_plan(&ctx, &st, Some(&p), arg(2), arg(4), arg(3))),
        Some("add-direct") if rest.len() <= 4 => autofs::add_entry_plan(&ctx, &st, None, arg(1), arg(3), arg(2)),
        Some("remove") if rest.len() <= 3 => point(arg(1)).and_then(|p| match rest.get(2) {
            None => autofs::remove_point_plan(&ctx, &st, &p),
            Some(k) => {
                let e = st.entries.iter().find(|e| e.map == p.map_file && e.key == *k).cloned().ok_or_else(|| format!("{} has no {}", p.mount, util::sanitize(k)))?;
                autofs::remove_entry_plan(&ctx, &st, &e)
            }
        }),
        Some("start") => autofs::service_plan(&st),
        Some(v @ ("add-dir" | "add" | "add-direct" | "remove")) => Err(format!("too many arguments for autofs {v}; see `ctrlpanel --help`")),
        Some(other) => Err(format!("unknown autofs command {}; see `ctrlpanel --help`", util::sanitize(other))),
    };
    plan_or_fail(plan, o)
}

/// The raid subcommands: list, check, repair, idle, remove, add, conf, monitor and schedule.
fn raid_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::mdraid;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let st = mdraid::read(&ctx);
    let verb = rest.first().map(String::as_str);
    let arg = |i: usize| rest.get(i).map(String::as_str).unwrap_or("");
    if !matches!(verb, None | Some("list")) && !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel raid {} needs root (try --dry-run to preview)", util::sanitize(verb.unwrap_or(""))));
    }
    if !st.installed && !matches!(verb, None | Some("list")) {
        return fail("mdadm isn't installed (ctrlpanel pkg install mdadm)".into());
    }
    let plan = match verb {
        None | Some("list") => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if st.arrays.is_empty() {
                println!("no software RAID (md) arrays{}", if st.installed { "" } else { "; mdadm isn't installed" });
                return ExitCode::SUCCESS;
            }
            for a in &st.arrays {
                let h = a.health();
                let color = if a.trouble() { "31" } else if h == "ok" { "32" } else { "33" };
                let mut extra = Vec::new();
                if let Some(k) = a.speed_kib {
                    extra.push(format!("{k} KiB/s"));
                }
                if !a.finish.is_empty() {
                    extra.push(format!("done in {}", a.finish));
                }
                if a.mismatch > 0 {
                    extra.push(format!("{} sectors mismatched", a.mismatch));
                }
                println!("{:<7} {:<7} {} {:<10} {}{}  {}", a.name, a.level, paint(&format!("{h:<22}"), color), util::fmt_bytes(a.size), if a.label.is_empty() { String::new() } else { format!("{}  ", a.label) }, if a.in_conf { "in mdadm.conf" } else { "not in mdadm.conf" }, extra.join(", "));
                for m in &a.members {
                    let r = m.role();
                    let c = match r.as_str() {
                        "faulty" => "31",
                        "active" => "32",
                        _ => "33",
                    };
                    println!("  {:<12} {} {}{}", m.dev, paint(&format!("{r:<11}"), c), m.slot.map(|s| format!("slot {s}")).unwrap_or_default(), if m.errors > 0 { format!("  {} read errors corrected", m.errors) } else { String::new() });
                }
            }
            println!();
            println!("monitor   {}", st.monitor.as_deref().unwrap_or("not running (ctrlpanel raid monitor)"));
            println!("checked   {}", st.scrub.as_deref().unwrap_or("not on a schedule (ctrlpanel raid schedule)"));
            println!("conf      {}{}", st.conf, if st.conf_exists { "" } else { " (doesn't exist)" });
            return ExitCode::SUCCESS;
        }
        Some(a @ ("check" | "repair" | "idle")) if rest.len() == 2 => mdraid::find(&st, arg(1)).and_then(|x| mdraid::action_plan(x, a)),
        Some("remove") if rest.len() == 3 => mdraid::find(&st, arg(1)).and_then(|x| mdraid::remove_plan(x, arg(2))),
        Some("add") if rest.len() == 3 => mdraid::find(&st, arg(1)).and_then(|x| mdraid::add_plan(&ctx, &st, x, arg(2))),
        Some("conf") if rest.len() == 1 => mdraid::conf_plan(&ctx, &st),
        Some("monitor") if rest.len() == 1 => mdraid::monitor_plan(&ctx, &st),
        Some("schedule") if rest.len() == 1 => mdraid::scrub_plan(&ctx, &st),
        Some(v @ ("check" | "repair" | "idle" | "remove" | "add" | "conf" | "monitor" | "schedule")) => Err(format!("wrong arguments for raid {v}; see `ctrlpanel --help`")),
        Some(other) => Err(format!("unknown raid command {}; see `ctrlpanel --help`", util::sanitize(other))),
    };
    plan_or_fail(plan, o)
}

/// The backups subcommands: list, run, enable, disable.
fn backups_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::backups::{self, Health};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let st = backups::read(&ctx);
    let verb = rest.first().map(String::as_str);
    let arg = rest.get(1).map(String::as_str).unwrap_or("");
    if !matches!(verb, None | Some("list")) && !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel backups {} needs root (try --dry-run to preview)", util::sanitize(verb.unwrap_or(""))));
    }
    let plan = match verb {
        None | Some("list") => {
            if o.json {
                // with each job's health, as judged now
                let now = util::now_epoch();
                let mut v = serde_json::to_value(&st).unwrap_or_default();
                if let Some(jobs) = v.get_mut("jobs").and_then(|j| j.as_array_mut()) {
                    for (jv, j) in jobs.iter_mut().zip(&st.jobs) {
                        let (h, why) = j.health(now);
                        jv["health"] = serde_json::json!(h);
                        jv["why"] = serde_json::json!(why);
                    }
                }
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if st.jobs.is_empty() {
                println!("no backup job found: looked for systemd services and timers, and cron entries, that run {}, or are named backup", backups::TOOLS.iter().map(|t| t.bin).collect::<Vec<_>>().join(", "));
                return ExitCode::SUCCESS;
            }
            let now = util::now_epoch();
            let ago = |t: Option<u64>| t.map(|t| format!("{} ago", util::fmt_duration(now.saturating_sub(t)))).unwrap_or_else(|| "none".into());
            for j in &st.jobs {
                let (h, why) = j.health(now);
                let (word, color) = match h {
                    Health::Failing => ("failed", "31"),
                    Health::Overdue => ("overdue", "33"),
                    Health::Off => ("off", "33"),
                    Health::Unknown if j.running => ("running", "36"),
                    Health::Unknown => ("no result", "2"),
                    Health::Ok => ("ok", "32"),
                };
                println!("{} {}  {}{}", paint(&format!("{word:<10}"), color), j.name, j.tool, if j.kind == backups::Kind::Snapshot { " (snapshots on this machine)" } else { "" });
                println!("  {why}");
                println!("  schedule {}{}  last success {}{}", if j.schedule.is_empty() { "-" } else { &j.schedule }, if j.timer.is_empty() { String::new() } else { format!(" ({})", j.timer) }, ago(j.last_ok), j.next.filter(|n| *n > now).map(|n| format!("  next in {}", util::fmt_duration(n - now))).unwrap_or_default());
                println!("  to {}", j.where_to());
                if !j.note.is_empty() && !j.idle {
                    println!("  {}", j.note);
                }
            }
            if st.systemd && !st.journal {
                println!("{}", paint("(results come from the journal: run as root to see them)", "2"));
            }
            return ExitCode::SUCCESS;
        }
        Some("run") if rest.len() == 2 => backups::find(&st, arg).and_then(|j| backups::run_plan(j, st.systemd)),
        Some(v @ ("enable" | "disable")) if rest.len() == 2 => backups::find(&st, arg).and_then(|j| backups::timer_plan(j, v == "enable", sys::systemd::unit_now(&util::run, &j.timer))),
        Some(v @ ("run" | "enable" | "disable")) => Err(format!("wrong arguments for backups {v}; see `ctrlpanel --help`")),
        Some(other) => Err(format!("unknown backups command {}; see `ctrlpanel --help`", util::sanitize(other))),
    };
    plan_or_fail(plan, o)
}

/// Log forwarding (sys::logfwd): what sends logs off the machine, and rsyslog forwards and the
/// journal's upload set up by the panel.
fn logs_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::logfwd::{self, Proto};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let Some((&"forward", words)) = words.split_first() else {
        return fail("usage: ctrlpanel logs forward [add|remove|upload|test] ...; see `ctrlpanel --help`".into());
    };
    let changes = matches!(words, ["add" | "remove" | "upload", ..]);
    if changes && !util::is_root() && !o.dry {
        return fail("changing where logs are sent needs root (try --dry-run to preview)".into());
    }
    let ctx = Ctx::system(d.family);
    let st = logfwd::read(&ctx);
    let plan = match words {
        [] | ["list"] => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                for l in logfwd::describe(&st) {
                    println!("{l}");
                }
            }
            return ExitCode::SUCCESS;
        }
        ["test"] if o.dry => return dry("log a test message (user.notice, tag ctrlpanel), which goes wherever the logs are sent"),
        ["test"] => {
            return match logfwd::send_test() {
                Ok(m) => {
                    println!("logged: {m}");
                    println!("look for it on the collector; here it is in the journal (journalctl -t ctrlpanel)");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            };
        }
        ["add", target, more @ ..] if more.len() <= 2 => {
            // HOST, HOST:PORT, [IPv6]:PORT; a bare IPv6 address has no port
            let (host, port) = match target.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') || h.ends_with(']') => match p.parse::<u16>() {
                    Ok(p) => (h, Some(p)),
                    Err(_) => return fail(format!("{}: the port is a number", util::sanitize(target))),
                },
                _ => (*target, None),
            };
            let proto = match more.first() {
                None => Proto::Tcp,
                Some(w) => match Proto::parse(w) {
                    Some(p) => p,
                    None => return fail(format!("{}: udp, tcp or tls", util::sanitize(w))),
                },
            };
            logfwd::add_plan(&ctx, &st, host, port, proto, more.get(1).copied().unwrap_or(""))
        }
        ["remove", what] => logfwd::remove_plan(&st, what),
        ["upload", url] => logfwd::upload_plan(&ctx, &st, url, "", "", ""),
        ["upload", url, key, cert, ca] => logfwd::upload_plan(&ctx, &st, url, key, cert, ca),
        _ => Err("usage: ctrlpanel logs forward [list] | add HOST[:PORT] [udp|tcp|tls] [CAFILE] | remove HOST|journal | upload URL [KEY CERT CA] | test".into()),
    };
    plan_or_fail(plan, o)
}

/// Shares (sys::shares): NFS exports and Samba shares served here, Samba passwords, and other
/// machines' shares mounted here.
fn shares_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::shares::{self, Level};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let changes = !matches!(words.as_slice(), [] | ["list"]);
    if changes && !util::is_root() && !o.dry {
        return fail("changing shares needs root (try --dry-run to preview)".into());
    }
    let ctx = Ctx::system(d.family);
    let mut st = shares::read(&ctx);
    if let ["remount", ..] = words.as_slice() {
        // only whether the server answers: a check of the mount itself would leave this process
        // waiting in a statfs on it, and the reconnect's umount -f would find it busy
        shares::check_servers(&mut st);
    } else {
        // whether each mounted share answers (2 s each at most: a dead server doesn't hang this)
        let health = shares::check_mounts(&st.mounts);
        shares::apply_health(&mut st, &health);
    }
    let access = |w: Option<&&str>| match w.copied() {
        None | Some("ro") => Ok(false),
        Some("rw") => Ok(true),
        Some(x) => Err(format!("{}: rw or ro", util::sanitize(x))),
    };
    let plan = match words.as_slice() {
        [] | ["list"] => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            println!("{}", paint(&format!("NFS: {}", if !st.nfs { "server not installed".to_string() } else { format!("server {}", if st.nfs_active { "running" } else { "not running" }) }), "1"));
            for e in &st.exports {
                println!("  {:<28} {:<20} {:<40} {}{}{}", e.path, e.client, e.access(), e.place, if e.live { "" } else { "  (not exported now)" }, if e.ours { "  (ctrlpanel)" } else { "" });
            }
            println!("{}", paint(&format!("SMB: {}", if !st.smb { "Samba not installed".to_string() } else { format!("{} {}", st.smb_unit, if st.smb_active { "running" } else { "not running" }) }), "1"));
            for s in &st.shares {
                println!("  [{}] {:<24} {:<36} {}{}", s.name, s.path, s.access(), if s.valid_users.is_empty() { "any Samba user".to_string() } else { s.valid_users.clone() }, if s.ours { "  (ctrlpanel)" } else { "" });
            }
            if let Some(u) = &st.smb_users {
                println!("  Samba passwords: {}", if u.is_empty() { "none".to_string() } else { u.join(", ") });
            }
            println!("{}", paint("Mounted from other machines", "1"));
            for m in &st.mounts {
                let state = match (&m.answer, m.server_up) {
                    (Some(sys::storage::Answer::Yes), _) => "mounted, answering".to_string(),
                    (Some(a), up) => format!("mounted, {}{}", a.label(), match up { Some(false) => ", server down", Some(true) => ", server up", None => "" }),
                    (None, _) => (if m.mounted { "mounted" } else { "not mounted" }).to_string(),
                };
                println!("  {:<5} {:<30} {:<24} {}{}{}", m.kind.to_uppercase(), m.source, m.target, state, if m.fstab { ", in fstab" } else { "" }, if m.ours { "  (ctrlpanel)" } else { "" });
            }
            for w in &st.warnings {
                let c = match w.level {
                    Level::Risk => "31",
                    Level::Broken => "33",
                    Level::Note => "36",
                };
                println!("{}  {}: {}", paint(&format!("{:<6}", format!("{:?}", w.level).to_lowercase()), c), w.about, w.text);
            }
            // 2: a risk, or a mounted share that doesn't answer (for a monitoring script)
            let down = st.mounts.iter().any(|m| m.answer.as_ref().is_some_and(|a| *a != sys::storage::Answer::Yes));
            return if down || st.warnings.iter().any(|w| w.level == Level::Risk) { ExitCode::from(2) } else { ExitCode::SUCCESS };
        }
        ["nfs", "add", path, clients, more @ ..] if more.len() <= 2 => match access(more.first()) {
            Ok(rw) => shares::nfs_add_plan(&ctx, &st, path, clients, rw, more.get(1).copied().unwrap_or("")),
            Err(e) => Err(e),
        },
        ["nfs", "remove", path] => shares::nfs_remove_plan(&ctx, &st, path, None),
        ["nfs", "remove", path, client] => shares::nfs_remove_plan(&ctx, &st, path, Some(client)),
        ["smb", "add", name, path, more @ ..] if more.len() <= 2 => match access(more.first()) {
            Ok(rw) => {
                let who = more.get(1).copied().unwrap_or("");
                shares::smb_add_plan(&ctx, &st, name, path, rw, if who == "guest" { "" } else { who }, who == "guest")
            }
            Err(e) => Err(e),
        },
        ["smb", "remove", name] => shares::smb_remove_plan(&ctx, &st, name),
        ["smb", "password", user] => shares::smb_password_plan(&ctx, &st, user),
        ["mount", kind @ ("nfs" | "smb"), source, target, more @ ..] if more.len() <= 2 => shares::mount_plan(&ctx, &st, kind, source, target, more.first().copied().unwrap_or(""), more.get(1).copied().unwrap_or("")),
        ["unmount", target] => shares::unmount_plan(&ctx, &st, target),
        ["remount", target] => shares::remount_plan(&st, target),
        _ => Err("usage: ctrlpanel shares [list] | nfs add PATH CLIENTS [rw|ro] [OPTIONS] | nfs remove PATH [CLIENT] | smb add NAME PATH [rw|ro] [USERS|guest] | smb remove NAME | smb password USER | mount nfs HOST:/PATH DIR | mount smb //HOST/SHARE DIR [USER|guest] [OWNER] | unmount DIR | remount DIR".into()),
    };
    plan_or_fail(plan, o)
}

/// The btrfs subcommands: list, scrub, scrub-cancel, balance, snapshot, delete and reset.
fn btrfs_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::btrfs;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let st = btrfs::read(&ctx);
    let verb = rest.first().map(String::as_str);
    let arg = |i: usize| rest.get(i).map(String::as_str).unwrap_or("");
    if !matches!(verb, None | Some("list")) && !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel btrfs {} needs root (try --dry-run to preview)", util::sanitize(verb.unwrap_or(""))));
    }
    if !st.installed && !matches!(verb, None | Some("list")) {
        return fail("the btrfs command isn't installed (ctrlpanel pkg install btrfs-progs)".into());
    }
    let plan = match verb {
        None | Some("list") => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if st.filesystems.is_empty() {
                println!("no mounted btrfs file system");
                return ExitCode::SUCCESS;
            }
            let now = util::now_epoch();
            for f in &st.filesystems {
                let errs = f.errors();
                let space = f.space_trouble();
                let (word, color) = match (&errs.is_empty(), &space) {
                    (false, _) => ("errors", "31"),
                    (true, Some((true, _))) => ("full", "31"),
                    (true, Some((false, _))) => ("check space", "33"),
                    _ => ("ok", "32"),
                };
                println!("{} {:<12} {}  {}", paint(&format!("{word:<11}"), color), f.name(), f.mounts.iter().map(|(m, s)| format!("{m} ({s})")).collect::<Vec<_>>().join(", "), f.uuid);
                println!("  size {}  unallocated {}  data {} of {} ({:.0}%)  metadata {} of {} ({:.0}%)", util::fmt_bytes(f.size), util::fmt_bytes(f.unallocated), util::fmt_bytes(f.data.used), util::fmt_bytes(f.data.total), f.data.fill() * 100.0, util::fmt_bytes(f.metadata.used), util::fmt_bytes(f.metadata.total), f.metadata.fill() * 100.0);
                if let Some((_, what)) = &space {
                    println!("  {}", paint(what, color));
                }
                for dv in &f.devices {
                    let bad: Vec<String> = dv.errors.iter().filter(|e| e.1 > 0).map(|(k, n)| format!("{k} {n}")).collect();
                    println!("  device {} {:<14} {}{}", dv.devid, if dv.path.is_empty() { "?" } else { &dv.path }, util::fmt_bytes(dv.size), if dv.missing { paint("  MISSING", "31") } else if bad.is_empty() { String::new() } else { paint(&format!("  {}", bad.join(", ")), "31") });
                }
                let scrub = match f.scrub.status.as_str() {
                    "" => "unknown (needs root)".to_string(),
                    "never" => "never scrubbed".to_string(),
                    "running" => format!("running, {:.1}%", f.scrub.percent.unwrap_or(0.0)),
                    s => format!("{s} {}{}: {}", f.scrub.started, f.scrub_age_days(now).map(|d| format!(" ({d} days ago)")).unwrap_or_default(), f.scrub.summary),
                };
                println!("  scrub {scrub}");
                if !f.balance.is_empty() {
                    println!("  {}", f.balance);
                }
                for s in f.subvols.iter().filter(|s| s.snapshot) {
                    println!("  snapshot {}{}{}", if s.at.is_empty() { &s.path } else { &s.at }, if s.readonly { " (read-only)" } else { "" }, if s.created.is_empty() { String::new() } else { format!("  {}", s.created) });
                }
            }
            return ExitCode::SUCCESS;
        }
        Some(v @ ("scrub" | "scrub-cancel")) if rest.len() == 2 => btrfs::find(&st, arg(1)).and_then(|f| btrfs::scrub_plan(f, v == "scrub")),
        Some("balance") if rest.len() <= 3 && rest.len() >= 2 => match arg(2) {
            "" => btrfs::find(&st, arg(1)).and_then(|f| btrfs::balance_plan(f, 50)),
            u => u.trim_end_matches('%').parse::<u32>().map_err(|_| format!("USAGE: a percentage, not {}", util::sanitize(u))).and_then(|n| btrfs::find(&st, arg(1)).and_then(|f| btrfs::balance_plan(f, n))),
        },
        Some("snapshot") if rest.len() == 3 => btrfs::find(&st, arg(1)).and_then(|f| btrfs::snapshot_plan(f, arg(1), arg(2))),
        Some("delete") if rest.len() == 2 => st
            .filesystems
            .iter()
            .find(|f| f.subvols.iter().any(|s| s.at == arg(1)))
            .ok_or_else(|| format!("{} isn't a snapshot of a mounted btrfs file system (`ctrlpanel btrfs` lists them)", util::sanitize(arg(1))))
            .and_then(|f| btrfs::delete_plan(f, arg(1))),
        Some("reset") if rest.len() == 2 => btrfs::find(&st, arg(1)).and_then(btrfs::reset_plan),
        Some(v @ ("scrub" | "scrub-cancel" | "balance" | "snapshot" | "delete" | "reset")) => Err(format!("wrong arguments for btrfs {v}; see `ctrlpanel --help`")),
        Some(other) => Err(format!("unknown btrfs command {}; see `ctrlpanel --help`", util::sanitize(other))),
    };
    plan_or_fail(plan, o)
}

/// The flatpak subcommands: list, available, remote-add, remote-delete, install, remove, update
/// and unused.
fn flatpak_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::flatpak;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let Some(st) = flatpak::read(&ctx) else {
        return fail("flatpak isn't installed (ctrlpanel pkg install flatpak)".into());
    };
    let verb = rest.first().map(String::as_str);
    let arg = |i: usize| rest.get(i).map(String::as_str).unwrap_or("");
    if !matches!(verb, None | Some("list" | "available")) && !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel flatpak {} needs root (try --dry-run to preview)", util::sanitize(verb.unwrap_or(""))));
    }
    let plan = match verb {
        None | Some("list") => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if st.remotes.is_empty() && st.refs.is_empty() {
                println!("no remotes and nothing installed; add Flathub with: ctrlpanel flatpak remote-add flathub");
            }
            for r in &st.remotes {
                let flags = [(r.unsigned, "unsigned"), (r.disabled, "disabled")].iter().filter(|x| x.0).map(|x| x.1).collect::<Vec<_>>().join(", ");
                println!("remote   {:<24} {:<40} {}{}", r.name, r.url, r.installation, if flags.is_empty() { String::new() } else { format!(" ({flags})") });
            }
            for x in &st.refs {
                println!("{:<8} {:<40} {:<10} {:<12} {:<10} {:<8} {}", if x.runtime { "runtime" } else { "app" }, x.id, x.branch, x.version, x.origin, x.installation, x.size);
            }
            return ExitCode::SUCCESS;
        }
        Some("available") => {
            let Some(r) = st.remotes.iter().find(|r| r.name == arg(1)) else {
                return fail(format!("no remote {}; `ctrlpanel flatpak` lists them", util::sanitize(arg(1))));
            };
            return match flatpak::available(&ctx, r) {
                Ok(v) if o.json => {
                    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Ok(v) => {
                    for a in &v {
                        println!("{:<40} {:<10} {:<12} {}", a.id, a.branch, a.version, a.name);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            };
        }
        // `remote-add flathub` alone: Flathub's own location
        Some("remote-add") if rest.len() == 2 && arg(1) == flatpak::FLATHUB.0 => flatpak::remote_add_plan(&st, flatpak::FLATHUB.0, flatpak::FLATHUB.1, false),
        Some("remote-add") => match rest.get(3).map(String::as_str) {
            None => flatpak::remote_add_plan(&st, arg(1), arg(2), false),
            Some("unsigned") if rest.len() == 4 => flatpak::remote_add_plan(&st, arg(1), arg(2), true),
            Some(x) => Err(format!("unexpected argument {}: ctrlpanel flatpak remote-add NAME LOCATION [unsigned]", util::sanitize(x))),
        },
        Some("remote-delete") => flatpak::remote_remove_plan(&st, arg(1)),
        Some("install") => flatpak::install_plan(&st, arg(1), arg(2), arg(3)),
        Some("remove") => {
            let (id, branch) = (arg(1), arg(2));
            let found: Vec<&flatpak::Ref> = st.refs.iter().filter(|x| x.id == id && (branch.is_empty() || x.branch == branch)).collect();
            match found.as_slice() {
                [x] => flatpak::uninstall_plan(&st, x),
                [] => Err(format!("{} isn't installed; `ctrlpanel flatpak` lists what is", util::sanitize(id))),
                _ => Err(format!("{} is installed more than once: name the branch ({})", util::sanitize(id), found.iter().map(|x| x.branch.as_str()).collect::<Vec<_>>().join(", "))),
            }
        }
        Some("update") => Ok(flatpak::update_plan()),
        Some("unused") => Ok(flatpak::unused_plan()),
        Some(other) => Err(format!("unknown flatpak command {}; see `ctrlpanel --help`", util::sanitize(other))),
    };
    plan_or_fail(plan, o)
}

/// The settings `net set`/`net add` arguments ask for; what isn't given stays as it is.
fn net_args(args: &[String], cur: &sys::ifaces::Cfg) -> Result<sys::ifaces::Cfg, String> {
    let mut it = args.iter().map(String::as_str);
    let method = it.next().ok_or("give the method: dhcp or static")?;
    // Both spellings: dhcp or auto, static or manual (the words the tools themselves use).
    let dhcp = match method {
        "dhcp" | "auto" => true,
        "static" | "manual" => false,
        m => return Err(format!("the method is dhcp or static, not {}", util::sanitize(m))),
    };
    let (mut addrs, mut gw, mut dns, mut mtu) = (None::<String>, None::<String>, None::<String>, None::<String>);
    let (mut v6, mut addrs6, mut gw6) = (None::<String>, Vec::<String>::new(), String::new());
    let mut routes: Option<String> = None;
    while let Some(t) = it.next() {
        let mut val = || it.next().map(str::to_string).ok_or_else(|| format!("{t} needs a value"));
        match t {
            "gw" | "gateway" | "via" => gw = Some(val()?),
            "dns" | "nameservers" => dns = Some(val()?),
            "mtu" => mtu = Some(val()?),
            "ipv6" | "v6" => v6 = Some(val()?),
            "addr6" | "address6" => addrs6.push(val()?),
            "gw6" | "gateway6" => gw6 = val()?,
            "routes" | "route" => routes = Some(val()?),
            // A word with a : and a / is an IPv6 address; one with a / or a . an IPv4 address.
            // Several are joined with commas.
            a if a.contains(':') && a.contains('/') => addrs6.push(a.to_string()),
            a if !a.contains(':') && (a.contains('/') || a.contains('.')) => addrs = Some(addrs.map(|x| format!("{x},{a}")).unwrap_or_else(|| a.to_string())),
            other => return Err(format!("unknown argument {}: give addresses, gw, dns, mtu, ipv6, addr6, gw6 or routes", util::sanitize(other))),
        }
    }
    // "none" (or "default" for the MTU) clears a setting. What isn't given stays as it is,
    // except that switching to DHCP drops the static addresses and gateway unless given again.
    let none = |v: String, word: &str| if v == word || v == "none" { String::new() } else { v };
    let addrs = if dhcp { addrs.unwrap_or_default() } else { addrs.unwrap_or_else(|| cur.addrs.join(",")) };
    let gw = if dhcp { gw.map(|g| none(g, "none")).unwrap_or_default() } else { gw.map(|g| none(g, "none")).unwrap_or_else(|| cur.gateway.clone()) };
    let dns = dns.map(|d| none(d, "none")).unwrap_or_else(|| cur.dns.join(","));
    let mtu = mtu.map(|m| none(m, "default")).unwrap_or_else(|| cur.mtu.clone());
    // IPv6 stays as it is unless asked; IPv6 addresses or a gateway alone mean static.
    let v6 = v6.unwrap_or_else(|| if addrs6.is_empty() && gw6.is_empty() { String::new() } else { "static".into() });
    let mut c = sys::ifaces::Cfg::parse(if dhcp { "dhcp" } else { "static" }, &addrs, &gw, &dns, &mtu)?.with_v6(&v6, &addrs6.join(","), &gw6)?;
    // routes: the list given ("none" for none), else as they are
    c.routes = match routes {
        Some(r) => Some(sys::ifaces::parse_routes(&r)?),
        None => cur.routes.clone(),
    };
    Ok(c)
}

/// `net bridge|bond NAME [MEMBER...] [mode MODE] dhcp|static ...|none`: the members run up to the
/// mode or the addressing; the addressing takes `net set`'s words.
fn group_args(kind: &str, args: &[String], net: &sys::ifaces::Net) -> Result<sys::ifaces::bridge::NewGroup, String> {
    let name = args.first().ok_or_else(|| format!("name the {kind}: br0, bond0..."))?;
    let rest = &args[1..];
    let stop = |w: &str| matches!(w, "dhcp" | "auto" | "static" | "manual" | "none" | "mode");
    let n = rest.iter().position(|w| stop(w)).unwrap_or(rest.len());
    let members = rest[..n].join(" ");
    let mut rest = &rest[n..];
    let mut mode = String::new();
    if rest.first().map(String::as_str) == Some("mode") {
        mode = rest.get(1).cloned().ok_or("mode needs a value")?;
        rest = &rest[2..];
    }
    let cfg = match rest.first().map(String::as_str) {
        None => return Err(format!("give the {kind}'s own addressing: dhcp, static ADDR/PREFIX [gw IP] [dns IP], or none")),
        Some("none") if rest.len() == 1 => sys::ifaces::Cfg::default(),
        Some("none") => return Err(format!("nothing goes after none: {}", util::sanitize(&rest[1..].join(" ")))),
        Some(_) => net_args(rest, &sys::ifaces::Cfg::default())?,
    };
    sys::ifaces::bridge::new_group(net, kind, name, &members, &mode, cfg)
}

/// The net subcommands: list, show, set, add, edit, remove, up and down; bridge and bond.
fn net_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::ifaces;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    if let Some(v @ ("diagnose" | "speed" | "path" | "compare" | "lan" | "tcp" | "history")) = rest.first().map(String::as_str) {
        return netdiag_cmd(v, &rest[1..], o);
    }
    if rest.first().map(String::as_str) == Some("capture") {
        return capture_cmd(&rest[1..], o);
    }
    if rest.first().map(String::as_str) == Some("connections") {
        return connections_cmd::run(&rest[1..], o.json);
    }
    if rest.first().map(String::as_str) == Some("geoip") {
        return geoip_cmd(&rest[1..], o);
    }
    if rest.first().map(String::as_str) == Some("whois") {
        return whois_cmd(&rest[1..], o);
    }
    if let Some(v @ ("usage" | "alerts" | "monitor" | "sample" | "egress" | "metrics")) = rest.first().map(String::as_str) {
        return netmon_cmd(d, v, &rest[1..], o);
    }
    let ctx = Ctx::system(d.family);
    let links = sys::net::interfaces();
    let names: Vec<String> = links.iter().map(|i| i.name.clone()).collect();
    let net = ifaces::discover(&ctx, &names);
    // The interface this SSH session comes in on, if any: a plan that changes it says so first.
    let session = ifaces::session_iface(&links.iter().map(|i| (i.name.clone(), i.addrs.clone())).collect::<Vec<_>>());
    let find = |name: Option<&String>| -> Result<ifaces::Iface, String> {
        let n = name.ok_or("name an interface; `ctrlpanel net` lists them")?;
        net.get(n).cloned().ok_or_else(|| format!("no interface {}; `ctrlpanel net` lists them", util::sanitize(n)))
    };
    let engine = || Engine::new(fsys::Root::default(), o.dry);
    let verb = rest.first().map(String::as_str);
    if matches!(verb, Some("set" | "add" | "edit" | "remove" | "up" | "down" | "bridge" | "bond")) && !util::is_root() && !o.dry {
        return fail("changing interfaces needs root (try --dry-run to preview)".into());
    }
    match verb {
        None | Some("list") => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&net).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if !net.tools.is_empty() {
                println!("configured by {}; new configurations go to {}", net.tools.join(", "), net.default.label());
            }
            if !net.pending.is_empty() {
                println!("{}", paint(&net.pending, "33"));
            }
            for (l, i) in links.iter().zip(&net.ifaces) {
                let owner = if i.via.is_empty() { i.owner.label().to_string() } else { format!("{} → {}", i.owner.label(), i.via) };
                let cfg = ifaces::bridge::config_text(i);
                println!("{} {:<8} {:<26} {:<13} {:<36} {}", paint(&format!("{:<14}", i.name), "36"), l.state, owner, cfg, l.addrs.join(" "), i.file);
            }
            ExitCode::SUCCESS
        }
        Some("show") => {
            let i = match find(rest.get(1)) {
                Ok(i) => i,
                Err(e) => return fail(e),
            };
            if o.json {
                println!("{}", serde_json::to_string_pretty(&i).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            println!("{} ({}{})", paint(&i.name, "1"), i.owner.label(), if i.via.is_empty() { String::new() } else { format!(" → {}", i.via) });
            for (k, v) in [("id", i.id.clone()), ("profile", i.profile.clone()), ("kind", i.kind.clone()), ("file", i.file.clone()), ("state", i.state.clone()), ("locked", i.block.clone())] {
                if !v.is_empty() && !(k == "id" && v == i.name) {
                    println!("  {k:<8} {v}");
                }
            }
            if let Some(c) = &i.cfg {
                println!("  ipv4     {} {} gateway {} dns {} mtu {}", c.summary(), c.addrs.join(","), if c.gateway.is_empty() { "-" } else { &c.gateway }, if c.dns.is_empty() { "-".into() } else { c.dns.join(",") }, if c.mtu.is_empty() { "default" } else { &c.mtu });
                match &c.routes {
                    Some(r) if !r.is_empty() => println!("  routes   {}", ifaces::routes_text(r)),
                    None => println!("  routes   set in the file, with settings the panel doesn't model"),
                    _ => {}
                }
            }
            for (k, v) in ifaces::bridge::group_rows(&i) {
                println!("  {k:<8} {v}");
            }
            for n in &i.notes {
                println!("  · {n}");
            }
            for l in ifaces::details(&ctx, &i) {
                println!("    {l}");
            }
            ExitCode::SUCCESS
        }
        Some(v @ ("set" | "add")) => {
            let i = match find(rest.get(1)) {
                Ok(i) => i,
                Err(e) => return fail(e),
            };
            let cur = if v == "set" { i.cfg.clone().unwrap_or_default() } else { ifaces::Cfg::default() };
            let cfg = match net_args(rest.get(2..).unwrap_or(&[]), &cur) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let plan = if v == "set" { ifaces::set_plan(&ctx, &net, &i, &cfg, session.as_deref()) } else { ifaces::add_plan(&ctx, &net, &i, &cfg, session.as_deref()) };
            match plan {
                Ok(mut p) => {
                    if ifaces::gateway_outside(&cfg) {
                        p.notes.push(format!("the gateway {} is outside the networks of the addresses: it needs an on-link route", cfg.gateway));
                    }
                    apply(&engine(), &p, o)
                }
                Err(e) => fail(e),
            }
        }
        Some("edit") => {
            let i = match find(rest.get(1)) {
                Ok(i) => i,
                Err(e) => return fail(e),
            };
            let (path, initial) = match ifaces::edit_target(&ctx, &i) {
                Ok(t) => t,
                Err(e) => return fail(e),
            };
            let root = fsys::Root::default();
            let (text, existed) = match (&initial, root.read(&path)) {
                // No file behind it yet: start from the configuration edit_target suggests.
                (Some(t), _) => (t.clone(), false),
                (None, Ok(b)) => match String::from_utf8(b) {
                    Ok(t) => (t, true),
                    Err(_) => return fail(format!("{} isn't UTF-8 text", util::sanitize(&path))),
                },
                (None, Err(e)) => return fail(format!("can't read {}: {e}", util::sanitize(&path))),
            };
            match editor::edit(&path, &text) {
                Ok(Some(new)) => match ifaces::edit_plan(&ctx, &net, &i, &path, &new, existed, session.as_deref()) {
                    Ok(p) => apply(&engine(), &p, o),
                    Err(e) => fail(e),
                },
                // Saved unchanged, but the suggested configuration is new: write it as it is.
                Ok(None) if initial.is_some() => match ifaces::edit_plan(&ctx, &net, &i, &path, &text, false, session.as_deref()) {
                    Ok(p) => apply(&engine(), &p, o),
                    Err(e) => fail(e),
                },
                Ok(None) => {
                    println!("no changes");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        Some("remove") => match find(rest.get(1)).and_then(|i| ifaces::remove_plan(&ctx, &net, &i, session.as_deref())) {
            Ok(p) => apply(&engine(), &p, o),
            Err(e) => fail(e),
        },
        Some(kind @ ("bridge" | "bond")) => match group_args(kind, rest.get(1..).unwrap_or(&[]), &net).and_then(|g| ifaces::bridge::add_plan(&ctx, &net, &g, session.as_deref())) {
            Ok(p) => apply(&engine(), &p, o),
            Err(e) => fail(e),
        },
        Some(v @ ("up" | "down")) => match find(rest.get(1)).and_then(|i| ifaces::updown_plan(&net, &i, v == "up", session.as_deref())) {
            Ok(p) => apply(&engine(), &p, o),
            Err(e) => fail(e),
        },
        Some(other) => fail(format!("unknown net command {}; see `ctrlpanel --help`", util::sanitize(other))),
    }
}

/// `key value` pairs and bare flags after the positional arguments of `user add`.
fn kv_args(args: &[String], flags: &[&str]) -> Result<(std::collections::BTreeMap<String, String>, Vec<String>), String> {
    let mut map = std::collections::BTreeMap::new();
    let mut set = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if flags.contains(&a.as_str()) {
            set.push(a.clone());
        } else {
            let v = it.next().ok_or_else(|| format!("{} needs a value", util::sanitize(a)))?;
            map.insert(a.clone(), v.clone());
        }
    }
    Ok((map, set))
}

/// The netdisk subcommands: list, nbd connect|disconnect, iscsi discover|login|logout, boot.
fn netdisk_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::netdisk;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let st = netdisk::read(&ctx);
    let engine = || Engine::new(fsys::Root::default(), o.dry);
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let changes = matches!(words.as_slice(), ["nbd", "connect" | "disconnect", ..] | ["iscsi", "login" | "logout", ..] | ["boot" | "up" | "down", ..]);
    if changes && !util::is_root() && !o.dry {
        return fail("changing network disks needs root (try --dry-run to preview)".into());
    }
    let plan = match words.as_slice() {
        [] | ["list"] => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                for l in netdisk::describe(&st) {
                    println!("{l}");
                }
            }
            return ExitCode::SUCCESS;
        }
        ["nbd", "connect", host, export, more @ ..] => {
            let (kv, flags) = match kv_args(&more.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &["noboot"]) {
                Ok(x) => x,
                Err(e) => return fail(e),
            };
            if let Some(k) = kv.keys().find(|k| !matches!(k.as_str(), "port" | "device")) {
                return fail(format!("unknown argument {}: give port, device or noboot", util::sanitize(k)));
            }
            netdisk::nbd_connect_plan(&ctx, &st, host, export, kv.get("port").map(String::as_str).unwrap_or(""), kv.get("device").map(String::as_str).unwrap_or(""), !flags.iter().any(|f| f == "noboot"))
        }
        ["nbd", "disconnect", dev] => netdisk::nbd_disconnect_plan(&ctx, &st, dev),
        ["up", what] => netdisk::up_plan(&st, what),
        ["down", what] => netdisk::down_plan(&st, what),
        ["iscsi", "discover", portal] => {
            return match netdisk::discover(&ctx, portal) {
                Ok(found) => {
                    for (p, t) in found {
                        println!("{t}  {p}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            };
        }
        ["iscsi", "login", portal, target, more @ ..] => {
            if let Some(w) = more.iter().find(|w| **w != "noboot") {
                return fail(format!("unknown argument {}: noboot is the only option", util::sanitize(w)));
            }
            netdisk::iscsi_login_plan(&ctx, &st, portal, target, !more.contains(&"noboot"))
        }
        ["iscsi", "logout", target] => netdisk::iscsi_logout_plan(&st, target),
        ["boot", what, onoff @ ("on" | "off")] => {
            let on = *onoff == "on";
            let dev = what.trim_start_matches("/dev/");
            if st.nbd.iter().any(|n| n.dev == dev) { netdisk::nbd_boot_plan(&ctx, &st, dev, on) } else { netdisk::iscsi_boot_plan(&ctx, &st, what, on) }
        }
        _ => return fail("usage: ctrlpanel netdisk [list] | nbd connect HOST EXPORT [port N] [device nbdN] [noboot] | nbd disconnect DEVICE | iscsi discover PORTAL | iscsi login PORTAL TARGET [noboot] | iscsi logout TARGET | boot DEVICE|TARGET on|off | up DEVICE|TARGET | down DEVICE|TARGET".into()),
    };
    match plan {
        Ok(p) => apply(&engine(), &p, o),
        Err(e) => fail(e),
    }
}

/// The date DAY names: today, yesterday, -N (days back) or YYYY-MM-DD; None for the newest.
fn history_day(word: Option<&str>) -> Result<Option<String>, String> {
    let back = |n: i64| -> Option<String> {
        let today = util::fmt_local(util::now_epoch() as i64).get(..10)?.to_string();
        let midnight = sys::perfhist::local_midnight(&today)?;
        util::fmt_local(midnight - n * 86_400 + 43_200).get(..10).map(String::from)
    };
    match word {
        None => Ok(None),
        Some("today") => Ok(back(0)),
        Some("yesterday") => Ok(back(1)),
        Some(w) if w.starts_with('-') => w[1..].parse::<i64>().ok().filter(|n| (0..=3650).contains(n)).map(back).ok_or_else(|| format!("{}: -N is N days back", util::sanitize(w))),
        Some(w) if sys::perfhist::local_midnight(w).is_some() && w.len() == 10 => Ok(Some(w.to_string())),
        Some(w) => Err(format!("{}: a day is today, yesterday, -N or YYYY-MM-DD", util::sanitize(w))),
    }
}

/// ctrlpanel troubleshoot history: what sysstat recorded; on, off, every, keep.
fn history_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::perfhist::{self, Metric};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let st = perfhist::status(&ctx);
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let changes = matches!(words.as_slice(), ["on" | "off"] | ["every" | "keep", _]);
    if changes && !util::is_root() && !o.dry {
        return fail("changing what sysstat records needs root (try --dry-run to preview)".into());
    }
    let plan = match words.as_slice() {
        ["on"] => perfhist::enable_plan(&ctx, &st),
        ["off"] => perfhist::disable_plan(&ctx, &st),
        ["every", m] => m.parse().map_err(|_| "every MINUTES: a number of minutes".to_string()).and_then(|m| perfhist::interval_plan(&st, m)),
        ["keep", n] => n.parse().map_err(|_| "keep DAYS: a number of days".to_string()).and_then(|n| perfhist::keep_plan(&ctx, &st, n)),
        ["days"] => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!("{}", st.summary());
                for n in &st.notes {
                    println!("{}", paint(&format!("note: {n}"), "33"));
                }
                for day in &st.days {
                    println!("{}  {:>10}  {}{}", day.date, util::fmt_bytes(day.size), day.path, day.zip.as_ref().map_or(String::new(), |z| format!("  ({z})")));
                }
            }
            return ExitCode::SUCCESS;
        }
        [] | [_] => {
            let want = match history_day(words.first().copied()) {
                Ok(w) => w,
                Err(e) => return fail(e),
            };
            let day = match &want {
                Some(w) => st.days.iter().find(|x| &x.date == w),
                None => st.days.first(),
            };
            let series = day.map(|x| perfhist::load(&ctx, x));
            if o.json {
                let s = match &series {
                    Some(Ok(s)) => serde_json::to_value(s).unwrap_or_default(),
                    Some(Err(e)) => serde_json::json!({ "error": e }),
                    None => serde_json::Value::Null,
                };
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "status": st, "day": s })).unwrap_or_default());
                return if matches!(series, Some(Ok(_))) { ExitCode::SUCCESS } else { ExitCode::from(1) };
            }
            println!("{}", st.summary());
            for n in &st.notes {
                println!("{}", paint(&format!("note: {n}"), "33"));
            }
            let s = match series {
                Some(Ok(s)) => s,
                Some(Err(e)) => return fail(e),
                None => {
                    return fail(match (&want, st.installed) {
                        (_, false) => "sysstat isn't installed: ctrlpanel pkg install sysstat, then ctrlpanel troubleshoot history on".to_string(),
                        (Some(w), _) => format!("no day {w} recorded (ctrlpanel troubleshoot history days)"),
                        (None, _) => "no day recorded yet".into(),
                    });
                }
            };
            let cpus = if s.cpus > 0 { s.cpus } else { std::thread::available_parallelism().map_or(1, |n| n.get() as u32) };
            let hhmm = |t: i64| util::fmt_local(t).get(11..).unwrap_or("").to_string();
            let color = |m: Metric, v: f64| match m.sev(v, cpus) {
                Some(sys::troubleshoot::Sev::Critical) => "1;31",
                Some(sys::troubleshoot::Sev::Warn) => "33",
                _ => "0",
            };
            println!("\n{}  {} ({} samples)", paint(&s.date, "1"), s.path, s.samples.len());
            for m in [Metric::Cpu, Metric::Iowait, Metric::Mem, Metric::SwapOut, Metric::Load, Metric::Disk, Metric::Net, Metric::NetErr] {
                if let Some((v, t)) = perfhist::peak(&s.samples, m).filter(|p| p.0 > 0.0) {
                    println!("  peak {:<11} {} at {}", m.label(), paint(&m.fmt(v), color(m, v)), hhmm(t));
                }
            }
            println!();
            println!("{:<6} {:>6} {:>8} {:>7} {:>9} {:>6} {:>7}  {:<20} {:>11} {:>10}", "TIME", "CPU", "I/O WAIT", "MEMORY", "SWAP OUT", "LOAD", "BLOCKED", "BUSIEST DISK", "NETWORK", "NET ERR");
            let mut rows: Vec<(i64, String)> = s.restarts.iter().map(|t| (*t, paint(&format!("{}  started ({} CPUs)", hhmm(*t), s.cpus), "33"))).collect();
            for x in &s.samples {
                let c = |m: Metric, v: Option<f64>, w: usize| match v {
                    Some(v) => paint(&format!("{:>w$}", m.fmt(v)), color(m, v)),
                    None => format!("{:>w$}", "-"),
                };
                let disk = x.disk.map_or("-".to_string(), |v| format!("{} {}", x.disk_dev, Metric::Disk.fmt(v)));
                let disk = match x.disk {
                    Some(v) => paint(&format!("{disk:<20}"), color(Metric::Disk, v)),
                    None => format!("{disk:<20}"),
                };
                rows.push((x.t, format!("{:<6} {} {} {} {} {} {:>7}  {} {} {}", hhmm(x.t), c(Metric::Cpu, x.cpu, 6), c(Metric::Iowait, x.iowait, 8), c(Metric::Mem, x.mem, 7), c(Metric::SwapOut, x.swapout, 9), c(Metric::Load, x.load, 6), x.blocked.map_or("-".into(), |b| format!("{b:.0}")), disk, c(Metric::Net, Metric::Net.of(x), 11), c(Metric::NetErr, x.net_err, 10))));
            }
            rows.sort_by_key(|r| r.0);
            for (_, r) in rows {
                println!("{r}");
            }
            return ExitCode::SUCCESS;
        }
        _ => return fail("usage: ctrlpanel troubleshoot history [DAY | days | on | off | every MINUTES | keep DAYS] [--json]".into()),
    };
    match plan {
        Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
        Err(e) => fail(e),
    }
}

/// Security controls (sys::controls): the overview, installs, and each control's rules.
fn controls_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::controls::{self, Health, Tool};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let changes = matches!(words.as_slice(), ["install", _] | ["auditd" | "audit", "add" | "remove", ..] | ["auditd" | "audit", "stig" | "get-samples" | "syscalls-on" | "privileged"] | ["fail2ban", "on" | "off" | "unban", ..] | ["aide", "update"]);
    if changes && !util::is_root() && !o.dry {
        return fail("changing a security control needs root (try --dry-run to preview)".into());
    }
    let json = |v: serde_json::Value| println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    let plan = match words.as_slice() {
        [] | ["list"] => {
            let rows = controls::overview(&ctx);
            if o.json {
                json(serde_json::to_value(&rows).unwrap_or_default());
            } else {
                for r in &rows {
                    let c = match r.health {
                        Health::Good => "32",
                        Health::Partial => "33",
                        Health::Missing => "31",
                        Health::NotHere => "2",
                    };
                    println!("{} {}", paint(&format!("{:<9}", r.tool.name()), "1"), paint(&r.state, c));
                    for x in [&r.rules, &r.boot].into_iter().filter(|x| !x.is_empty()) {
                        println!("{:10}{}", "", paint(x, "2"));
                    }
                }
            }
            return ExitCode::SUCCESS;
        }
        ["install", t] => match Tool::parse(t) {
            Some(t) => controls::install_plan(&ctx, t),
            None => Err(format!("no control {}: auditd, apparmor, selinux, fail2ban, aide", util::sanitize(t))),
        },
        ["auditd" | "audit", rest @ ..] => {
            let page = controls::audit_page(&ctx);
            match rest {
                [] | ["summary"] => {
                    if o.json {
                        json(serde_json::json!({ "summary": controls::audit_summary(&page), "groups": page.groups }));
                    } else {
                        for (tone, label, text) in controls::audit_summary(&page) {
                            let c = match tone {
                                controls::Tone::Good => "32",
                                controls::Tone::Note => "0",
                                controls::Tone::Warn => "33",
                                controls::Tone::Bad => "31",
                            };
                            println!("{} {}", paint(&format!("{label:<13}"), "2"), paint(&text, c));
                        }
                        println!();
                        for g in &page.groups {
                            let (state, c) = if g.off { ("turns off", "31") } else if g.exclusions { ("excluded", "2") } else if g.dead { ("stopped", "31") } else { ("recording", "32") };
                            println!("{} {} {:>3} rules  {}", paint(&format!("{:<38}", g.name), "1"), paint(&format!("{state:<9}"), c), g.rules.len(), paint(&g.key, "2"));
                            let w = if g.when.is_empty() { g.targets.clone() } else { format!("{} · {}", g.targets, g.when) };
                            if !w.is_empty() {
                                println!("{:4}{}", "", paint(&w, "2"));
                            }
                        }
                        println!("\n{}", paint("every rule: ctrlpanel controls auditd rules", "2"));
                    }
                    return ExitCode::SUCCESS;
                }
                ["rules"] => {
                    if o.json {
                        json(serde_json::to_value(&page).unwrap_or_default());
                    } else {
                        for (k, v) in &page.status {
                            println!("{} {v}", paint(&format!("{k:<24}"), "2"));
                        }
                        println!("\n{} rules {}", page.rules.len(), paint(&page.rules_from, "2"));
                        for (r, what) in &page.rules {
                            println!("{r}\n{:4}{}", "", paint(what, "2"));
                        }
                    }
                    return ExitCode::SUCCESS;
                }
                ["mine"] => {
                    let rules = sys::auditrules::parse_rules(page.custom.as_deref().unwrap_or(""));
                    if o.json {
                        json(serde_json::Value::Array(rules.iter().map(|r| serde_json::json!({"rule": r.rule, "key": r.key, "attack": r.attack, "comment": r.comment})).collect()));
                    } else if rules.is_empty() {
                        println!("no rules of your own in {} yet: ctrlpanel controls auditd watch PATH, rule add RULE or pick SET", sys::auditrules::CUSTOM);
                    } else {
                        for r in &rules {
                            println!("{}  {}\n{:4}{}", paint(&format!("{:<28}", r.key), "1"), r.rule, "", paint(&r.what(), "2"));
                        }
                    }
                    return ExitCode::SUCCESS;
                }
                ["rule", "add", words @ ..] if !words.is_empty() => {
                    let rule = words.join(" ");
                    if !rule.starts_with("-a ") && !rule.starts_with("-w ") {
                        return fail("a rule starts with -a (a system-call or path rule) or -w (a watch): see auditctl(8)".into());
                    }
                    let r = sys::auditrules::SampleRule { comment: vec!["added with ctrlpanel controls auditd rule add".into()], key: sys::auditrules::rule_key(&rule), attack: Vec::new(), broad: false, rule };
                    sys::auditrules::add_rules_plan(&ctx, page.custom.as_deref(), &[r], "added from the command line")
                }
                ["rule", "remove", what] => {
                    let text = page.custom.clone().unwrap_or_default();
                    let rules = sys::auditrules::parse_rules(&text);
                    match rules.iter().find(|r| r.key == *what || r.rule.split_whitespace().collect::<Vec<_>>() == what.split_whitespace().collect::<Vec<_>>()) {
                        Some(r) => sys::auditrules::remove_rule_plan(&ctx, &text, &r.rule),
                        None => Err(format!("{} has no rule with key or text {}", sys::auditrules::CUSTOM, util::sanitize(what))),
                    }
                }
                ["watch", path, more @ ..] => {
                    let perms = more.first().copied().unwrap_or("wa");
                    let key = more.get(1).map(|k| k.to_string()).unwrap_or_else(|| sys::auditrules::key_for(path));
                    let watch = if perms == "x" { sys::auditrules::Watch::Program } else { sys::auditrules::Watch::Path };
                    sys::auditrules::build(watch, path, perms, "", sys::auditrules::Who::Anyone, &key, &["b64"]).and_then(|lines| {
                        let rules: Vec<sys::auditrules::SampleRule> = lines.into_iter().map(|l| sys::auditrules::SampleRule { comment: vec![format!("{path}: {perms} (added with ctrlpanel controls auditd watch)")], key: key.clone(), attack: Vec::new(), broad: false, rule: l }).collect();
                        sys::auditrules::add_rules_plan(&ctx, page.custom.as_deref(), &rules, "added from the command line")
                    })
                }
                ["pick", name, keys @ ..] => {
                    let text = match sys::auditrules::set(name) {
                        Some(set) => set.text.to_string(),
                        None => match page.samples.iter().find(|f| f.name == *name) {
                            Some(f) => std::fs::read_to_string(&f.path).unwrap_or_default(),
                            None => return fail(format!("no sample set {} (ctrlpanel controls auditd samples lists them)", util::sanitize(name))),
                        },
                    };
                    let all = sys::auditrules::parse_rules(&text);
                    let rules: Vec<sys::auditrules::SampleRule> = all.into_iter().filter(|r| (r.rule.starts_with("-a") || r.rule.starts_with("-w")) && (keys.is_empty() || keys.contains(&r.key.as_str()))).collect();
                    if rules.is_empty() {
                        return fail(format!("{} has no rules with key {}", util::sanitize(name), util::sanitize(&keys.join(" "))));
                    }
                    let set_file = sys::auditrules::set(name).map_or(name.to_string(), |s| s.file.to_string());
                    let (ok, out) = sys::auditrules::fit_picked(&rules, &sys::auditrules::Machine::here());
                    for (r, why) in &out {
                        eprintln!("left out: {r} ({why})");
                    }
                    if ok.is_empty() { Err("none of those rules can load on this machine".into()) } else { sys::auditrules::add_rules_plan(&ctx, page.custom.as_deref(), &ok, &format!("picked from {set_file}")) }
                }
                ["files"] | ["samples"] => {
                    let files = if rest == ["files"] { &page.files } else { &page.samples };
                    if o.json {
                        json(serde_json::to_value(files).unwrap_or_default());
                    } else {
                        if rest == ["samples"] {
                            for set in sys::auditrules::SETS {
                                let added = page.files.iter().any(|f| f.name == set.file);
                                println!("{:<44} {:>4} rules{}  {}", set.file, sys::auditrules::parse_rules(set.text).len(), if added { paint(" added", "32") } else { String::new() }, paint(&format!("ctrlpanel: {}: {}", set.title, set.noise), "2"));
                            }
                            println!("{}", if !page.samples_note.is_empty() { paint(&page.samples_note.replace("(g gets them back)", "(ctrlpanel controls auditd get-samples gets them back)"), "33") } else if page.sample_dir.is_empty() { "no sample rule sets on this system".to_string() } else { paint(&page.sample_dir, "2") });
                        }
                        for f in files {
                            let mark = if f.added { paint(" added", "32") } else { String::new() };
                            println!("{:<44} {:>4} rules{mark}  {}", f.name, f.rules, paint(&f.about, "2"));
                        }
                    }
                    return ExitCode::SUCCESS;
                }
                ["add", name] if sys::auditrules::set(name).is_some() => {
                    let files: Vec<String> = page.files.iter().map(|f| f.name.clone()).collect();
                    sys::auditrules::add_set_plan(&ctx, sys::auditrules::set(name).expect("checked"), &files, &sys::auditrules::Machine::here(), &sys::auditrules::homes())
                }
                ["add", names @ ..] if !names.is_empty() => controls::add_samples_plan(&ctx, &page, names),
                ["get-samples"] => controls::get_samples_plan(&ctx),
                ["syscalls-on"] => controls::syscalls_on_plan(&ctx, &page),
                ["privileged"] => controls::privileged_rules_plan(&ctx),
                ["stig"] => {
                    let missing: Vec<&str> = controls::STIG_SET.iter().copied().filter(|n| !page.files.iter().any(|f| f.name == *n)).collect();
                    if missing.is_empty() { Err("the STIG set's four files are already in /etc/audit/rules.d".into()) } else { controls::add_samples_plan(&ctx, &page, &missing) }
                }
                ["remove", name] => match page.files.iter().find(|f| f.name == *name) {
                    Some(f) => controls::remove_rules_plan(&ctx, f),
                    None => Err(format!("no {} in /etc/audit/rules.d", util::sanitize(name))),
                },
                _ => return fail("usage: ctrlpanel controls auditd [summary | rules | mine | files | samples | get-samples | add SAMPLE... | pick SAMPLE [KEY...] | watch PATH [PERMS] [KEY] | rule add RULE | rule remove KEY | stig | privileged | syscalls-on | remove FILE]".into()),
            }
        }
        ["fail2ban", rest @ ..] => match rest {
            [] | ["jails"] => {
                let f = controls::fail2ban(&ctx);
                if o.json {
                    json(serde_json::to_value(&f).unwrap_or_default());
                } else if !f.installed {
                    println!("fail2ban is not installed: ctrlpanel controls install fail2ban");
                } else {
                    println!("fail2ban {}{}", if f.running { paint("running", "32") } else { paint("not running", "33") }, if f.error.is_empty() { String::new() } else { format!(" ({})", f.error) });
                    for j in &f.jails {
                        println!("{} on   {} banned now, {} ever; {} failing now, {} failed", paint(&format!("{:<24}", j.name), "1"), j.banned_now, j.banned_total, j.failed_now, j.failed_total);
                        if !j.banned.is_empty() {
                            println!("{:29}{}", "", j.banned.join(" "));
                        }
                    }
                    for (n, _) in f.sections.iter().filter(|(n, on)| *on && !f.jails.iter().any(|j| &j.name == n)) {
                        println!("{}", paint(&format!("{n:<24} on in the configuration, not running"), "33"));
                    }
                    let off: Vec<&str> = f.sections.iter().filter(|(n, on)| !on && !f.jails.iter().any(|j| &j.name == n)).map(|(n, _)| n.as_str()).collect();
                    if !off.is_empty() {
                        println!("{}", paint(&format!("off ({}): {}", off.len(), off.join(" ")), "2"));
                    }
                }
                return ExitCode::SUCCESS;
            }
            [w @ ("on" | "off"), jail] => controls::jail_plan(&ctx, jail, *w == "on"),
            ["unban", ..] if !ctx.have("fail2ban-client") => Err("fail2ban isn't installed".into()),
            ["unban", jail, ip] => controls::unban_plan(jail, ip),
            _ => return fail("usage: ctrlpanel controls fail2ban [jails | on JAIL | off JAIL | unban JAIL IP]".into()),
        },
        ["aide", rest @ ..] => match rest {
            [] | ["rules"] => {
                let a = controls::aide_page(&ctx);
                if o.json {
                    json(serde_json::to_value(&a).unwrap_or_default());
                } else if !a.installed {
                    println!("AIDE is not installed: ctrlpanel controls install aide");
                } else {
                    match &a.db {
                        Some((p, t, n)) => println!("database  {p} from {} ({})", util::fmt_local(*t), util::fmt_bytes(*n)),
                        None => println!("database  none yet: ctrlpanel controls install aide builds it"),
                    }
                    println!("checked   {}", a.scheduled.clone().unwrap_or_else(|| "by nothing on a schedule".into()));
                    for l in &a.last {
                        println!("{:10}{}", "", paint(l, "2"));
                    }
                    if rest == ["rules"] {
                        for r in &a.rules {
                            println!("{:<44} {:<30} {}", r.path, r.group, paint(&r.file, "2"));
                        }
                    } else {
                        println!("watches   {} selection lines in {} (ctrlpanel controls aide rules)", a.rules.len(), a.conf);
                    }
                }
                return ExitCode::SUCCESS;
            }
            // aide's own configuration can have it write its report to a log
            ["check"] if o.dry && ctx.have("aide") => return dry("run aide --check, which reads every file it watches (minutes on a large system) and compares them with its database"),
            ["check"] => {
                return match controls::aide_check(&ctx) {
                    Ok(r) => {
                        if o.json {
                            json(serde_json::to_value(&r).unwrap_or_default());
                        } else {
                            for l in &r.summary {
                                println!("{l}");
                            }
                            for (list, w, c) in [(&r.added, "added", "32"), (&r.removed, "removed", "31"), (&r.changed, "changed", "33")] {
                                for p in list {
                                    println!("{} {p}", paint(&format!("{w:<8}"), c));
                                }
                            }
                        }
                        if r.code == 0 { ExitCode::SUCCESS } else { ExitCode::from(2) }
                    }
                    Err(e) => fail(e),
                };
            }
            ["update"] => controls::aide_update_plan(&ctx),
            _ => return fail("usage: ctrlpanel controls aide [rules | check | update]".into()),
        },
        _ => return fail("usage: ctrlpanel controls [list | install TOOL | auditd ... | fail2ban ... | aide ...] (ctrlpanel --help lists them)".into()),
    };
    match plan {
        Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
        Err(e) => fail(e),
    }
}

/// Opening the panel on SSH logins (sys::autostart).
fn autostart_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::autostart;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let plan = match words.as_slice() {
        [] | ["status"] => {
            let st = autostart::status(&ctx);
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                match &st.who {
                    Some(w) if w.all => println!("on for everyone who logs in over SSH"),
                    Some(w) => println!("on for {}", w.describe()),
                    None => println!("off: the panel doesn't open on SSH logins (ctrlpanel autostart on all, or on USER @GROUP)"),
                }
                for h in &st.hooks {
                    println!("{}", paint(&format!("  hook {h}"), "2"));
                }
                for m in &st.missed {
                    println!("{}", paint(&format!("  {m} is installed, but no hook reaches its logins: ctrlpanel autostart on again adds one"), "33"));
                }
            }
            return ExitCode::SUCCESS;
        }
        ["allowed", rest @ ..] => {
            // asked by the login hook: quiet, and quick
            let user = match rest.first() {
                Some(u) => u.to_string(),
                None => util::run(&["id", "-un"]).out.trim().to_string(),
            };
            let ok = ctx.file(autostart::CONF).and_then(|t| autostart::parse_conf(&t)).is_some_and(|w| autostart::allowed(&w, &user, &autostart::groups_of(&user)));
            return if ok { ExitCode::SUCCESS } else { ExitCode::from(1) };
        }
        ["me", w @ ("on" | "off")] => {
            let home = std::env::var("HOME").unwrap_or_default();
            if home.is_empty() {
                return fail("HOME isn't set".into());
            }
            if o.dry {
                let file = format!("{}/{}", home.trim_end_matches('/'), autostart::OPT_OUT);
                return dry(&if *w == "on" { format!("remove {file}: the panel opens again when you log in over SSH") } else { format!("write {file}: the panel no longer opens when you log in over SSH") });
            }
            return match autostart::me(&home, *w == "on") {
                Ok(m) => {
                    println!("{m}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            };
        }
        ["on", who @ ..] => {
            if !util::is_root() && !o.dry {
                return fail("this changes every SSH login: run it as root (try --dry-run to preview)".into());
            }
            autostart::parse_who(&who.join(" ")).and_then(|w| autostart::on_plan(&ctx, &w))
        }
        ["off"] => {
            if !util::is_root() && !o.dry {
                return fail("this changes every SSH login: run it as root (try --dry-run to preview); ctrlpanel autostart me off opts only you out".into());
            }
            autostart::off_plan(&ctx)
        }
        _ => return fail("usage: ctrlpanel autostart [status | on all|USER|@GROUP... | off | me on|off | allowed [USER]]".into()),
    };
    match plan {
        Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
        Err(e) => fail(e),
    }
}

/// The ldap subcommands: show, join, leave, lookup, flush.
fn ldap_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::directory;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let st = directory::read(&ctx);
    let engine = || Engine::new(fsys::Root::default(), o.dry);
    let verb = rest.first().map(String::as_str);
    if matches!(verb, Some("join" | "leave" | "flush")) && !util::is_root() && !o.dry {
        return fail("changing the directory client needs root (try --dry-run to preview)".into());
    }
    match verb {
        None | Some("show") => {
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            for l in directory::describe(&st) {
                println!("{l}");
            }
            let (bad, _) = directory::tls_problems(&st);
            for b in bad {
                println!("{}", paint(&format!("! {b}"), "33"));
            }
            ExitCode::SUCCESS
        }
        Some("join") => {
            let (Some(server), Some(base)) = (rest.get(1), rest.get(2)) else { return fail("give the server and the search base: ctrlpanel ldap join ldap.example.org dc=example,dc=org".into()) };
            let (kv, flags) = match kv_args(rest.get(3..).unwrap_or(&[]), &["nohome", "nocache"]) {
                Ok(x) => x,
                Err(e) => return fail(e),
            };
            if let Some(k) = kv.keys().find(|k| !matches!(k.as_str(), "tls" | "ca" | "name")) {
                return fail(format!("unknown argument {}: give tls, ca, name, nohome or nocache", util::sanitize(k)));
            }
            let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
            let has = |f: &str| flags.iter().any(|x| x == f);
            match directory::join(&st, server, base, &get("tls"), &get("ca"), &get("name"), directory::JoinOpts { mkhomedir: !has("nohome"), cache_credentials: !has("nocache") }).and_then(|j| directory::join_plan(&ctx, &st, &j, util::systemd_timer())) {
                Ok(p) => apply(&engine(), &p, o),
                Err(e) => fail(e),
            }
        }
        Some("leave") => match rest.get(1).ok_or_else(|| "name the domain: ctrlpanel ldap shows them".to_string()).and_then(|n| directory::leave_plan(&ctx, &st, n, util::systemd_timer())) {
            Ok(p) => apply(&engine(), &p, o),
            Err(e) => fail(e),
        },
        Some("lookup") => match rest.get(1).ok_or_else(|| "name a user".to_string()).and_then(|u| directory::lookup(&ctx, u)) {
            Ok(lines) => {
                for l in lines {
                    println!("{l}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Some("flush") => {
            if !util::which("sss_cache") {
                return fail("SSSD isn't installed: there is no cache to clear".into());
            }
            apply(&engine(), &directory::flush_plan(), o)
        }
        Some(other) => fail(format!("unknown ldap command {}; see `ctrlpanel --help`", util::sanitize(other))),
    }
}

/// Whether a user, group, fstab, pkg or fw command only lists or searches; everything else they do
/// needs root.
fn manage_reads(cmd: &str, rest: &[String]) -> bool {
    let sub = rest.first().map(String::as_str);
    matches!((cmd, sub), ("fstab", None | Some("list")) | ("fw", None | Some("list") | Some("bans") | Some("status") | Some("nat") | Some("rules")) | ("pkg", Some("search" | "repos"))) || (cmd == "pkg" && sub == Some("recommended") && rest.get(1).is_none()) || (cmd == "fw" && sub == Some("preset") && rest.len() == 1)
}

/// The user, group, fstab, pkg and fw subcommands. Each builds a plan that goes through
/// `apply`; the listing and searching ones print and return instead.
fn manage_cmd(d: &Distro, cmd: &str, rest: &[String], o: &Opts) -> ExitCode {
    use sys::manage as m;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let ctx = Ctx::system(d.family);
    let engine = || Engine::new(fsys::Root::default(), o.dry);
    let sub = rest.first().map(String::as_str);
    let arg = |i: usize| rest.get(i).cloned().unwrap_or_default();
    if !manage_reads(cmd, rest) && !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel {cmd} {} needs root (try --dry-run to preview)", sub.unwrap_or("")));
    }
    let plan: Result<Plan, String> = match (cmd, sub) {
        ("user", Some("add")) => kv_args(rest.get(2..).unwrap_or(&[]), &["admin"]).and_then(|(kv, flags)| {
            for k in kv.keys() {
                if !matches!(k.as_str(), "shell" | "groups" | "name") {
                    return Err(format!("unknown argument {}: give shell, groups, name or admin", util::sanitize(k)));
                }
            }
            let g = |k: &str| kv.get(k).cloned().unwrap_or_default();
            m::add_user(&ctx, &arg(1), &g("name"), &g("shell"), &g("groups"), !flags.is_empty())
        }),
        ("user", Some("del")) => m::delete_user(&ctx, &arg(1)),
        // "none" empties the supplementary groups.
        ("user", Some("groups")) => m::set_groups(&ctx, &arg(1), if arg(2) == "none" { "" } else { rest.get(2).map(String::as_str).unwrap_or("") }),
        ("user", Some("shell")) => m::set_shell(&ctx, &arg(1), &arg(2)),
        ("user", Some(v @ ("lock" | "unlock"))) => m::lock_plan(&ctx, &arg(1), v == "lock"),
        ("user", Some("reset")) => {
            if !m::valid_name(&arg(1)) {
                Err("usage: ctrlpanel user reset NAME".into())
            } else if !util::which("faillock") {
                Err("faillock isn't installed: failed logins aren't counted here".into())
            } else {
                m::known_names(&ctx, &[&arg(1)]).map(|()| sys::aging::faillock_plan(&arg(1)))
            }
        }
        ("group", Some("add")) => m::add_group(&ctx, &arg(1)),
        ("group", Some("del")) => m::delete_group(&ctx, &arg(1)),
        ("fstab", None | Some("list")) => {
            let e = m::fstab_now();
            if o.json {
                println!("{}", serde_json::to_string_pretty(&e).unwrap_or_default());
            } else {
                for x in &e {
                    println!("{:<36} {:<20} {:<8} {:<30} {} {}  {}", x.spec, x.target, x.fstype, engine::hide_passwords(&x.options), x.dump, x.pass, if x.mounted { paint("mounted", "32") } else { paint("not mounted", "2") });
                }
            }
            return ExitCode::SUCCESS;
        }
        ("fstab", Some("add")) => m::fstab_add(&ctx, &arg(1), &arg(2), &arg(3), rest.get(4).map(String::as_str).unwrap_or(""), o.now),
        // The entry is found by its mount point or its device. mount and umount only act when they
        // would change something.
        ("fstab", Some(v @ ("remove" | "mount" | "umount"))) => {
            let key = arg(1);
            match m::fstab_now().into_iter().find(|e| e.target == key || e.spec == key) {
                Some(e) if v == "remove" => m::fstab_remove(&ctx, &e),
                Some(e) if (v == "mount") != e.mounted => m::mount_toggle(&e),
                Some(e) => Err(format!("{} is already {}", util::sanitize(&key), if e.mounted { "mounted (or on)" } else { "not mounted" })),
                None => Err(format!("no /etc/fstab entry for {}; `ctrlpanel fstab` lists them", util::sanitize(&key))),
            }
        }
        ("fstab", Some("edit")) => {
            // A missing /etc/fstab, or one that can't be read as UTF-8, starts the editor empty.
            let text = std::fs::read_to_string("/etc/fstab").unwrap_or_default();
            match editor::edit("/etc/fstab", &text) {
                Ok(Some(new)) => Ok(m::fstab_edit(&ctx, &new)),
                Ok(None) => {
                    println!("no changes");
                    return ExitCode::SUCCESS;
                }
                Err(e) => Err(e),
            }
        }
        ("pkg", Some("search")) => {
            return match m::search(&ctx, &rest.get(1..).unwrap_or(&[]).join(" ")) {
                Ok(v) if o.json => {
                    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Ok(v) => {
                    for (n, s) in v {
                        println!("{} {}", paint(&format!("{n:<32}"), "36"), util::sanitize(&s));
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            };
        }
        ("pkg", Some("install")) if arg(1).starts_with('/') => m::install_file(&ctx, &arg(1)),
        ("pkg", Some("install")) => m::install(&ctx, &arg(1)),
        ("pkg", Some("recommended")) => {
            if arg(1) == "install" {
                sys::recommend::install_plan(d.family, &sys::recommend::missing(d.family))
            } else if rest.len() > 1 {
                Err("usage: ctrlpanel pkg recommended [install]".into())
            } else {
                let st = sys::recommend::status(d.family);
                if o.json {
                    let v: Vec<serde_json::Value> = st.iter().map(|(t, p, here)| serde_json::json!({"tool": t.probe, "package": p, "installed": here, "adds": t.adds})).collect();
                    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                } else {
                    for (t, p, here) in &st {
                        println!("{} {:<14} {:<32} {}", if *here { paint(&format!("{:<10}", "installed"), "32") } else { paint(&format!("{:<10}", "missing"), "33") }, t.probe.rsplit('/').next().unwrap_or(t.probe), p, t.adds);
                    }
                    let n = st.iter().filter(|x| !x.2).count();
                    if n > 0 {
                        println!("install the {n} missing with: ctrlpanel pkg recommended install");
                    }
                }
                return ExitCode::SUCCESS;
            }
        }
        ("pkg", Some("repos")) => {
            let cat = sys::repocat::catalog(&ctx);
            let e = sys::repocat::env(&ctx);
            if o.json {
                let v: Vec<serde_json::Value> = cat
                    .iter()
                    .map(|(k, st, here)| {
                        let why = match st {
                            sys::repocat::State::Partly(w) | sys::repocat::State::Unavailable(w) => w.as_str(),
                            _ => "",
                        };
                        let keys: Vec<serde_json::Value> = sys::repocat::keys_here(&ctx, &e, k).into_iter().map(|(path, exp)| serde_json::json!({"path": path, "expires": exp.map(sys::repocat::day)})).collect();
                        serde_json::json!({"id": k.id, "name": k.name, "state": st.word(), "detail": why, "origin": format!("{here:?}").to_lowercase(), "required": k.required, "about": k.about, "warning": k.warn_for(ctx.family), "source": k.source, "keys": keys, "series": sys::repocat::series_offered(&e, k), "series_here": sys::repocat::series_here(&ctx, &e, k)})
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if cat.is_empty() {
                println!("the repository catalog has nothing for this distribution (`ctrlpanel report packages` lists the configured repositories)");
                return ExitCode::SUCCESS;
            }
            for (k, st, here) in &cat {
                let origin = match here {
                    sys::repocat::Origin::Default => "default",
                    sys::repocat::Origin::Optional => "optional",
                    sys::repocat::Origin::ThirdParty => "3rd party",
                };
                let color = match st {
                    sys::repocat::State::On => "32",
                    sys::repocat::State::Partly(_) => "33",
                    _ => "2",
                };
                println!("{}  {:<18} {:<10} {}", paint(&format!("{:<7}", st.word()), color), k.id, origin, k.about);
                if let sys::repocat::State::Partly(w) | sys::repocat::State::Unavailable(w) = st {
                    println!("{:30}{}", "", paint(w, "2"));
                }
                let warn = k.warn_for(ctx.family);
                if !warn.is_empty() {
                    println!("{:30}{}", "", paint(&warn, "33"));
                }
                let offered = sys::repocat::series_offered(&e, k);
                if offered.len() > 1 {
                    let line = match sys::repocat::series_here(&ctx, &e, k) {
                        Some(s) => format!("series {s} here (offered: {})", offered.join(", ")),
                        None => format!("series offered: {} (the first by default)", offered.join(", ")),
                    };
                    println!("{:30}{}", "", paint(&line, "2"));
                }
                for (path, exp) in sys::repocat::keys_here(&ctx, &e, k) {
                    if let Some(x) = exp {
                        let soon = x < util::now_epoch() + 30 * 86400;
                        let what = if x < util::now_epoch() { "expired" } else { "expires" };
                        println!("{:30}{}", "", paint(&format!("key {path} {what} {}{}", sys::repocat::day(x), if soon { ": ctrlpanel pkg repo refresh ID fetches the vendor's renewed key" } else { "" }), if soon { "31" } else { "2" }));
                    }
                }
            }
            println!("change with: ctrlpanel pkg repo on|off ID  (on ID SERIES: a release series, or switch to it; refresh ID: fetch a third-party key again)");
            return ExitCode::SUCCESS;
        }
        ("pkg", Some("repo")) => match (arg(1).as_str(), arg(2)) {
            ("on", id) if !id.is_empty() && rest.len() <= 4 => sys::repocat::set_series_plan(&ctx, &id, true, rest.get(3).map(String::as_str), &sys::repocat::fetch),
            ("off", id) if !id.is_empty() && rest.len() <= 3 => sys::repocat::set_plan(&ctx, &id, false, &sys::repocat::fetch),
            ("refresh", id) if !id.is_empty() && rest.len() <= 3 => sys::repocat::refresh_plan(&ctx, &id, &sys::repocat::fetch),
            _ => Err("usage: ctrlpanel pkg repo on ID [SERIES] | off ID | refresh ID  (`ctrlpanel pkg repos` lists them, with each one's release series)".into()),
        },
        ("pkg", Some(v @ ("hold" | "unhold"))) => {
            if m::valid_package(&arg(1)) { sys::repos::hold_plan(d.family, &arg(1), v == "hold") } else { Err("usage: ctrlpanel pkg hold|unhold PACKAGE".into()) }
        }
        ("pkg", Some("remove")) => m::remove(&ctx, &arg(1)),
        ("pkg", Some("refresh")) => sys::packages::refresh_plan(d.family).ok_or_else(|| "pacman: checkupdates syncs its own copy of the databases; nothing to refresh".to_string()),
        ("pkg", Some("upgrade")) => {
            use sys::packages::{Kind, nothing_to_do, upgrade_preview};
            let kind = match rest.get(1).map(String::as_str) {
                None => Kind::All,
                Some("security") => Kind::Security,
                Some("full") => Kind::Full,
                Some(x) => return fail(format!("unexpected argument {}: ctrlpanel pkg upgrade [security|full]", util::sanitize(x))),
            };
            // a dry run reads the cached lists; a real one refreshes them first
            match upgrade_preview(d.family, kind, !o.dry) {
                Err(e) if nothing_to_do(&e) => {
                    println!("{e}");
                    return ExitCode::SUCCESS;
                }
                r => r,
            }
        }
        ("pkg", Some("repair")) if d.family == distro::Family::Debian => {
            if sys::packages::dpkg_interrupted() || o.dry { Ok(sys::packages::repair_plan()) } else { Err("no interrupted install to repair (dpkg's journal is clean)".into()) }
        }
        ("fw", Some(v @ ("nat" | "forward" | "masquerade" | "ipforward"))) => {
            use sys::nat;
            let fw = sys::firewall::state(&ctx);
            let st = nat::read(&ctx, &fw);
            if v == "nat" {
                if o.json {
                    println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                    return ExitCode::SUCCESS;
                }
                println!("NAT through {}{}; IPv4 forwarding {}", st.tool, if st.zone.is_empty() { String::new() } else { format!(" (zone {})", st.zone) }, if st.ip_forward { "on" } else { "off" });
                if let Some(b) = &st.blocked {
                    println!("  {}", paint(b, "33"));
                }
                for e in &st.entries {
                    println!("  {}", e.text());
                }
                if st.entries.is_empty() && st.blocked.is_none() {
                    println!("  no port forward or masquerading of ctrlpanel's");
                }
                for x in &st.others {
                    println!("  {}", paint(&format!("not ctrlpanel's: {x}"), "2"));
                }
                for n in &st.notes {
                    println!("  · {n}");
                }
                return ExitCode::SUCCESS;
            }
            let verb = arg(1);
            let entry = |rest: &[String]| -> Result<nat::Nat, String> {
                match v {
                    "forward" => {
                        let iface = match rest.get(3..) {
                            None | Some([]) => String::new(),
                            Some([w, i]) if w == "in" => i.clone(),
                            _ => return Err("forward add|remove tcp|udp PORT TO [in IFACE]".into()),
                        };
                        nat::forward(rest.first().map(String::as_str).unwrap_or(""), rest.get(1).map(String::as_str).unwrap_or(""), rest.get(2).map(String::as_str).unwrap_or(""), &iface)
                    }
                    _ => nat::masquerade(rest.first().map(String::as_str).unwrap_or("")),
                }
            };
            match (v, verb.as_str()) {
                ("ipforward", "on" | "off") => nat::ip_forward_plan(&ctx, &st, verb == "on"),
                ("ipforward", _) => Err("fw ipforward on|off".into()),
                (_, "add" | "remove") => entry(rest.get(2..).unwrap_or(&[])).and_then(|e| {
                    let mut new = st.entries.clone();
                    if verb == "add" {
                        if new.contains(&e) {
                            return Err(format!("{} is there already", e.text()));
                        }
                        new.push(e);
                    } else {
                        if !new.contains(&e) {
                            return Err(format!("{} isn't one of ctrlpanel's (`ctrlpanel fw nat` lists them)", e.text()));
                        }
                        new.retain(|x| *x != e);
                    }
                    nat::plan(&ctx, &fw, &st, &new, util::systemd_timer())
                }),
                _ => Err(format!("fw {v} add|remove ...; see `ctrlpanel --help`")),
            }
        }
        ("fw", Some("status")) => {
            let st = sys::firewall::state(&ctx);
            if o.json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            println!("{}", st.summary());
            let part = |title: &str, v: &[String]| {
                if !v.is_empty() {
                    println!("{title}:");
                    for x in v {
                        println!("  {x}");
                    }
                }
            };
            part("needs attention", &st.warnings);
            part("what drops incoming traffic", &st.why);
            part("installed", &st.tools);
            part("services", &st.services);
            part("other software's rules (left alone)", &st.others);
            if let Some(e) = &st.read_error {
                println!("couldn't read the rules: {e}");
            }
            return ExitCode::SUCCESS;
        }
        ("fw", Some("setup")) => {
            let st = sys::firewall::state(&ctx);
            sys::firewall::setup_plan(&ctx, &st)
        }
        ("fw", None | Some("list")) => {
            return match m::fw_rules(&ctx) {
                Ok((tool, v)) if o.json => {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({"tool": tool, "rules": v})).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Ok((tool, v)) => {
                    println!("rules added to {tool}:{}", if v.is_empty() { " none" } else { "" });
                    for (n, r) in v.iter().enumerate() {
                        println!("  {n:>3}  {}", r.text);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("can't read the rules: {e}")),
            };
        }
        ("fw", Some("add")) => m::fw_rules(&ctx).and_then(|(tool, have)| {
            let st = sys::firewall::state(&ctx);
            let mut words = rest.get(2..).unwrap_or(&[]).iter();
            let port = words.next().cloned().unwrap_or_default();
            let (mut proto, mut from, mut on) = (String::new(), String::new(), String::new());
            while let Some(w) = words.next() {
                match w.as_str() {
                    "from" => from = words.next().cloned().unwrap_or_default(),
                    "on" => on = words.next().cloned().unwrap_or_default(),
                    p @ ("tcp" | "udp" | "any") => proto = p.to_string(),
                    other => return Err(format!("unknown argument {}: give tcp, udp, any, from ADDRESS or on IFACE", util::sanitize(other))),
                }
            }
            let r = sys::firewall::rule_on(&ctx, &st, &arg(1), &port, &proto, &from, &on)?;
            // A rule the firewall already has is refused: adding it again would change nothing, and
            // undoing that add would delete the existing rule.
            if have.iter().any(|x| x.text == r.text) {
                return Err(format!("{tool} already has {}", r.text));
            }
            // With systemd-run, the plan carries the timer that undoes it if the session drops.
            sys::firewall::rule_plan(&ctx, &st, &r, true, util::systemd_timer())
        }),
        ("fw", Some("rules")) => {
            use sys::fwrules::{Dir, on_tab};
            let s = sys::fwrules::read(&ctx);
            let tab = rest.get(1).filter(|t| *t != "all").cloned();
            // one some rule names, or that is here
            if let Some(t) = tab.as_ref().filter(|t| !s.tabs.contains(t) && !sys::netdiag::links().iter().any(|l| l.name == **t)) {
                return fail(format!("no interface {} here, and no rule names it", util::sanitize(t)));
            }
            let shown = on_tab(&s.placed, tab.as_deref());
            if o.json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({"interface": tab, "interfaces": s.tabs, "sources": s.sources, "notes": s.notes, "rules": shown, "policies": s.policies})).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            println!("rules on {}, in the order checked ({})", tab.as_deref().map_or("all interfaces (rules that name none)".to_string(), |t| format!("interface {t}")), if s.sources.is_empty() { s.notes.join("; ") } else { s.sources.join(", ") });
            let count = |t: Option<&str>| on_tab(&s.placed, t).iter().filter(|p| !p.automatic).count();
            println!("interfaces: {}", std::iter::once(format!("all {}", count(None))).chain(s.tabs.iter().map(|t| format!("{t} {}", count(Some(t))))).collect::<Vec<_>>().join(" · "));
            let auto = shown.iter().filter(|p| p.automatic).count();
            if auto > 0 {
                println!("{auto} automatic rules of ufw or firewalld left out (--json lists every rule)");
            }
            for dir in [Dir::In, Dir::Through, Dir::Out] {
                let here: Vec<_> = shown.iter().filter(|p| p.dir == dir && !p.automatic).collect();
                let pol = s.policies.get(&dir).cloned().unwrap_or_default();
                if here.is_empty() && (pol.is_empty() || tab.is_some()) {
                    continue;
                }
                println!("\n{}", paint(dir.label(), "1"));
                for p in here {
                    let r = &p.rule;
                    let w = |v: &str| if v.is_empty() { "any".to_string() } else { v.to_string() };
                    let ifs = match (p.iif.as_str(), p.oif.as_str()) {
                        ("", "") => String::new(),
                        (a, "") => format!(" in {a}"),
                        ("", b) => format!(" out {b}"),
                        (a, b) => format!(" in {a} out {b}"),
                    };
                    let ports = if r.dport.is_empty() { String::new() } else { format!(" port {}", r.dport) };
                    let state = if r.state.is_empty() { String::new() } else { format!(" {}", r.state) };
                    // what else it matches on (-m recent, a limit), or it reads as a wider rule than it is
                    let other = if r.other.is_empty() { String::new() } else { format!("  {}", util::sanitize(r.other.trim())) };
                    let ip = match r.family.as_str() {
                        "ipv4" => "4",
                        "ipv6" => "6",
                        _ => "4+6",
                    };
                    println!("  {}{:<16} {ip:<3} {} {} -> {}{ports}{ifs}{state}{other}  [{}]  {} hits{}", "  ".repeat(p.depth), r.verdict(), w(&r.proto), w(&r.src), w(&r.dst), p.owner, r.packets, if r.comment.is_empty() { String::new() } else { format!("  # {}", r.comment) });
                }
                if tab.is_none() {
                    for x in pol {
                        println!("  policy {x}");
                    }
                }
            }
            return ExitCode::SUCCESS;
        }
        ("fw", Some("bans")) => {
            let b = sys::diag::bans();
            if o.json {
                let v: std::collections::BTreeMap<String, Vec<String>> = b.into_iter().collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else if !util::which("fail2ban-client") {
                println!("fail2ban isn't installed");
            } else {
                for (jail, ips) in &b {
                    println!("{jail:<20} {}", if ips.is_empty() { "none banned".to_string() } else { ips.join(" ") });
                }
            }
            return ExitCode::SUCCESS;
        }
        ("fw", Some("unban")) if !ctx.have("fail2ban-client") => Err("fail2ban isn't installed".into()),
        ("fw", Some("unban")) => sys::diag::unban_plan(&arg(1), &arg(2)),
        ("fw", Some("preset")) if rest.len() == 1 => {
            use sys::fwpresets;
            println!("listening    what listens now: one allow per port other machines can reach (client and ephemeral ports skipped)");
            for p in fwpresets::PRESETS {
                let ports = p.ports.iter().map(|(n, pr, _)| format!("{n}/{pr}")).collect::<Vec<_>>().join(" ");
                println!("{:<12} {}{}", p.id, p.title, if ports.is_empty() { String::new() } else { format!(": {ports}") });
            }
            println!("SSH is always allowed. ctrlpanel fw preset NAME [from ADDRESS] [only]");
            return ExitCode::SUCCESS;
        }
        ("fw", Some("preset")) => {
            use sys::fwpresets;
            let st = sys::firewall::state(&ctx);
            let (listeners, conns) = sys::net::sockets_both();
            let ssh = fwpresets::ssh_ports(&listeners, sys::sshkeys::checked_connection(&conns).as_deref());
            let (mut from, mut only) = (String::new(), false);
            let mut words = rest.get(2..).unwrap_or(&[]).iter();
            let mut bad = None;
            while let Some(w) = words.next() {
                match w.as_str() {
                    "from" => from = words.next().cloned().unwrap_or_default(),
                    "only" => only = true,
                    other => bad = Some(format!("unknown argument {}: give from ADDRESS or only", util::sanitize(other))),
                }
            }
            let set = match arg(1).as_str() {
                "listening" => Ok(("allow what listens now".to_string(), fwpresets::from_listening(&listeners, &ssh))),
                id => fwpresets::PRESETS.iter().find(|p| p.id == id).map(|p| (p.title.to_string(), fwpresets::from_preset(p, &ssh))).ok_or_else(|| format!("no rule set {}; `ctrlpanel fw preset` lists them", util::sanitize(id))),
            };
            match (bad, set) {
                (Some(e), _) | (None, Err(e)) => Err(e),
                (None, Ok((title, wants))) => fwpresets::plan(&ctx, &st, &title, &wants, if from == "any" { "" } else { &from }, only, util::systemd_timer()),
            }
        }
        // a rule changed in place: new fields, or (`as`) the rule as the tool writes it
        ("fw", Some("edit")) => m::fw_rules(&ctx).and_then(|(tool, have)| {
            let n: usize = arg(1).parse().map_err(|_| "give the rule's number from `ctrlpanel fw`".to_string())?;
            let old = have.get(n).ok_or_else(|| format!("there is no rule {n}"))?;
            let st = sys::firewall::state(&ctx);
            let new = if arg(2) == "as" {
                m::fw_raw_rule(&tool, &rest[3.min(rest.len())..].join(" "))?
            } else {
                // [tcp|udp|any] [from ADDRESS] [on IFACE], after ACTION and PORT
                let mut words = rest.get(4..).unwrap_or(&[]).iter();
                let (mut proto, mut from, mut on) = ("any".to_string(), String::new(), String::new());
                while let Some(w) = words.next() {
                    match w.as_str() {
                        "from" => from = words.next().cloned().unwrap_or_default(),
                        "on" => on = words.next().cloned().unwrap_or_default(),
                        p @ ("tcp" | "udp" | "any") => proto = p.to_string(),
                        other => return Err(format!("unknown argument {}: give tcp, udp, any, from ADDRESS or on IFACE", util::sanitize(other))),
                    }
                }
                sys::firewall::rule_on(&ctx, &st, &arg(2), &arg(3), &proto, &from, &on)?
            };
            if new.text == old.text {
                return Err("nothing changed".into());
            }
            sys::firewall::replace_plan(&ctx, &st, old, &new, util::systemd_timer())
        }),
        ("fw", Some("delete")) => m::fw_rules(&ctx).and_then(|(_, have)| {
            // N is the rule's position in `ctrlpanel fw`, read again just now.
            let n: usize = arg(1).parse().map_err(|_| "give the rule's number from `ctrlpanel fw`".to_string())?;
            let r = have.get(n).ok_or_else(|| format!("there is no rule {n}"))?;
            sys::firewall::rule_plan(&ctx, &sys::firewall::state(&ctx), r, false, util::systemd_timer())
        }),
        _ => Err(format!("unknown command: ctrlpanel {cmd} {}; see `ctrlpanel --help`", util::sanitize(sub.unwrap_or("")))),
    };
    match plan {
        Ok(mut p) => {
            // the interface a new firewall rule names: `on IFACE`, `in IFACE`, `masquerade add IFACE`
            let words: Vec<&str> = rest.iter().map(String::as_str).collect();
            let after = |w: &str| words.windows(2).find(|x| x[0] == w).map(|x| x[1]);
            let iface = match (cmd, words.as_slice()) {
                ("fw", ["add" | "edit", ..]) => after("on"),
                ("fw", ["forward", "add", ..]) => after("in"),
                ("fw", ["masquerade", "add", i]) => Some(*i),
                _ => None,
            };
            p.notes.extend(iface.filter(|i| *i != "any").and_then(|i| m::iface_note(&ctx, i)));
            apply(&engine(), &p, o)
        }
        Err(e) => fail(e),
    }
}

/// Print preload or module findings: level, kind, place and what, plus the note for alerts
/// and items to review.
fn print_hits(hits: &[sys::preload::Hit]) {
    use sys::preload::Level;
    for h in hits {
        let lv = match h.level {
            Level::Alert => paint("ALERT ", "1;31"),
            Level::Review => paint("review", "33"),
            Level::Info => paint("info  ", "2"),
        };
        println!("{lv}  {:<12} {}  {}", h.kind, paint(&h.place, "36"), h.what);
        if h.level != Level::Info {
            println!("{:20}{}", "", paint(&h.note, "2"));
        }
    }
}

/// Exit status 2 when any finding is an alert, so a monitoring job can act on it.
fn alert_code(hits: &[&sys::preload::Hit]) -> ExitCode {
    if hits.iter().any(|h| h.level == sys::preload::Level::Alert) { ExitCode::from(2) } else { ExitCode::SUCCESS }
}

/// Troubleshoot (sys::troubleshoot): findings worst first, and the USE grid.
/// Every temperature sensor, its level and limits (each with where it comes from), as the
/// Dashboard's c shows them.
fn temps_cmd(o: &Opts) -> ExitCode {
    use sys::hw::Heat;
    let root = fsys::Root::default();
    let in_container = util::container_kind().is_some();
    let t = if in_container { sys::hw::temps(&root) } else { sys::hw::everything(&root).0 };
    let hints = if in_container { Vec::new() } else { sys::hw::hints(&root, &t) };
    if o.json {
        // each sensor with its level, for monitoring scripts
        let v: Vec<serde_json::Value> = t
            .iter()
            .map(|x| {
                let mut j = serde_json::to_value(x).unwrap_or_default();
                j["level"] = serde_json::json!(x.level());
                j
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return ExitCode::SUCCESS;
    }
    if t.is_empty() {
        println!("no temperature sensors (normal in a VM or container; on hardware, load coretemp, k10temp or drivetemp)");
    }
    for h in &hints {
        println!("{}", paint(&format!("▸ {h}"), "33"));
    }
    if t.is_empty() {
        return ExitCode::SUCCESS;
    }
    let at = |x: &sys::hw::Temp, h: Heat| x.limits.iter().find(|l| l.level == h).map(|l| format!("{}{:.0}", if l.assumed { "~" } else { "" }, l.celsius)).unwrap_or_else(|| "-".into());
    println!("{:<24} {:>7}  {:<9} {:>5} {:>5} {:>5}  DRIVER", "SENSOR", "NOW °C", "STATE", "WARM", "HOT", "CRIT");
    for x in &t {
        let h = x.level();
        let color = match h {
            Heat::Good => "32",
            Heat::Warm => "33",
            Heat::Hot => "31",
            Heat::Critical => "1;7;31",
        };
        println!("{:<24} {:>7.1}  {} {:>5} {:>5} {:>5}  {}", util::ellipsize(&x.label, 24), x.celsius, paint(&format!("{:<9}", h.label()), color), at(x, Heat::Warm), at(x, Heat::Hot), at(x, Heat::Critical), x.driver);
        for l in &x.limits {
            println!("{:34}{}", "", paint(&format!("{} {:.0}: {}", l.level.label().to_lowercase(), l.celsius, l.source), "2"));
        }
    }
    println!("{}", paint("~: ctrlpanel's rule of thumb, where the hardware gives no number", "2"));
    ExitCode::SUCCESS
}

/// SMART (sys::smart): every drive's health in a table, or everything about one; self-tests,
/// aborting one, and turning SMART on.
/// `net diagnose|speed|path|compare|lan|tcp|history`: Network › Diagnose on the command line.
/// ctrlpanel net usage | alerts | monitor | sample: the network monitor (history and alerts).
fn netmon_cmd(d: &Distro, verb: &str, rest: &[String], o: &Opts) -> ExitCode {
    use sys::netmetrics as mx;
    use sys::netmon as nm;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let json = |v: &dyn erased_json::Ser| println!("{}", v.json());
    let ctx = Ctx::system(d.family);
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let change = |p: Result<Plan, String>| -> ExitCode {
        if !util::is_root() && !o.dry {
            return fail("that changes the system: it needs root (try --dry-run to preview)".into());
        }
        match p {
            Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
            Err(e) => fail(e),
        }
    };
    let now = util::now_epoch() as i64;
    match verb {
        "sample" => {
            if !words.is_empty() {
                return fail("usage: ctrlpanel net sample [--dry-run] [--json]".into());
            }
            match nm::sample(!o.dry) {
                Ok(r) => {
                    if o.json {
                        json(&r);
                    } else {
                        if r.rows.is_empty() {
                            for (name, state, speed) in &r.read {
                                println!("  {:<15} {}{}  (baseline)", name, state.label(), speed.map(|s| format!(", {s} Mb/s")).unwrap_or_default());
                            }
                        }
                        for row in &r.rows {
                            let (rx, tx) = row.mbps();
                            println!("  {:<15} ↓ {:>9} Mb/s  ↑ {:>9} Mb/s  {:>4} s  {}", row.iface, nm::fmt_rate(rx), nm::fmt_rate(tx), row.secs, row.state.label());
                        }
                        for e in &r.events {
                            println!("{} {}", paint(if e.kind == "alert" { "ALERT" } else { "CLEAR" }, if e.kind == "alert" { "31;1" } else { "32" }), e.msg);
                        }
                        for n in &r.notes {
                            println!("{}", paint(&format!("note: {n}"), "33"));
                        }
                        println!("{} interface(s), {} rule(s){}", r.read.len(), r.rules, if o.dry { ", nothing written (dry run)" } else { "" });
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "monitor" => {
            let st = nm::status(&ctx);
            match words.as_slice() {
                [] | ["status"] => {
                    if o.json {
                        json(&st);
                    } else {
                        println!("{}", st.summary());
                        println!("rules: {}{}", nm::RULES, if st.rules_file { format!(" ({} rule(s))", st.config.rules.len()) } else { " (none yet: turning monitoring on writes the defaults)".into() });
                        if !st.rules_problem.is_empty() {
                            println!("{}", paint(&format!("note: {}", st.rules_problem), "33"));
                        }
                        for a in st.firing() {
                            println!("{} {}{} since {}: {}", paint("ALERT", "31;1"), a.rule, if a.iface.is_empty() { String::new() } else { format!(" on {}", a.iface) }, util::fmt_local(a.since), a.value);
                        }
                    }
                    ExitCode::SUCCESS
                }
                ["on"] => change(nm::on_plan(&ctx, &st)),
                ["off"] => change(nm::off_plan(&st)),
                ["keep", n] => change(n.parse().map_err(|_| "keep DAYS: a number of days".to_string()).and_then(|n| nm::keep_plan(&ctx, n))),
                ["prometheus", "off"] => change(mx::endpoint_off_plan(&ctx)),
                ["prometheus", "on", more @ ..] => {
                    let mut listen = mx::DEFAULT_LISTEN.to_string();
                    let mut allow: Vec<String> = Vec::new();
                    let mut it = more.iter();
                    while let Some(w) = it.next() {
                        match (*w, it.clone().next()) {
                            ("listen", Some(v)) => {
                                listen = v.to_string();
                                it.next();
                            }
                            ("allow", Some(_)) => {
                                allow.extend(it.by_ref().map(|a| a.to_string()));
                            }
                            _ => return fail("usage: ctrlpanel net monitor prometheus on [listen ADDR:PORT] [allow ADDR|CIDR...]".into()),
                        }
                    }
                    change(mx::endpoint_plan(&ctx, &listen, &allow))
                }
                ["textfile", "off"] => change(mx::textfile_plan(&ctx, &st, None)),
                ["textfile"] => match mx::node_exporter_dir(std::path::Path::new("/proc")) {
                    Some(d) => change(mx::textfile_plan(&ctx, &st, Some(&d))),
                    None => fail("textfile DIR: node_exporter's --collector.textfile.directory (none found running)".into()),
                },
                ["textfile", dir] => change(mx::textfile_plan(&ctx, &st, Some(dir))),
                _ => fail("usage: ctrlpanel net monitor [status] | on | off | keep DAYS | prometheus on [listen ADDR:PORT] [allow CIDR...] | prometheus off | textfile [DIR|off]".into()),
            }
        }
        "alerts" => {
            let st = nm::status(&ctx);
            match words.as_slice() {
                [] => {
                    if o.json {
                        json(&serde_json::json!({"rules": st.config.rules, "errors": st.config.errors, "alerts": st.alerts}));
                        return ExitCode::SUCCESS;
                    }
                    println!("{}", st.summary());
                    if st.config.rules.is_empty() && st.config.errors.is_empty() {
                        println!("no rules ({}): ctrlpanel net alerts add RULE, or net monitor on for the defaults", nm::RULES);
                    }
                    for (i, r) in st.config.rules.iter().enumerate() {
                        let mine: Vec<&nm::Alert> = st.alerts.iter().filter(|a| a.rule == r.text).collect();
                        let firing: Vec<&str> = mine.iter().filter(|a| a.firing).map(|a| if a.iface.is_empty() { "now" } else { a.iface.as_str() }).collect();
                        let state = if !firing.is_empty() { paint(&format!("ALERT {}", firing.join(", ")), "31;1") } else if mine.is_empty() { paint("not checked yet", "2") } else { paint("ok", "32") };
                        println!("  {:>2}  {:<40} {}  ({})", i + 1, r.text, state, r.describe());
                    }
                    for (l, e) in &st.config.errors {
                        println!("  {}", paint(&format!("line {l}: {e}"), "31"));
                    }
                    ExitCode::SUCCESS
                }
                ["log"] => {
                    if o.json {
                        json(&st.events);
                    } else {
                        if st.events.is_empty() {
                            println!("no alerts yet");
                        }
                        for e in &st.events {
                            println!("{}  {} {}", util::fmt_local(e.t), paint(if e.kind == "alert" { "ALERT" } else { "CLEAR" }, if e.kind == "alert" { "31;1" } else { "32" }), e.msg);
                        }
                    }
                    ExitCode::SUCCESS
                }
                ["add", rule @ ..] if !rule.is_empty() => change(nm::rule_plan(&ctx, None, Some(&rule.join(" ")))),
                ["remove", n] => match n.parse::<usize>().ok().and_then(|n| st.config.rules.get(n.wrapping_sub(1))) {
                    Some(r) => change(nm::rule_plan(&ctx, Some(r.line), None)),
                    None => fail(format!("remove N: a rule's number, 1 to {} (ctrlpanel net alerts lists them)", st.config.rules.len())),
                },
                _ => fail("usage: ctrlpanel net alerts [log] | add RULE... | remove N".into()),
            }
        }
        "usage" => {
            let mut range = ("24 h", 86_400i64);
            let mut iface: Option<&str> = None;
            let mut i = 0;
            while i < words.len() {
                let w = words[i];
                let r = if w == "range" {
                    i += 1;
                    words.get(i).copied()
                } else if nm::range_secs(w).is_some() {
                    Some(w)
                } else {
                    None
                };
                match r {
                    Some(r) => match nm::range_secs(r) {
                        Some(secs) => range = (nm::RANGES.iter().find(|x| x.1 == secs).map(|x| x.0).unwrap_or(r), secs),
                        None => return fail(format!("{}: a range is 1h, 6h, 24h, 7d or 30d", util::sanitize(r))),
                    },
                    None if w == "range" => return fail("range needs a value: 1h, 6h, 24h, 7d or 30d".into()),
                    None if iface.is_none() && nm::recordable(w) => iface = Some(w),
                    None => return fail(format!("{}: give an interface and a range (1h, 6h, 24h, 7d, 30d)", util::sanitize(w))),
                }
                i += 1;
            }
            let all = nm::usage_from(std::path::Path::new(nm::DATA_DIR), now - range.1, now, 48);
            let u: Vec<&nm::Usage> = all.iter().filter(|u| iface.is_none_or(|i| u.iface == i)).collect();
            if o.json {
                json(&u);
                return ExitCode::SUCCESS;
            }
            if u.is_empty() {
                let st = nm::status(&ctx);
                return fail(if st.via.is_empty() && st.days == 0 {
                    "no samples: monitoring is off (ctrlpanel net monitor on)".into()
                } else {
                    format!("no samples in the last {}{}", range.0, iface.map(|i| format!(" for {}", util::sanitize(i))).unwrap_or_default())
                });
            }
            println!("{} (the last {}, per minute: peaks are the busiest minute)", paint("Network usage", "1"), range.0);
            let h = ["IFACE", "↓ AVG", "↑ AVG", "↓ PEAK", "↑ PEAK", "↓ TOTAL", "↑ TOTAL", "ERRORS", "DROPS", "DOWN", "Mb/s"];
            println!("  {:<15} {:>9} {:>9} {:>9} {:>9} {:>10} {:>10} {:>7} {:>7} {:>5}  {}", h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8], h[9], h[10]);
            for x in u {
                let sum: Vec<f64> = x.rx_series.iter().zip(&x.tx_series).map(|(a, b)| if *a < 0.0 { -1.0 } else { a + b }).collect();
                println!(
                    "  {:<15} {:>9} {:>9} {:>9} {:>9} {:>10} {:>10} {:>7} {:>7} {:>5}  {}",
                    x.iface,
                    nm::fmt_rate(x.rx_avg),
                    nm::fmt_rate(x.tx_avg),
                    nm::fmt_rate(x.rx_peak),
                    nm::fmt_rate(x.tx_peak),
                    util::fmt_bytes(x.rx),
                    util::fmt_bytes(x.tx),
                    x.errors,
                    x.drops,
                    if x.down_mins > 0 { format!("{}m", x.down_mins) } else { "-".into() },
                    nm::spark(&sum)
                );
            }
            ExitCode::SUCCESS
        }
        "metrics" => match words.as_slice() {
            [] if o.http => match mx::serve_stdio() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(format!("metrics: {e}")),
            },
            [] => {
                print!("{}", mx::render_system());
                ExitCode::SUCCESS
            }
            _ => fail("usage: ctrlpanel net metrics [--http]".into()),
        },
        "egress" => {
            let prog = match words.as_slice() {
                [] => None,
                [p] => Some(*p),
                _ => return fail("usage: ctrlpanel net egress [PROGRAM] [--json]".into()),
            };
            let path = std::path::Path::new(nm::DATA_DIR).join("egress.json");
            let e = match std::fs::read_to_string(&path) {
                Ok(t) => match serde_json::from_str::<sys::netegress::Egress>(&t) {
                    Ok(e) => e,
                    Err(err) => return fail(format!("{}: {err}", path.display())),
                },
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    let st = nm::status(&ctx);
                    if o.json {
                        json(&st.egress);
                        return ExitCode::SUCCESS;
                    }
                    println!("{} program(s) connect out; which, and to where, is kept for root alone ({}, mode 0600)", st.egress.programs.len(), path.display());
                    return ExitCode::SUCCESS;
                }
                Err(_) => {
                    let st = nm::status(&ctx);
                    return fail(if st.via.is_empty() { "no egress profile: monitoring is off (ctrlpanel net monitor on)".into() } else { "no egress profile yet: it starts at the next sample".into() });
                }
            };
            let pick: Vec<(&String, &sys::netegress::Prog)> = e.programs.iter().filter(|(k, p)| prog.is_none_or(|q| sys::netegress::matches(q, k, &p.unit))).collect();
            if let Some(q) = prog
                && pick.is_empty()
            {
                return fail(format!("{}: no program in the profile matches (a path, a name or a unit)", util::sanitize(q)));
            }
            if o.json {
                json(&pick.iter().map(|(k, p)| ((*k).clone(), (*p).clone())).collect::<std::collections::BTreeMap<String, sys::netegress::Prog>>());
                return ExitCode::SUCCESS;
            }
            println!("{} (learning since {}; {} connection(s) with no process to name in the last sample)", paint("Egress profile", "1"), util::fmt_local(e.started), e.unnamed);
            if prog.is_none() {
                let h = ["PROGRAM", "UNIT", "NOW", "DESTS", "PORTS", "FIRST SEEN", "LAST SEEN"];
                println!("  {:<44} {:<28} {:>4} {:>6}  {:<24} {:<17} {}", h[0], h[1], h[2], h[3], h[4], h[5], h[6]);
                for (k, p) in &pick {
                    let mut ports: Vec<(&String, &sys::netegress::Seen)> = p.ports.iter().collect();
                    ports.sort_by(|a, b| b.1.n.cmp(&a.1.n).then(a.0.cmp(b.0)));
                    let ports: Vec<&str> = ports.iter().take(4).map(|(k, _)| k.as_str()).collect();
                    let name = format!("{k:<44}");
                    let name = if k.contains(" (deleted)") { paint(&name, "31") } else { name };
                    println!("  {} {:<28} {:>4} {:>6}  {:<24} {:<17} {}", name, if p.unit.is_empty() { "-" } else { &p.unit }, p.now, p.dests.len(), ports.join(" "), util::fmt_local(p.seen.first), util::fmt_local(p.seen.last));
                }
                return ExitCode::SUCCESS;
            }
            for (k, p) in &pick {
                println!();
                println!("{}  unit {}  since {}, last {}, {} connection(s) now", paint(k, "1"), if p.unit.is_empty() { "-" } else { &p.unit }, util::fmt_local(p.seen.first), util::fmt_local(p.seen.last), p.now);
                let mut d: Vec<(&String, &sys::netegress::Seen)> = p.dests.iter().collect();
                d.sort_by(|a, b| b.1.last.cmp(&a.1.last).then(a.0.cmp(b.0)));
                for (dest, s) in d {
                    println!("  {:<46} {:<17} {:<17} {:>6}  {}", dest, util::fmt_local(s.first), util::fmt_local(s.last), s.n, sys::geo::label_of(dest));
                }
            }
            ExitCode::SUCCESS
        }
        _ => fail("usage: ctrlpanel net usage|alerts|monitor|sample|egress|metrics".into()),
    }
}

/// ctrlpanel net geoip [ADDRESS|NAME...] | update | remove: where addresses are, from the GeoIP
/// databases on this machine.
fn geoip_cmd(rest: &[String], o: &Opts) -> ExitCode {
    use sys::geo;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let json = |v: &dyn erased_json::Ser| println!("{}", v.json());
    match rest.first().map(String::as_str) {
        Some("update") if rest.len() == 1 => {
            if o.dry {
                println!("would download DB-IP's free Country and ASN Lite databases ({}/dbip-{{country,asn}}-lite-YYYY-MM.mmdb.gz, about 10 MB) into {} (IP geolocation by DB-IP, CC BY 4.0)", geo::DBIP_URL, geo::GEO_DIR);
                return ExitCode::SUCCESS;
            }
            eprintln!("downloading from download.db-ip.com...");
            return match geo::update() {
                Ok(m) => {
                    println!("{m}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            };
        }
        Some("remove") if rest.len() == 1 => {
            if o.dry {
                println!("would remove {}/dbip-country-lite.mmdb and dbip-asn-lite.mmdb", geo::GEO_DIR);
                return ExitCode::SUCCESS;
            }
            return match geo::remove() {
                Ok(m) => {
                    println!("{m}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            };
        }
        Some("update" | "remove") => return fail("usage: ctrlpanel net geoip update|remove".into()),
        _ => {}
    }
    let g = geo::shared();
    if rest.is_empty() {
        let found = geo::find();
        if o.json {
            #[derive(serde::Serialize)]
            struct S<'a> {
                found: &'a [geo::Found],
                country: Option<&'a str>,
                asn: Option<&'a str>,
                credit: Option<String>,
            }
            let used = g.used();
            let pick = |w: &str| used.iter().find(|(k, _)| k.starts_with(w)).map(|(_, f)| f.path.as_str());
            json(&S { found: &found, country: pick("country"), asn: pick("network"), credit: g.credit() });
            return ExitCode::SUCCESS;
        }
        println!("{}", paint("GeoIP databases", "1"));
        if found.is_empty() {
            println!("  none in {}", geo::SEARCH.join(", "));
            println!("  `ctrlpanel net geoip update` downloads DB-IP's free Country and ASN Lite databases (root); geoipupdate's GeoLite2 files work too");
            return ExitCode::SUCCESS;
        }
        for f in &found {
            let used = g.used().iter().any(|(_, u)| u.path == f.path);
            println!("  {:<52} {:<40} built {}  {}{}", f.path, util::sanitize(&f.database_type), util::fmt_local(f.build_epoch as i64), util::fmt_bytes(f.size), if used { "  (in use)" } else { "" });
        }
        if let Some(c) = g.credit() {
            println!("{c}");
        }
        return ExitCode::SUCCESS;
    }
    // addresses, or names to resolve
    let mut out: Vec<(String, std::net::IpAddr, geo::Place)> = vec![];
    for w in rest {
        let addrs: Vec<std::net::IpAddr> = match geo::addr_in(w) {
            Some(ip) => vec![ip],
            None => {
                if !w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') || w.starts_with('-') {
                    return fail(format!("{}: not an address or a host name", util::sanitize(w)));
                }
                match std::net::ToSocketAddrs::to_socket_addrs(&(w.as_str(), 0)) {
                    Ok(it) => {
                        let mut v: Vec<std::net::IpAddr> = it.map(|a| a.ip()).collect();
                        v.sort();
                        v.dedup();
                        v
                    }
                    Err(e) => return fail(format!("{}: {e}", util::sanitize(w))),
                }
            }
        };
        for ip in addrs {
            out.push((w.clone(), ip, g.lookup(ip)));
        }
    }
    if o.json {
        #[derive(serde::Serialize)]
        struct R<'a> {
            query: &'a str,
            address: String,
            #[serde(flatten)]
            place: &'a geo::Place,
        }
        json(&out.iter().map(|(q, ip, p)| R { query: q, address: ip.to_string(), place: p }).collect::<Vec<_>>());
        return ExitCode::SUCCESS;
    }
    if !g.any() && out.iter().any(|(_, _, p)| p.special.is_empty()) {
        eprintln!("{}", paint("note: no GeoIP database here; `ctrlpanel net geoip update` downloads DB-IP's free ones (root)", "33"));
    }
    for (_, ip, p) in &out {
        let what = if !p.special.is_empty() {
            p.special.clone()
        } else {
            let mut v = vec![];
            if !p.country.is_empty() {
                v.push(if p.country_name.is_empty() { p.country.clone() } else { format!("{} ({})", p.country, p.country_name) });
            }
            if !p.city.is_empty() {
                v.push(p.city.clone());
            }
            if let Some(a) = p.asn {
                v.push(format!("AS{a}{}", if p.org.is_empty() { String::new() } else { format!(" {}", p.org) }));
            }
            if v.is_empty() { "not in the databases".into() } else { v.join("  ") }
        };
        println!("{:<40} {}{}", ip.to_string(), what, if p.network.is_empty() { String::new() } else { format!("  [{}]", p.network) });
    }
    if let Some(c) = g.credit()
        && out.iter().any(|(_, _, p)| !p.country.is_empty() || p.asn.is_some())
    {
        println!("{}", paint(&c, "2"));
    }
    ExitCode::SUCCESS
}

/// ctrlpanel net whois ADDRESS|ASN|DOMAIN: the registry's record, over RDAP.
fn whois_cmd(rest: &[String], o: &Opts) -> ExitCode {
    use sys::rdap;
    let json = |v: &dyn erased_json::Ser| println!("{}", v.json());
    let [q] = rest else {
        eprintln!("usage: ctrlpanel net whois ADDRESS|AS-NUMBER|DOMAIN [--json]");
        return ExitCode::from(1);
    };
    let q = match rdap::parse(q) {
        Ok(q) => q,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    match rdap::lookup(&q) {
        Ok(a) => {
            if o.json {
                json(&a);
                return ExitCode::SUCCESS;
            }
            let rows = a.rows();
            let w = rows.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(10).min(18);
            for (k, v) in rows {
                println!("{} {}", paint(&format!("{k:<w$}"), "1"), v);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

/// Set by Ctrl-C while a capture or `net connections watch` runs: it stops and prints what it saw.
static CAPTURE_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn capture_sigint(_: libc::c_int) {
    CAPTURE_STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// ctrlpanel net capture [IFACE|any] [seconds N] [count N] [snap N] [size MB] [write FILE]
/// [promisc] [quiet] [filter WORDS...] | net capture read FILE [count N] [quiet] [filter WORDS...]
fn capture_cmd(rest: &[String], o: &Opts) -> ExitCode {
    use sys::netcap as nc;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let usage = "usage: ctrlpanel net capture [IFACE|any] [seconds N] [count N] [snap BYTES] [size MB] [write FILE] [promisc] [quiet] [filter WORDS...]\n       ctrlpanel net capture read FILE [count N] [quiet] [filter WORDS...]";
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let ifs = nc::interfaces();
    let mut s = nc::Setup::default();
    let (mut read, mut quiet, mut seconds_given, mut count_given) = (None::<String>, false, false, false);
    let mut i = 0;
    while i < words.len() {
        let w = words[i];
        let num = |i: usize, lo: u64, hi: u64| -> Result<u64, String> {
            let v = words.get(i + 1).ok_or_else(|| format!("{w} needs a number"))?;
            v.parse::<u64>().ok().filter(|n| (lo..=hi).contains(n)).ok_or_else(|| format!("{w} {}: a number from {lo} to {hi}", util::sanitize(v)))
        };
        let r = match w {
            "read" if i == 0 => match words.get(1).filter(|f| !f.is_empty()) {
                Some(f) => {
                    read = Some(f.to_string());
                    i += 2;
                    continue;
                }
                None => Err("read needs a file".to_string()),
            },
            "seconds" => num(i, 0, 86_400).map(|n| {
                s.seconds = n;
                seconds_given = true;
            }),
            "count" => num(i, 1, 10_000_000).map(|n| {
                s.count = n;
                count_given = true;
            }),
            "snap" => num(i, 64, nc::SNAP_MAX as u64).map(|n| s.snap = n as usize),
            "size" => num(i, 1, 10_240).map(|n| s.size = n << 20),
            "write" => match words.get(i + 1).filter(|f| !f.is_empty()) {
                Some(f) => {
                    s.write = Some(std::path::PathBuf::from(f));
                    Ok(())
                }
                None => Err("write needs a file".to_string()),
            },
            "promisc" | "quiet" => {
                if w == "promisc" {
                    s.promisc = true;
                } else {
                    quiet = true;
                }
                i += 1;
                continue;
            }
            "filter" => {
                match nc::parse_filter(&words[i + 1..].join(" ")) {
                    Ok(f) => s.filter = f,
                    Err(e) => return fail(format!("filter: {e}")),
                }
                break;
            }
            "any" if i == 0 => {
                i += 1;
                continue;
            }
            name if i == 0 && ifs.values().any(|(n, _)| n == name) => {
                s.iface = Some(name.to_string());
                i += 1;
                continue;
            }
            other => Err(format!("{}: {}", util::sanitize(other), if i == 0 { "not an interface here, nor a word this takes" } else { "not a word this takes" })),
        };
        if let Err(e) = r {
            return fail(format!("{e}\n{usage}"));
        }
        i += 2;
    }
    if read.is_some() && (s.write.is_some() || s.promisc || s.iface.is_some() || seconds_given) {
        return fail("read takes count, quiet and filter only".into());
    }
    if count_given && !seconds_given {
        s.seconds = 0;
    }
    if read.is_none() && !util::is_root() {
        return fail("capturing packets needs root (CAP_NET_RAW); `ctrlpanel net capture read FILE` reads a capture file as anyone".into());
    }
    if let (Some(f), true) = (&s.write, o.dry) {
        return dry(&format!("capture on {} and write the packets to {}", s.iface.as_deref().unwrap_or("every interface"), util::sanitize(&f.display().to_string())));
    }
    // SAFETY: setting a signal disposition to a handler that only stores to an atomic.
    unsafe { libc::signal(libc::SIGINT, capture_sigint as *const () as libc::sighandler_t) };
    let iface_names: std::collections::BTreeMap<i32, String> = ifs.iter().map(|(i, (n, _))| (*i, n.clone())).collect();
    let mut st = nc::Stats::default();
    let mut packets: Vec<serde_json::Value> = Vec::new();
    let mut each = |p: &nc::Packet, d: &nc::Decoded, prog: &str| {
        st.add(p, d, prog);
        let iface = if read.is_some() { if p.ifindex > 0 { format!("if{}", p.ifindex) } else { String::new() } } else { iface_names.get(&p.ifindex).map(|n| util::sanitize(n)).unwrap_or_else(|| p.ifindex.to_string()) };
        if o.json {
            if packets.len() < 100_000 {
                packets.push(serde_json::json!({"t": p.sec as f64 + f64::from(p.nsec) / 1e9, "iface": iface, "dir": nc::dir(p.pkttype), "proto": d.proto, "src": d.src, "dst": d.dst, "len": p.len, "info": d.info, "names": d.names, "program": prog}));
            }
        } else if !quiet {
            let arrow = if d.dst.is_empty() { String::new() } else { format!(" → {}", d.dst) };
            println!("{} {:<8} {:<5} {:<6} {}{arrow}  {}{}", nc::clock(p.sec, p.nsec), iface, nc::dir(p.pkttype), d.proto, d.src, d.info, if prog.is_empty() { String::new() } else { format!("  [{prog}]") });
        }
    };
    let (end, note) = match &read {
        Some(f) => match nc::run_file(std::path::Path::new(f), s.filter.as_ref(), s.count, &CAPTURE_STOP, &mut each) {
            Ok(x) => x,
            Err(e) => return fail(e),
        },
        None => {
            if !o.json && !quiet {
                eprintln!(
                    "capturing on {}{}{} (Ctrl-C stops)",
                    s.iface.as_deref().unwrap_or("every interface"),
                    if s.seconds > 0 { format!(" for {} s", s.seconds) } else { String::new() },
                    if s.count > 0 { format!(", {} packets at most", s.count) } else { String::new() }
                );
            }
            match nc::run_live(&s, &CAPTURE_STOP, &mut each, &mut |_| {}) {
                Ok(e) => (e, None),
                Err(e) => return fail(e),
            }
        }
    };
    if o.json {
        let mut flows: Vec<&nc::Flow> = st.flows.values().collect();
        flows.sort_by_key(|f| std::cmp::Reverse(f.bytes_ab + f.bytes_ba));
        let mut names: Vec<&nc::Name> = st.names.values().collect();
        names.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
        let mut hosts: Vec<(&String, &nc::Host)> = st.hosts.iter().collect();
        hosts.sort_by_key(|h| std::cmp::Reverse(h.1.sent + h.1.received));
        let out = serde_json::json!({
            "packets": packets,
            "summary": {"read": end.read, "passed": end.passed, "dropped": end.dropped, "bytes": st.bytes, "seconds": end.secs, "why": end.why, "note": note, "file": end.file,
                "protocols": st.protos, "conversations": flows.iter().take(200).collect::<Vec<_>>(), "names": names.iter().take(500).collect::<Vec<_>>(),
                "hosts": hosts.iter().take(200).map(|(k, h)| serde_json::json!({"host": k, "sent": h.sent, "received": h.received, "packets": h.packets})).collect::<Vec<_>>(), "untracked": st.untracked}
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return ExitCode::SUCCESS;
    }
    print_capture_summary(&st, &end, note.as_deref());
    ExitCode::SUCCESS
}

/// What a capture saw, after its packets.
fn print_capture_summary(st: &sys::netcap::Stats, end: &sys::netcap::Ended, note: Option<&str>) {
    use sys::netcap as nc;
    println!();
    println!(
        "{} {} packet(s), {} in {:.1} s ({}){}{}",
        paint("Captured", "1"),
        end.passed,
        util::fmt_bytes(st.bytes),
        end.secs,
        end.why,
        if end.read != end.passed { format!("; {} read in all, the rest left out by the filter", end.read) } else { String::new() },
        if end.dropped > 0 { paint(&format!("; the kernel dropped {} (its buffer was full)", end.dropped), "33") } else { String::new() }
    );
    if let Some(n) = note {
        println!("{}", paint(&format!("note: {n}"), "33"));
    }
    if st.packets == 0 {
        return;
    }
    let mut protos: Vec<(&String, &(u64, u64))> = st.protos.iter().collect();
    protos.sort_by_key(|p| std::cmp::Reverse(p.1.1));
    println!("Protocols: {}", protos.iter().take(12).map(|(k, (n, b))| format!("{k} {n} ({})", util::fmt_bytes(*b))).collect::<Vec<_>>().join(", "));
    let mut flows: Vec<&nc::Flow> = st.flows.values().collect();
    flows.sort_by_key(|f| std::cmp::Reverse(f.bytes_ab + f.bytes_ba));
    if !flows.is_empty() {
        println!("{}", paint("Conversations, by bytes", "1"));
        for f in flows.iter().take(15) {
            // where the far end is: the endpoint that isn't private or local
            let far = [&f.b, &f.a].into_iter().map(|e| sys::geo::label_of(e)).find(|l| !l.is_empty() && !sys::geo::is_local_label(l)).unwrap_or_default();
            println!("  {:<10} {:<40} ↔ {:<40} {:>6} pkts {:>10}  {}{}{}", f.proto, f.a, f.b, f.packets_ab + f.packets_ba, util::fmt_bytes(f.bytes_ab + f.bytes_ba), f.name, if f.program.is_empty() { String::new() } else { format!("  [{}]", f.program) }, if far.is_empty() { String::new() } else { format!("  {{{far}}}") });
        }
        if flows.len() > 15 {
            println!("  and {} more", flows.len() - 15);
        }
    }
    let mut names: Vec<&nc::Name> = st.names.values().collect();
    names.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
    if !names.is_empty() {
        println!("{}", paint("Names", "1"));
        for n in names.iter().take(25) {
            println!("  {:<5} {:<50} ×{:<5} {}{}", n.kind, n.name, n.count, if n.client.is_empty() { String::new() } else { format!("from {}", n.client) }, if n.program.is_empty() { String::new() } else { format!(" [{}]", n.program) });
        }
        if names.len() > 25 {
            println!("  and {} more", names.len() - 25);
        }
    }
    let mut hosts: Vec<(&String, &nc::Host)> = st.hosts.iter().collect();
    hosts.sort_by_key(|h| std::cmp::Reverse(h.1.sent + h.1.received));
    if !hosts.is_empty() {
        println!("{}", paint("Hosts, by bytes", "1"));
        for (k, h) in hosts.iter().take(10) {
            println!("  {:<40} sent {:>10}  received {:>10}  {:>6} packet(s)  {}", k, util::fmt_bytes(h.sent), util::fmt_bytes(h.received), h.packets, sys::geo::label_of(k));
        }
    }
    if st.untracked > 0 {
        println!("{}", paint(&format!("note: {} conversation(s), host(s) or name(s) past the limits weren't kept", st.untracked), "33"));
    }
    if let Some((path, n, full)) = &end.file {
        println!("Saved {n} packet(s) to {path} (pcap, link type LINUX_SLL2: Wireshark and tcpdump -r read it){}", if *full { paint("; it reached its size limit, the rest wasn't written", "33") } else { String::new() });
    }
}

fn netdiag_cmd(verb: &str, rest: &[String], o: &Opts) -> ExitCode {
    use sys::netdiag as nd;
    use sys::speedtest as sp;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let json = |v: &dyn erased_json::Ser| println!("{}", v.json());
    // words: an interface name (one that exists), keyword VALUE pairs, flags
    let links = nd::links();
    let mut iface: Option<String> = None;
    let mut kv: std::collections::HashMap<String, String> = Default::default();
    let mut flags: Vec<String> = Vec::new();
    let mut free: Vec<String> = Vec::new();
    let keys = ["target", "server", "size", "streams", "port", "seconds"];
    let mut i = 0;
    while i < rest.len() {
        let w = rest[i].as_str();
        if keys.contains(&w) {
            match rest.get(i + 1) {
                Some(v) => kv.insert(w.to_string(), v.clone()),
                None => return fail(format!("{w} needs a value")),
            };
            i += 2;
            continue;
        }
        if matches!(w, "reverse" | "serve") {
            flags.push(w.to_string());
        } else if links.iter().any(|l| l.name == w) && iface.is_none() {
            iface = Some(w.to_string());
        } else {
            free.push(w.to_string());
        }
        i += 1;
    }
    if let Some(n) = &iface
        && !nd::valid_iface(n)
    {
        return fail(format!("{} isn't an interface name", util::sanitize(n)));
    }
    // a word too many is an interface that isn't here: left out, the test ran over another one
    let hosts = usize::from(verb == "path" || (verb == "lan" && !flags.iter().any(|f| f == "serve")));
    if let Some(w) = free.get(hosts) {
        return fail(format!("no interface {}; `ctrlpanel net` lists them", util::sanitize(w)));
    }
    let num = |k: &str, d: u32, lo: u32, hi: u32| -> Result<u32, String> {
        match kv.get(k) {
            None => Ok(d),
            Some(v) => v.parse::<u32>().ok().filter(|n| (lo..=hi).contains(n)).ok_or_else(|| format!("{k} takes a number from {lo} to {hi}")),
        }
    };
    let target = kv.get("target").cloned().unwrap_or_else(|| nd::DEFAULT_TARGET.to_string());
    if !sys::diag::valid_host(&target) {
        return fail("target takes a host name or address".into());
    }
    let mark = |s: nd::St| match s {
        nd::St::Ok => paint(s.mark(), "32"),
        nd::St::Warn => paint(s.mark(), "33"),
        nd::St::Fail => paint(s.mark(), "31"),
        nd::St::Info => paint(s.mark(), "36"),
        nd::St::Skip => paint(s.mark(), "2"),
    };
    match verb {
        "diagnose" => {
            let Some(name) = iface.or_else(|| nd::default_iface(&links)) else {
                return fail("no interface has a default route: name one".into());
            };
            if !o.json {
                println!("{} {} (target {target})", paint("Diagnose", "1"), name);
            }
            let quiet = o.json;
            let checks = nd::diagnose(&nd::Opts { iface: name.clone(), target }, &mut |c| {
                if !quiet {
                    println!("  {} {:<16} {}{}", mark(c.st), c.layer, c.result, c.next.map(|n| paint(&format!("  → {}", n.label), "2")).unwrap_or_default());
                }
            });
            let verdict = nd::verdict(&checks);
            let _ = nd::record(&nd::Entry { when: util::now_epoch(), kind: "diagnose".into(), iface: name.clone(), summary: verdict.clone(), ..Default::default() });
            if o.json {
                json(&serde_json::json!({"interface": name, "verdict": verdict, "checks": checks}));
            } else {
                println!("{}", paint(&verdict, "1"));
            }
            if checks.iter().any(|c| c.st == nd::St::Fail) { ExitCode::from(2) } else { ExitCode::SUCCESS }
        }
        "speed" => {
            let server = match sp::Server::parse(kv.get("server").map(String::as_str).unwrap_or("")) {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            let Some(size) = sp::Size::parse(kv.get("size").map(String::as_str).unwrap_or("normal")) else { return fail("size takes small, normal or large".into()) };
            let streams = match num("streams", 4, 1, 8) {
                Ok(n) => n,
                Err(e) => return fail(e),
            };
            if o.dry {
                return dry(&format!("test the speed against {}, out of {}: {}", server.label(), iface.unwrap_or_else(|| "the default route".into()), size.note()));
            }
            if !o.json {
                eprintln!("speed test against {}, out of {}: {}", server.label(), iface.clone().unwrap_or_else(|| "the default route".into()), size.note());
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let quiet = o.json;
            let printer = std::thread::spawn(move || {
                for e in rx {
                    if let (sp::Event::Phase(p), false) = (e, quiet) {
                        eprintln!("  {p}");
                    }
                }
            });
            let r = sp::run(&sp::Opts { iface: iface.clone(), server, size, streams, cancel: Default::default() }, Some(tx));
            let _ = printer.join();
            let _ = nd::record(&nd::Entry { when: r.when, kind: "speed".into(), iface: r.iface.clone(), summary: r.record_line(), down: r.down_mbps, up: r.up_mbps, idle_ms: r.idle.as_ref().map(|l| l.median), loaded_ms: [&r.loaded_down, &r.loaded_up].iter().filter_map(|l| l.as_ref().map(|l| l.median)).reduce(f64::max) });
            if o.json {
                json(&r);
            } else {
                println!("{}", paint(&r.summary(), "1"));
                if let Some(b) = r.bloat() {
                    println!("latency rose {b:.0} ms under load (bufferbloat)");
                }
                if !r.colo.is_empty() {
                    println!("Cloudflare {} (AS{}, {})", r.colo, r.asn, r.country);
                }
                for n in &r.notes {
                    println!("{}", paint(&format!("note: {n}"), "33"));
                }
            }
            if r.down_mbps.is_some() { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "path" => {
            let Some(host) = free.first().cloned().or_else(|| kv.get("target").cloned()) else { return fail("usage: ctrlpanel net path HOST [IFACE]".into()) };
            if !sys::diag::valid_host(&host) {
                return fail("a host name or address".into());
            }
            match nd::path(&host, iface.as_deref(), 10) {
                Ok((tool, hops)) => {
                    let worst = hops.iter().filter_map(|h| h.loss).fold(0.0, f64::max);
                    let _ = nd::record(&nd::Entry { when: util::now_epoch(), kind: "path".into(), iface: iface.clone().filter(|_| tool != nd::TRACEPATH).unwrap_or_default(), summary: format!("{} hops to {host} ({tool}), worst loss {worst:.0}%", hops.len()), ..Default::default() });
                    if o.json {
                        json(&serde_json::json!({"tool": tool, "hops": hops}));
                    } else {
                        println!("{} {host} ({tool})", paint("Path to", "1"));
                        let f = |x: Option<f64>| x.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into());
                        println!("  {:>3}  {:<40} {:>6} {:>8} {:>8} {:>8}", "HOP", "HOST", "LOSS", "AVG MS", "BEST", "WORST");
                        for h in &hops {
                            println!("  {:>3}  {:<40} {:>6} {:>8} {:>8} {:>8}{}", h.n, h.host, h.loss.map(|l| format!("{l:.0}%")).unwrap_or_else(|| "-".into()), f(h.avg_ms), f(h.best_ms), f(h.worst_ms), h.pmtu.map(|p| format!("  pmtu {p}")).unwrap_or_default());
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "compare" => {
            let q = nd::compare(&target);
            if o.json {
                json(&q);
            } else {
                let h = ["IFACE", "GATEWAY", "DNS", "IPV4", "IPV6", "WEB", "RTT", "VERDICT"];
                println!("  {:<12} {:<12} {:<16} {:<22} {:<12} {:<12} {:<14} {}", h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
                for x in &q {
                    println!("  {:<12} {:<12} {:<16} {:<22} {:<12} {:<12} {:<14} {}", x.iface, util::ellipsize(&x.gateway, 12), util::ellipsize(&x.dns, 16), util::ellipsize(&x.v4, 22), util::ellipsize(&x.v6, 12), util::ellipsize(&x.web, 12), x.rtt_ms.map(|r| format!("{r:.0} ms")).unwrap_or_else(|| "-".into()), x.verdict);
                }
            }
            ExitCode::SUCCESS
        }
        "lan" => {
            let serve = flags.iter().any(|f| f == "serve");
            let host = if serve { String::new() } else {
                match free.first() {
                    Some(h) if sp::valid_host(h) => h.clone(),
                    _ => return fail("usage: ctrlpanel net lan HOST [IFACE] [port N] [seconds N] [streams N] [reverse], or net lan serve [IFACE] [port N]".into()),
                }
            };
            let (port, secs, streams) = match (num("port", 5201, 1, 65535), num("seconds", 10, 1, 60), num("streams", 4, 1, 8)) {
                (Ok(p), Ok(s), Ok(n)) => (p as u16, s, n),
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return fail(e),
            };
            if o.dry {
                return dry(&if serve { format!("wait for one iperf3 test on port {port}") } else { format!("send as much as the link takes to iperf3 on {host}, port {port}, for {secs} s over {streams} connection(s)") });
            }
            if serve && !o.json {
                eprintln!("waiting for one iperf3 test on port {port} (ctrl-c stops): on the other machine run  iperf3 -c THIS-ADDRESS -p {port}");
            }
            match sp::lan(&sp::LanOpts { host, port, iface: iface.clone(), secs, streams, reverse: flags.iter().any(|f| f == "reverse"), cancel: Default::default() }) {
                Ok(r) => {
                    let _ = nd::record(&nd::Entry { when: r.when, kind: "lan".into(), iface: r.iface.clone(), summary: format!("{} {:.1} Mb/s received", r.host, r.received_mbps), down: Some(r.received_mbps), ..Default::default() });
                    if o.json {
                        json(&r);
                    } else {
                        println!("{} sent {:.1} Mb/s, received {:.1} Mb/s{} ({:.0} s, {} connections)", r.host, r.sent_mbps, r.received_mbps, r.retransmits.map(|x| format!(", {x} retransmits")).unwrap_or_default(), r.secs, r.streams);
                        for n in &r.notes {
                            println!("{}", paint(&format!("note: {n}"), "33"));
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "tcp" => {
            let v = nd::tcp_info();
            if o.json {
                json(&v);
            } else {
                let h = ["PEER", "RTT MS", "RTTVAR", "RETRANS", "CWND", "CC", "DELIVERY"];
                println!("  {:<40} {:>8} {:>8} {:>8} {:>6} {:<6} {}", h[0], h[1], h[2], h[3], h[4], h[5], h[6]);
                for t in &v {
                    println!("  {:<40} {:>8} {:>8} {:>8} {:>6} {:<6} {}", t.peer, t.rtt_ms.map(|r| format!("{r:.1}")).unwrap_or_else(|| "-".into()), t.rttvar_ms.map(|r| format!("{r:.1}")).unwrap_or_else(|| "-".into()), t.retrans, t.cwnd.map(|c| c.to_string()).unwrap_or_else(|| "-".into()), t.cc, t.delivery);
                }
            }
            ExitCode::SUCCESS
        }
        _ => {
            let h = nd::history();
            if o.json {
                json(&h);
            } else {
                for e in &h {
                    println!("{}  {:<9} {:<10} {}", util::fmt_local(e.when as i64), e.kind, e.iface, e.summary);
                }
            }
            ExitCode::SUCCESS
        }
    }
}

/// Printing any serializable value as pretty JSON, through one function the commands share.
mod erased_json {
    pub trait Ser {
        fn json(&self) -> String;
    }
    impl<T: serde::Serialize> Ser for T {
        fn json(&self) -> String {
            serde_json::to_string_pretty(self).unwrap_or_default()
        }
    }
}

fn smart_cmd(rest: &[String], o: &Opts) -> ExitCode {
    use sys::smart::{self, Level, Tone};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let need_root = || -> Result<(), String> {
        if !util::is_root() {
            return Err("smartctl opens the drives: run this as root".into());
        }
        if !util::which("smartctl") {
            return Err("smartctl isn't installed: install smartmontools".into());
        }
        Ok(())
    };
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    match words.as_slice() {
        [verb @ ("test" | "abort" | "on"), drive, more @ ..] => {
            if let Err(e) = need_root().or_else(|e| if o.dry { Ok(()) } else { Err(e) }) {
                return fail(e);
            }
            let d = match smart::read_one(drive, true) {
                Ok(d) => d,
                Err(e) => return fail(e),
            };
            let plan = match (*verb, more) {
                ("test", [kind]) => smart::test_plan(&d, kind),
                ("test", _) => Err("usage: ctrlpanel smart test DRIVE short|long".into()),
                ("abort", []) => smart::abort_plan(&d),
                ("on", []) => smart::enable_plan(&d),
                _ => Err(format!("usage: ctrlpanel smart {verb} DRIVE")),
            };
            plan_or_fail(plan, o)
        }
        [drive] => {
            if let Err(e) = need_root() {
                return fail(e);
            }
            let d = match smart::read_one(drive, o.wake) {
                Ok(d) => d,
                Err(e) => return fail(e),
            };
            if o.json {
                let mut j = serde_json::to_value(&d).unwrap_or_default();
                j["level"] = serde_json::json!(d.level());
                j["issues"] = serde_json::json!(d.issues());
                println!("{}", serde_json::to_string_pretty(&j).unwrap_or_default());
            } else {
                for (tone, line) in smart::detail(&d) {
                    let code = match tone {
                        Tone::Head => "1",
                        Tone::Text => "0",
                        Tone::Dim => "2",
                        Tone::Issue(Level::Failing) => "1;31",
                        Tone::Issue(Level::Warn) => "33",
                        Tone::Issue(_) => "36",
                    };
                    println!("{}", if code == "0" { line } else { paint(&line, code) });
                }
            }
            if d.level() == Level::Failing { ExitCode::from(2) } else { ExitCode::SUCCESS }
        }
        [] => {
            if let Err(e) = need_root() {
                return fail(e);
            }
            let mut drives = smart::scan();
            if o.wake {
                drives = drives.into_iter().map(|d| if d.asleep { smart::read_one(&d.name, true).unwrap_or(d) } else { d }).collect();
            }
            let failing = drives.iter().any(|d| d.level() == Level::Failing);
            if o.json {
                let v: Vec<serde_json::Value> = drives
                    .iter()
                    .map(|d| {
                        let mut j = serde_json::to_value(d).unwrap_or_default();
                        j["level"] = serde_json::json!(d.level());
                        j["issues"] = serde_json::json!(d.issues());
                        j
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else if drives.is_empty() {
                println!("no drive SMART can read here (virtual disks have none)");
            } else {
                println!("{:<9} {:<34} {:>5}  {:<15} {:>11} {:>5}  LAST SELF-TEST / MODEL", "DRIVE", "HEALTH", "TEMP", "POWERED ON", "BAD SECTORS", "WEAR");
                for d in &drives {
                    let color = match d.level() {
                        Level::Failing => "1;31",
                        Level::Warn => "33",
                        _ if d.passed == Some(true) => "32",
                        _ => "2",
                    };
                    let na = || "-".to_string();
                    println!(
                        "{:<9} {} {:>5}  {:<15} {:>11} {:>5}  {}  {}",
                        d.name,
                        paint(&format!("{:<34}", util::ellipsize(&d.health(), 34)), color),
                        d.celsius.map(|c| format!("{c:.0}°C")).unwrap_or_else(na),
                        d.hours.map(smart::hours_text).unwrap_or_else(na),
                        d.bad_sectors().map(|b| b.to_string()).unwrap_or_else(na),
                        d.wear.map(|w| format!("{w}%")).unwrap_or_else(na),
                        d.last_test(),
                        paint(&d.model, "2")
                    );
                }
                println!("{}", paint("`ctrlpanel smart DRIVE` shows every attribute and log, and what each finding means", "2"));
            }
            if failing { ExitCode::from(2) } else { ExitCode::SUCCESS }
        }
        _ => fail("usage: ctrlpanel smart [DRIVE] [--wake] [--json] | smart test DRIVE short|long | smart abort DRIVE | smart on DRIVE".into()),
    }
}

fn troubleshoot_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    if rest.first().is_some_and(|w| w == "history") {
        return history_cmd(d, &rest[1..], o);
    }
    let secs = match rest.first().map(|s| s.parse::<f64>()) {
        None => 3.0,
        Some(Ok(s)) if (0.0..=60.0).contains(&s) => s,
        _ => {
            eprintln!("usage: ctrlpanel troubleshoot [SECONDS] [--json]  (SECONDS: 0 to 60, how long to sample the counters)");
            return ExitCode::from(1);
        }
    };
    let r = sys::troubleshoot::run(&security::Ctx::system(d.family), secs);
    if o.json {
        println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
    } else {
        if r.findings.is_empty() {
            println!("nothing wrong found ({:.1} s sampled)", r.sampled);
        }
        for x in &r.findings {
            let color = match x.sev {
                sys::troubleshoot::Sev::Critical => "1;31",
                sys::troubleshoot::Sev::Warn => "33",
                sys::troubleshoot::Sev::Info => "36",
            };
            let lv = paint(&format!("{:<8}", x.sev.label()), color);
            println!("{lv}  {:<11} {}", x.resource, x.what);
            println!("{:22}{}", "", paint(&x.why, "2"));
            println!("{:22}{}", "", paint(&format!("look next: {}", x.next.label), "2"));
        }
        if !r.grid.is_empty() {
            println!();
            let head = ["RESOURCE", "UTILIZATION", "SATURATION", "ERRORS"];
            println!("{:<10} {:<32} {:<40} {}", head[0], head[1], head[2], head[3]);
            for g in &r.grid {
                println!("{:<10} {:<32} {:<40} {}", g.resource, g.utilization.0, g.saturation.0, g.errors.0);
            }
        }
        for s in &r.skipped {
            eprintln!("not checked: {s}");
        }
    }
    if r.findings.iter().any(|x| x.sev == sys::troubleshoot::Sev::Critical) { ExitCode::from(2) } else { ExitCode::SUCCESS }
}

/// The rootkit scan (sys::rootscan): the quick checks, or `deep` with every PID and port
/// probed and the system's files checked against their packages.
fn scan_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    let deep = match rest.first().map(String::as_str) {
        None => false,
        Some("deep") => true,
        Some(other) => {
            eprintln!("unknown scan command {}; try `ctrlpanel scan` or `ctrlpanel scan deep`", util::sanitize(other));
            return ExitCode::from(1);
        }
    };
    let ctx = security::Ctx::system(d.family);
    let r = if deep { sys::rootscan::deep(&ctx) } else { sys::rootscan::quick(&ctx) };
    if o.json {
        println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
    } else {
        for x in &r.ran {
            println!("{}  {}", paint(&format!("{:<24}", x.check), "1"), paint(&x.summary, "2"));
        }
        println!();
        if r.hits.is_empty() {
            println!("nothing found");
        }
        print_hits(&r.hits);
        if !util::is_root() {
            eprintln!("run as root: most of these checks need it");
        }
    }
    alert_code(&r.hits.iter().collect::<Vec<_>>())
}

/// List preload libraries, loader variables and hidden processes; `off` renames
/// /etc/ld.so.preload out of the way.
fn preload_cmd(rest: &[String], o: &Opts) -> ExitCode {
    let root = fsys::Root::default();
    match rest.first().map(String::as_str) {
        None | Some("list") => {
            // The service manager's own environment (systemctl show-environment): an LD_PRELOAD set
            // there reaches every process it starts.
            let env = if util::which("systemctl") { Some(util::run(&["systemctl", "show-environment"])).filter(|o| o.ok()).map(|o| o.out) } else { None };
            let scan = sys::preload::scan(&root, env.as_deref());
            if o.json {
                println!("{}", serde_json::to_string_pretty(&scan).unwrap_or_default());
            } else {
                if scan.hits.is_empty() {
                    println!("no preload library, loader variable or hidden process found");
                }
                print_hits(&scan.hits);
                if scan.unreadable > 0 {
                    eprintln!("{} of {} processes couldn't be read; run as root to see them all", scan.unreadable, scan.processes);
                }
            }
            alert_code(&scan.hits.iter().collect::<Vec<_>>())
        }
        Some("off") => {
            if !util::is_root() && !o.dry {
                eprintln!("turning /etc/ld.so.preload off needs root (try --dry-run to preview)");
                return ExitCode::from(1);
            }
            plan_or_fail(sys::preload::off_plan(&root), o)
        }
        Some(other) => {
            eprintln!("unknown preload command {}; try `ctrlpanel preload` or `ctrlpanel preload off`", util::sanitize(other));
            ExitCode::from(1)
        }
    }
}

/// List module settings, findings and the modules that aren't from the kernel package
/// (--all: every module); block and unblock edit ctrlpanel's own modprobe.d file.
fn modules_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    let root = fsys::Root::default();
    // why there is no such module: not in the kernel, loaded or built in, and modinfo finds no file
    let no_module = |n: &str| {
        let m = sys::modules::norm(n);
        let here = !sys::modules::valid_name(&m) || root.exists(&format!("/sys/module/{m}")) || util::run(&["modinfo", "--", &m]).ok();
        (!here).then(|| format!("this kernel has no module {m} (modinfo can't find it)"))
    };
    match rest.first().map(String::as_str) {
        None | Some("list") => {
            let inv = sys::modules::with_provenance(&root, d.family, sys::modules::inventory(&root));
            // a rootkit name among the loaded modules is an alert too (hidden ones already are)
            let named = inv.loaded.iter().any(|p| p.trust == sys::modules::Trust::RootkitName);
            let code = |c: ExitCode| if named { ExitCode::from(2) } else { c };
            if o.json {
                println!("{}", serde_json::to_string_pretty(&inv).unwrap_or_default());
                return code(alert_code(&inv.findings.iter().chain(&inv.settings).collect::<Vec<_>>()));
            }
            println!("{} {}  ({})", paint("kernel", "1"), inv.release, inv.dir.as_deref().unwrap_or("no module directory for it"));
            print_hits(&inv.settings);
            print_hits(&inv.findings);
            // modprobe.d lines that count (not hidden by a same-named file in an earlier directory)
            // and decide something about loading.
            for dl in inv.config.iter().filter(|x| x.shadowed_by.is_none() && x.verdict.is_some()) {
                let v = dl.verdict.map(|v| v.label()).unwrap_or_default();
                let v = if dl.verdict == Some(sys::modules::Verdict::Runs) { paint(v, "1;31") } else { v.to_string() };
                println!("modprobe.d    {}  {} {} {}  ({v})", paint(&dl.place(), "36"), dl.cmd, dl.module, dl.args);
            }
            // By default: the modules from outside the kernel package, and those loaded at boot.
            let shown: Vec<&sys::modules::Avail> = inv.modules.iter().filter(|m| o.all || m.origin != "in-tree" || !m.at_boot.is_empty()).collect();
            if !shown.is_empty() {
                println!();
            }
            for m in &shown {
                let mut extra = String::new();
                if !m.by.is_empty() {
                    extra.push_str(&format!("  by {}", m.by));
                }
                if !m.at_boot.is_empty() {
                    extra.push_str(&format!("  at boot ({})", m.at_boot));
                }
                println!("{:<28} {:<12} {:<13} {}{extra}", m.name, m.state, m.origin, m.path);
            }
            if !o.all {
                let rest = inv.modules.len() - shown.len();
                println!("{rest} more modules from the kernel package; --all lists them");
            }
            // Loaded modules: everything that isn't plainly the kernel's (with --all, those too).
            let flagged: Vec<&sys::modules::Prov> = inv.loaded.iter().filter(|p| o.all || p.trust != sys::modules::Trust::Kernel).collect();
            let count = |f: &dyn Fn(sys::modules::Trust) -> bool| inv.loaded.iter().filter(|p| f(p.trust)).count();
            println!(
                "\n{}: {} ship with Linux, {} third-party, {} need a look",
                paint("loaded modules", "1"),
                count(&|t| t == sys::modules::Trust::Kernel),
                count(&|t| t == sys::modules::Trust::ThirdParty),
                count(&|t| t < sys::modules::Trust::ThirdParty)
            );
            for p in flagged {
                let colour = match p.trust.level() {
                    sys::preload::Level::Alert => "1;31",
                    sys::preload::Level::Review => "33",
                    sys::preload::Level::Info => "36",
                };
                let pkg = if p.package.is_empty() { String::new() } else { format!("  [{}]", p.package) };
                println!("{:<24} {} {:<14} {}{pkg}", p.name, paint(&format!("{:<16}", p.trust.label()), colour), p.kind, p.why);
            }
            code(alert_code(&inv.findings.iter().chain(&inv.settings).collect::<Vec<_>>()))
        }
        Some("idle") => {
            // what uses each loaded module; the idle ones are candidates to unload or block
            let inv = sys::modules::with_provenance(&root, d.family, sys::modules::inventory(&root));
            let shown: Vec<&sys::modules::Prov> = inv.loaded.iter().filter(|p| o.all || p.usage.state == sys::modules::UseState::Idle).collect();
            if o.json {
                let v: Vec<serde_json::Value> = shown.iter().map(|p| serde_json::json!({"name": p.name, "use": p.usage.state.label(), "kind": p.kind, "verdict": p.trust.label(), "usage": p.usage})).collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            for p in &shown {
                let u = &p.usage;
                let mut ev = Vec::new();
                if let Some(r) = u.refcnt.filter(|r| *r > 0) {
                    ev.push(format!("{r} references"));
                }
                if !u.holders.is_empty() {
                    ev.push(format!("needed by {}", u.holders.join(",")));
                }
                if !u.devices.is_empty() {
                    ev.push(format!("drives {}", u.devices.join(", ")));
                }
                if !u.mounts.is_empty() {
                    ev.push(format!("mounted at {}", u.mounts.join(",")));
                }
                if !u.at_boot.is_empty() {
                    ev.push(format!("loaded at boot by {}", u.at_boot));
                }
                let st = format!("{:<16}", u.state.label());
                let st = if u.state == sys::modules::UseState::Idle { paint(&st, "33") } else { st };
                println!("{:<24} {} {:<14} {}", p.name, st, p.kind, ev.join("; "));
            }
            if !o.all {
                println!(
                    "{} idle of {} loaded (nothing references them and they drive no device; a device plugged in later may need one). --all shows every module's use; unload one with modprobe -r, block it with: ctrlpanel modules block MODULE",
                    shown.len(),
                    inv.loaded.len()
                );
            }
            ExitCode::SUCCESS
        }
        Some(verb @ ("block" | "unblock")) => {
            let names: Vec<&str> = rest[1..].iter().map(String::as_str).collect();
            if names.is_empty() {
                eprintln!("usage: ctrlpanel modules {verb} MODULE...");
                return ExitCode::from(1);
            }
            if !util::is_root() && !o.dry {
                eprintln!("changing modprobe.d needs root (try --dry-run to preview)");
                return ExitCode::from(1);
            }
            let ctx = security::Ctx::system(d.family);
            plan_or_fail(if verb == "block" { security::block_modules_plan(&ctx, &names) } else { security::unblock_modules_plan(&ctx, &names) }, o)
        }
        Some(verb @ ("load" | "unload")) => {
            let names: Vec<String> = rest[1..].to_vec();
            if names.is_empty() {
                eprintln!("usage: ctrlpanel modules {verb} MODULE...");
                return ExitCode::from(1);
            }
            if !util::is_root() && !o.dry {
                eprintln!("loading or unloading a module needs root (try --dry-run to preview)");
                return ExitCode::from(1);
            }
            let plan = if let Some(e) = names.iter().filter(|_| verb == "load").find_map(|n| no_module(n)) {
                Err(e)
            } else if verb == "load" {
                sys::modules::load_many_plan(&names, &|m| sys::modules::proc_modules(&fsys::Root::default()).contains(m), &sys::modules::requires)
            } else {
                let dir = sys::modules::module_dir(&root, &sys::modules::release(&root)).unwrap_or_default();
                let ifs = sys::modules::system_ifaces(&root, &dir);
                sys::modules::unload_tree_plan(&names, &|m| sys::modules::holders(&root, m), &|m| sys::modules::refcnt(&root, m), &|m| ifs.get(m).cloned().unwrap_or_default(), &|m| sys::modules::system_devices(&root, m), &sys::modules::requires)
            };
            plan_or_fail(plan, o)
        }
        Some("tree") => {
            let Some(name) = rest.get(1).filter(|n| sys::modules::valid_name(n)) else {
                eprintln!("usage: ctrlpanel modules tree MODULE");
                return ExitCode::from(1);
            };
            let loaded = sys::modules::proc_modules(&root);
            if let Some(e) = no_module(name) {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
            let state = |m: &str| if loaded.contains(m) { "loaded".to_string() } else { String::new() };
            let req = sys::modules::dep_tree(name, &sys::modules::requires, 6);
            let users = sys::modules::dep_tree(name, &|m| sys::modules::holders(&root, m), 6);
            if o.json {
                println!("{}", serde_json::json!({ "module": sys::modules::norm(name), "loaded": loaded.contains(&sys::modules::norm(name)), "requires": req, "used_by": users }));
                return ExitCode::SUCCESS;
            }
            println!("{}{}", paint(&sys::modules::norm(name), "1"), if loaded.contains(&sys::modules::norm(name)) { "  (loaded)" } else { "" });
            println!("requires:");
            if req.is_empty() {
                println!("  nothing");
            }
            for l in sys::modules::tree_lines(&req, &state) {
                println!("  {l}");
            }
            let (pre, post) = sys::modules::softdeps(name);
            if !pre.is_empty() || !post.is_empty() {
                println!("soft dependencies: before {}; after {}", if pre.is_empty() { "-".to_string() } else { pre.join(", ") }, if post.is_empty() { "-".to_string() } else { post.join(", ") });
            }
            println!("used by:");
            if users.is_empty() {
                println!("  no module");
            }
            for l in sys::modules::tree_lines(&users, &state) {
                println!("  {l}");
            }
            let dir = sys::modules::module_dir(&root, &sys::modules::release(&root)).unwrap_or_default();
            if let Some(v) = sys::modules::system_ifaces(&root, &dir).get(&sys::modules::norm(name)) {
                println!("network interfaces (unloading the module deletes them): {}", v.join(", "));
            }
            ExitCode::SUCCESS
        }
        Some("add") => {
            let Some(name) = rest.get(1) else {
                eprintln!("usage: ctrlpanel modules add MODULE [KEY=VALUE...] [--now] [--boot]");
                return ExitCode::from(1);
            };
            if !util::is_root() && !o.dry {
                eprintln!("adding a module needs root (try --dry-run to preview)");
                return ExitCode::from(1);
            }
            let n = sys::modules::norm(name);
            let (now, boot) = if !o.now && !o.boot { (true, true) } else { (o.now, o.boot) };
            let a = sys::modules::Add { name: n.clone(), params: rest[2..].to_vec(), now, boot };
            let inv = sys::modules::inventory(&root);
            let known = sys::modules::valid_name(&n) && util::run(&["modinfo", "--", &n]).ok();
            let builtin = inv.dir.as_deref().is_some_and(|dir| sys::modules::builtin(&root, dir).contains(&n));
            let at_boot = inv.modules.iter().find(|m| m.name == n).map(|m| m.at_boot.clone()).unwrap_or_default();
            let loaded = sys::modules::proc_modules(&root).contains(&n);
            plan_or_fail(sys::modules::add_plan(&root, &a, known, builtin, &sys::modules::params(&n), loaded, &at_boot), o)
        }
        Some(other) => {
            eprintln!("unknown modules command {}; try `ctrlpanel modules`, `modules block|unblock|load|unload MODULE...`, `modules tree MODULE` or `modules add MODULE`", util::sanitize(other));
            ExitCode::from(1)
        }
    }
}

/// The SSH key, CA trust, SELinux/AppArmor, swap and LVM, container and power commands: the
/// panel's actions on these, through the same plans.
/// Apply a one-way or table-changing plan the way the panel does: the preview, then the
/// device's name typed to go ahead (--yes skips the question, --dry-run only previews).
fn apply_typed(engine: &Engine, plan: &Plan, o: &Opts, name: &str) -> ExitCode {
    if o.yes || o.dry {
        return apply(engine, plan, o);
    }
    let mut p = plan.clone();
    engine.snapshot(&mut p);
    print_preview(engine, &p);
    print!("Type {name} to go ahead (anything else cancels): ");
    let _ = io::stdout().flush();
    let mut typed = String::new();
    if io::stdin().lock().read_line(&mut typed).is_err() || typed.trim() != name {
        println!("cancelled: nothing was changed");
        return ExitCode::from(1);
    }
    match engine.apply(&p) {
        Ok(rec) => {
            if rec.undoable() {
                println!("{} {}  (change {}; undo with `ctrlpanel rollback {}`)", paint("applied:", "32;1"), rec.title, rec.id, rec.id);
            } else {
                println!("{} {}  (change {}; it can't be undone)", paint("applied:", "32;1"), rec.title, rec.id);
            }
            for w in &rec.warnings {
                println!("{} {w}", paint("warning:", "33;1"));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e}", paint("failed:", "31;1"));
            ExitCode::from(1)
        }
    }
}

/// Disks as in Storage › Disks: the list, a new partition table, a partition, a file system, a
/// deletion, a mount (for this boot, or --boot for every boot too), an unmount. The same plans
/// and the same refusals as the panel's keys.
fn disk_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::disks;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let sub = rest.first().map(String::as_str);
    let arg = |i: usize| rest.get(i).cloned().unwrap_or_default();
    let s = disks::snapshot();
    if matches!(sub, None | Some("list")) {
        if o.json {
            let v: Vec<serde_json::Value> = s
                .devs
                .iter()
                .enumerate()
                .map(|(di, d)| {
                    let t = s.tables[di].as_ref();
                    let sector = t.map_or(512, |t| t.sector);
                    serde_json::json!({
                        "path": d.path, "size": d.size, "model": d.model, "table": t.map(|t| t.label.clone()), "fstype": d.fstype,
                        "partitions": d.children.iter().map(|c| serde_json::json!({"path": c.path, "number": disks::part_number(&c.path), "size": c.size, "fstype": c.fstype, "label": c.label, "uuid": c.uuid, "mounts": c.mounts})).collect::<Vec<_>>(),
                        "free": t.map(disks::free_space).unwrap_or_default().iter().map(|(st, l)| serde_json::json!({"start": st, "size": l * sector})).collect::<Vec<_>>(),
                        "in_use": s.busy[di].iter().map(|(p, w)| serde_json::json!({"device": p, "why": w})).collect::<Vec<_>>(),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            return ExitCode::SUCCESS;
        }
        if !s.sfdisk {
            eprintln!("{}", paint(&format!("note: {}", disks::NO_SFDISK), "33"));
        }
        for (di, d) in s.devs.iter().enumerate() {
            let t = s.tables[di].as_ref();
            let none = if !s.sfdisk { "unknown" } else if d.fstype.is_empty() { "no table" } else { &d.fstype };
            println!("{:<16} {:>10}  {:<8} {}", d.path, util::fmt_bytes(d.size), t.map_or_else(|| none.to_string(), |t| t.label.clone()), d.model);
            for c in &d.children {
                let busy = s.busy_of(di, &c.path).into_iter().flat_map(|(_, w)| w).collect::<Vec<_>>().join("; ");
                println!("  {:<14} {:>10}  {:<8} {:<12} {}", c.path, util::fmt_bytes(c.size), if c.fstype.is_empty() { "-" } else { &c.fstype }, c.label, if busy.is_empty() { c.mounts.join(", ") } else { busy });
            }
            if let Some(t) = t {
                for (_, l) in disks::free_space(t) {
                    println!("  {:<14} {:>10}  free", "", util::fmt_bytes(l * t.sector));
                }
            }
        }
        return ExitCode::SUCCESS;
    }
    if !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel disk {} needs root (try --dry-run to preview)", sub.unwrap_or("")));
    }
    if matches!(sub, Some("table" | "part" | "delete")) && !s.sfdisk {
        return fail(disks::NO_SFDISK.to_string());
    }
    let engine = Engine::new(fsys::Root::default(), o.dry);
    let disk = |n: &str| s.disk(n).ok_or_else(|| format!("no disk {} (ctrlpanel disk lists them)", util::sanitize(n)));
    // a partition of a disk's table (delete); any device under a disk, such as a logical volume
    // (format, mount, umount)
    let part = |n: &str| s.part(n).filter(|&(di, ci, _)| s.devs[di].children[ci].kind == "part").ok_or_else(|| format!("no partition {} (ctrlpanel disk lists them)", util::sanitize(n)));
    let dev = |n: &str| s.find(n).ok_or_else(|| format!("no partition or volume {} (ctrlpanel disk lists them)", util::sanitize(n)));
    let r: Result<(Plan, Option<String>), String> = match sub {
        // a new, empty table: typed confirmation, as in the panel
        Some("table") => disk(&arg(1)).and_then(|di| {
            let d = &s.devs[di];
            disks::new_table_plan(d, &arg(2), &s.busy[di], s.tables[di].is_some()).map(|p| (p, Some(d.name.clone())))
        }),
        // SIZE (or all) in the first free stretch it fits in
        Some("part") => disk(&arg(1)).and_then(|di| {
            // the system's own disk first, whatever free space it has
            if let Some((p, why)) = s.busy[di].iter().find(|(_, w)| w.iter().any(|x| x.starts_with("the system runs from"))) {
                return Err(format!("{p}: {}", why.join("; ")));
            }
            let t = s.tables[di].as_ref().ok_or_else(|| format!("{} has no partition table: ctrlpanel disk table {} gpt", s.devs[di].path, s.devs[di].path))?;
            let size = match arg(2).as_str() {
                "" => return Err("usage: ctrlpanel disk part DISK SIZE|all [linux|swap|efi]".into()),
                "all" => 0,
                x => sys::volumes::parse_size(x).ok_or("SIZE: such as 500M or 2G, or all")?,
            };
            let free = disks::free_space(t);
            // all: the largest stretch; a size: the first that holds it
            let at = if size == 0 { free.iter().max_by_key(|f| f.1) } else { free.iter().find(|f| f.1 * t.sector >= size) };
            let (at, _) = at.ok_or_else(|| format!("no free stretch on {} holds {}", s.devs[di].path, if size == 0 { "a partition".to_string() } else { util::fmt_bytes(size) }))?;
            let kind = if arg(3).is_empty() { "linux".to_string() } else { arg(3) };
            if !["linux", "swap", "efi"].contains(&kind.as_str()) {
                return Err("KIND: linux, swap or efi".into());
            }
            disks::new_part_plan(&s.devs[di], t, *at, size, &kind, &s.busy[di]).map(|p| (p, None))
        }),
        Some("format") => dev(&arg(1)).and_then(|(di, p)| disks::format_plan(p, &arg(2), &arg(3), &s.busy_of(di, &p.path)).map(|pl| (pl, Some(p.name.clone())))),
        Some("delete") => part(&arg(1)).and_then(|(di, ci, num)| {
            let p = &s.devs[di].children[ci];
            disks::delete_part_plan(&s.devs[di], p, num, &s.busy_of(di, &p.path)).map(|pl| (pl, Some(p.name.clone())))
        }),
        Some("mount") => dev(&arg(1)).and_then(|(_, p)| {
            let opts = if arg(3).is_empty() { if o.boot { "defaults,nofail".to_string() } else { "defaults".to_string() } } else { arg(3) };
            disks::mount_plan(&Ctx::system(d.family), p, &arg(2), &opts, o.boot).map(|p| (p, None))
        }),
        // a mounted file system again in place, with /etc/fstab's options (a network share is
        // reconnected: ctrlpanel shares remount)
        Some("remount") => {
            let want = arg(1);
            let target = want.trim_end_matches('/');
            let target = if target.is_empty() { "/" } else { target };
            match sys::storage::mounts_within(true, std::time::Duration::from_millis(300)).into_iter().find(|m| m.target == target) {
                Some(m) if sys::storage::is_network(&m.fstype) => {
                    let mut st = sys::shares::read(&Ctx::system(d.family));
                    sys::shares::check_servers(&mut st);
                    sys::shares::remount_plan(&st, target).map(|p| (p, None))
                }
                Some(m) => sys::manage::remount_plan(target, &m.fstype, &m.options, &sys::manage::fstab_now()).map(|p| (p, None)),
                None => Err(format!("nothing is mounted at {}", util::sanitize(&want))),
            }
        }
        // a partition, or the place it is mounted
        Some("umount") => {
            let want = arg(1);
            fn mounted_at<'a>(d: &'a sys::disks::Dev, m: &str) -> Option<&'a sys::disks::Dev> {
                d.children.iter().find_map(|c| if c.mounts.iter().any(|x| x == m) { Some(c) } else { mounted_at(c, m) })
            }
            let found = s.find(&want).map(|(_, p)| p).or_else(|| s.devs.iter().find_map(|d| mounted_at(d, want.trim_end_matches('/')).or_else(|| mounted_at(d, &want))));
            match found {
                Some(p) => disks::umount_plan(p).map(|p| (p, None)),
                None => Err(format!("no partition {} and nothing mounted there", util::sanitize(&want))),
            }
        }
        _ => Err(format!("unknown command: ctrlpanel disk {}; see `ctrlpanel --help`", util::sanitize(sub.unwrap_or("")))),
    };
    match r {
        Ok((p, Some(name))) => apply_typed(&engine, &p, o, &name),
        Ok((p, None)) => apply(&engine, &p, o),
        Err(e) => fail(e),
    }
}

/// `user`'s key pair called `name` (its file name in ~/.ssh, or its path).
fn find_pair(user: &str, name: &str) -> Result<sys::sshpairs::Pair, String> {
    let (_, _, home) = sys::sshkeys::owner(user).ok_or_else(|| format!("no account named {}", util::sanitize(user)))?;
    if name.is_empty() {
        return Err("name the key: its file name in ~/.ssh (ctrlpanel sshkey pairs USER lists them)".into());
    }
    let pairs = sys::sshpairs::scan(user, &home, &sys::sshpairs::derive_file)?;
    pairs.into_iter().find(|p| p.name() == name || p.path == name || p.pub_path == name).ok_or_else(|| format!("{} has no key pair called {} (ctrlpanel sshkey pairs {} lists them)", util::sanitize(user), util::sanitize(name), util::sanitize(user)))
}

/// Read a secret from stdin: all of it, at most 64 KiB. At a terminal, `prompt` goes to stderr
/// and what is pasted isn't echoed (it would stay in the scrollback).
fn read_secret_stdin(prompt: &str) -> Result<String, String> {
    use std::io::Read;
    // SAFETY: isatty on a standard descriptor.
    let tty = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
    // SAFETY: a zeroed termios is a valid value for tcgetattr to fill in.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: tcgetattr and tcsetattr on stdin, which is a terminal here, with a valid termios.
    let echo_off = tty && unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) } == 0 && {
        let mut t = saved;
        t.c_lflag &= !(libc::ECHO | libc::ECHONL);
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &t) == 0 }
    };
    if tty {
        eprintln!("{prompt}");
    }
    let mut buf = String::new();
    let r = io::stdin().lock().take(64 << 10).read_to_string(&mut buf);
    if echo_off {
        // SAFETY: as above, putting back what tcgetattr read.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &saved) };
    }
    if tty {
        eprintln!("(read {} lines)", buf.trim_end().lines().count());
    }
    r.map_err(|e| format!("stdin: {e}"))?;
    Ok(buf)
}

/// `ctrlpanel sshkey pairs [USER]` and `sshkey hostkeys`: the key pairs and host keys, as text or JSON.
fn sshkey_pairs(hosts_only: bool, user: Option<&str>, o: &Opts) -> ExitCode {
    let mut pairs = Vec::new();
    let mut errs = Vec::new();
    if !hosts_only {
        let accounts = sys::users::accounts();
        for a in accounts.iter().filter(|a| user.map_or(a.human || a.uid == 0, |u| a.name == u)) {
            match sys::sshpairs::scan(&a.name, &a.home, &sys::sshpairs::derive_file) {
                Ok(v) => pairs.extend(v),
                Err(e) => errs.push(e),
            }
        }
        if let Some(u) = user
            && !accounts.iter().any(|a| a.name == u)
        {
            eprintln!("no account named {}", util::sanitize(u));
            return ExitCode::from(1);
        }
    }
    if hosts_only || user.is_none() {
        pairs.extend(sys::sshpairs::host_keys("/etc/ssh"));
    }
    let host = util::read("/proc/sys/kernel/hostname").trim().to_string();
    if o.json {
        let v: Vec<serde_json::Value> = pairs
            .iter()
            .map(|p| {
                serde_json::json!({
                    "user": p.user, "host_key": p.is_host(), "name": p.name(), "path": p.path, "public_path": p.pub_path,
                    "kind": p.kind, "bits": p.bits, "fingerprint": p.fingerprint, "comment": p.comment, "format": p.format,
                    "passphrase": p.encrypted, "mode": format!("{:04o}", p.mode), "public_key": p.public_line,
                    "sshfp": if p.is_host() { sys::sshpairs::sshfp(&host, &p.public_line) } else { None },
                    "problems": p.problems.iter().map(|(s, m)| serde_json::json!({"severity": if *s == sys::sshpairs::Sev::Bad { "bad" } else { "warn" }, "text": m})).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    } else {
        if pairs.is_empty() {
            println!("no key pairs found");
        }
        for p in &pairs {
            let pass = match p.encrypted {
                Some(true) => "passphrase",
                Some(false) => "NO passphrase",
                None => "",
            };
            let who = if p.is_host() { "host key".to_string() } else { p.user.clone() };
            println!("{:<12} {:<22} {:<12} {}  {}  {}", who, p.name(), p.kind_label(), if p.fingerprint.is_empty() { "?" } else { &p.fingerprint }, util::sanitize(&p.comment), pass);
            for (_, m) in &p.problems {
                println!("{:<12} {:<22} {m}", "", "");
            }
            if hosts_only {
                println!("{:<12} {:<22} {host} {}", "", "", p.public_line.split_whitespace().take(2).collect::<Vec<_>>().join(" "));
                if let Some(r) = sys::sshpairs::sshfp(&host, &p.public_line) {
                    println!("{:<12} {:<22} {r}", "", "");
                }
            }
        }
    }
    for e in &errs {
        eprintln!("{e}");
    }
    ExitCode::SUCCESS
}

/// Whether a sshkey, mac, container or LVM command only lists; every other form changes something.
fn admin_reads(cmd: &str, rest: &[String]) -> bool {
    let sub = rest.first().map(String::as_str);
    matches!((cmd, sub), ("mac" | "container" | "pv" | "vg" | "lv", None) | ("sshkey", Some(_)) if !matches!(sub, Some("add" | "remove" | "fix" | "new" | "import" | "passphrase" | "delete")) && !(sub == Some("export") && rest.len() > 3))
        || (cmd == "mac" && matches!(sub, Some("summary" | "port" | "fcontext" | "permissive" | "module" | "lsm")) && rest.get(1).is_none_or(String::is_empty))
}

fn admin_cmd(d: &Distro, cmd: &str, rest: &[String], o: &Opts) -> ExitCode {
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let sub = rest.first().map(String::as_str);
    let arg = |i: usize| rest.get(i).cloned().unwrap_or_default();
    if !admin_reads(cmd, rest) && !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel {cmd} {} needs root (try --dry-run to preview)", sub.unwrap_or("")));
    }
    let plan: Result<Plan, String> = match (cmd, sub) {
        ("sshkey", Some("add")) => {
            let user = arg(1);
            let line = rest.get(2..).unwrap_or(&[]).join(" ");
            sys::sshkeys::owner(&user).ok_or_else(|| format!("no account named {}", util::sanitize(&user))).and_then(|(uid, gid, home)| {
                let existing = sys::sshkeys::read(&sys::sshkeys::path_for(&home))?;
                sys::sshkeys::add_plan(&user, uid, gid, &home, existing.as_deref(), line.trim())
            })
        }
        ("sshkey", Some("remove")) => sys::sshkeys::owner(&arg(1)).ok_or_else(|| format!("no account named {}", util::sanitize(&arg(1)))).and_then(|(_, _, home)| {
            let path = sys::sshkeys::path_for(&home);
            let text = util::read_text(&path).map_err(|e| format!("{path}: {e}"))?;
            sys::sshkeys::remove_plan(&arg(1), &path, &text, &arg(2), sys::sshkeys::session_key().as_deref())
        }),
        ("sshkey", Some("fix")) => sys::sshkeys::owner(&arg(1)).ok_or_else(|| format!("no account named {}", util::sanitize(&arg(1)))).map(|(uid, gid, home)| {
            // ~/.ssh and authorized_keys, then every key pair in it
            let mut p = sys::sshkeys::fix_plan(&arg(1), uid, gid, &home);
            if !std::path::Path::new(&sys::sshkeys::path_for(&home)).exists() {
                p.steps.retain(|s| !matches!(s, engine::Step::Chown { path, .. } | engine::Step::Chmod { path, .. } if path.ends_with("/authorized_keys")));
            }
            for k in sys::sshpairs::scan(&arg(1), &home, &|_| None).unwrap_or_default() {
                if let Ok(f) = sys::sshpairs::fix_plan(&k, uid, gid) {
                    p.steps.extend(f.steps);
                }
            }
            p
        }),
        ("sshkey", Some("pairs" | "hostkeys")) => return sshkey_pairs(sub == Some("hostkeys"), rest.get(1).map(String::as_str), o),
        ("sshkey", Some("new")) => sys::sshkeys::owner(&arg(1)).ok_or_else(|| format!("no account named {}", util::sanitize(&arg(1)))).and_then(|(uid, gid, home)| {
            let kind = rest.get(2).cloned().unwrap_or_else(|| "ed25519".into());
            let name = rest.get(3).cloned().unwrap_or_else(|| sys::sshpairs::default_name(&home, &kind));
            let host = util::read("/proc/sys/kernel/hostname").trim().to_string();
            sys::sshpairs::new_plan(&arg(1), uid, gid, &home, &kind, &name, &format!("{}@{host}", arg(1)), util::which("runuser"))
        }),
        ("sshkey", Some("import")) => sys::sshkeys::owner(&arg(1)).ok_or_else(|| format!("no account named {}", util::sanitize(&arg(1)))).and_then(|(uid, gid, home)| {
            let public = match rest.get(3) {
                Some(f) => std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?,
                None => String::new(),
            };
            let private = read_secret_stdin("Paste the private key (it isn't shown), then press Ctrl-D on a new line:")?;
            sys::sshpairs::import_plan(&arg(1), uid, gid, &home, &arg(2), &private, public.lines().next().unwrap_or(""), &sys::sshpairs::derive_public)
        }),
        ("sshkey", Some("export")) if rest.len() > 3 => find_pair(&arg(1), &arg(2)).and_then(|p| {
            // the copy belongs to whoever ran sudo, else root
            let me = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| "root".into());
            let (uid, gid, _) = sys::sshkeys::owner(&me).unwrap_or((0, 0, String::new()));
            sys::sshpairs::export_plan(&p, &arg(3), uid, gid)
        }),
        ("sshkey", Some("export")) => {
            return match find_pair(&arg(1), &arg(2)) {
                Ok(p) if !p.public_line.is_empty() => {
                    println!("{}", p.public_line);
                    ExitCode::SUCCESS
                }
                Ok(_) => fail("its public key isn't known: an encrypted key without its .pub".into()),
                Err(e) => fail(e),
            };
        }
        ("sshkey", Some("passphrase")) => find_pair(&arg(1), &arg(2)).and_then(|p| sys::sshpairs::passphrase_plan(&p, util::which("runuser"))),
        ("sshkey", Some("delete")) => find_pair(&arg(1), &arg(2)).and_then(|p| sys::sshpairs::delete_plan(&p)),
        ("sshkey", Some(user)) => {
            let Some((_, _, home)) = sys::sshkeys::owner(user) else { return fail(format!("no account named {}", util::sanitize(user))) };
            let path = sys::sshkeys::path_for(&home);
            let text = match sys::sshkeys::read(&path) {
                Ok(t) => t.unwrap_or_default(),
                Err(e) => return fail(e),
            };
            let keys = sys::sshkeys::keys(&text);
            // on stderr, as --json is a list of keys: a line that isn't understood may still let someone in
            for (n, l) in sys::sshkeys::unrecognised(&text) {
                eprintln!("{} {path}:{n} isn't a key ctrlpanel recognises: {}", paint("note:", "33"), util::ellipsize(&util::sanitize(&l), 80));
            }
            if o.json {
                let v: Vec<serde_json::Value> = keys.iter().map(|k| serde_json::json!({"kind": k.kind, "fingerprint": k.fingerprint, "comment": k.comment, "options": k.options})).collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else if keys.is_empty() {
                println!("no keys in {path}");
            } else {
                for k in &keys {
                    println!("{:<12} {}  {}{}", k.kind, k.fingerprint, k.comment, if k.options.is_empty() { String::new() } else { format!("  [{}]", k.options) });
                }
            }
            return ExitCode::SUCCESS;
        }
        ("ca", Some("trust")) => sys::certs::inspect(&arg(1)).and_then(|c| sys::certs::trust_plan(d.family, &arg(1), &c)),
        ("ca", Some("untrust")) => {
            let (dir, _) = sys::certs::trust_dir(d.family);
            let path = arg(1);
            // only a file ctrlpanel's trust directory holds: the distribution's bundle isn't edited
            if !path.starts_with(&format!("{dir}/")) || path.contains("/../") || !std::path::Path::new(&path).is_file() {
                Err(format!("give a certificate file in {dir}/ (the ones added to this machine's trust store)"))
            } else {
                let name = sys::certs::inspect(&path).map(|c| c.name).unwrap_or_else(|_| path.clone());
                Ok(sys::certs::untrust_plan(d.family, &path, &name))
            }
        }
        ("mac", None) => {
            let m = sys::mac::read();
            if o.json {
                let rules: Vec<serde_json::Value> = m.rules.iter().map(|r| serde_json::json!({"name": r.name, "state": r.state, "file": r.file})).collect();
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({"kind": m.kind, "mode": m.mode, "boot_mode": m.boot_mode, "rules": rules})).unwrap_or_default());
            } else if m.kind.is_empty() {
                println!("neither SELinux nor AppArmor is active");
            } else {
                println!("{} {}{}", m.kind, m.mode, if m.boot_mode.is_empty() { String::new() } else { format!(" (at boot: {})", m.boot_mode) });
                for r in &m.rules {
                    println!("  {:<40} {}", r.name, r.state);
                }
            }
            return ExitCode::SUCCESS;
        }
        ("mac", Some("summary")) => {
            let m = sys::mac::read();
            let s = sys::macsum::read(&m);
            if o.json {
                let tone = |t: sys::controls::Tone| format!("{t:?}").to_lowercase();
                let lines: Vec<serde_json::Value> = s.lines.iter().map(|(t, l, v)| serde_json::json!({"tone": tone(*t), "label": l, "text": v})).collect();
                let denials: Vec<serde_json::Value> = s
                    .denials
                    .iter()
                    .map(|d| serde_json::json!({"program": d.who, "refused": d.what, "times": d.count, "last": d.last, "logged_only": d.allowed, "why": d.cause, "fix": d.fix, "booleans": d.booleans, "records": d.raw}))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({"kind": m.kind, "summary": lines, "denials": denials, "local_changes": s.local})).unwrap_or_default());
            } else if m.kind.is_empty() {
                println!("neither SELinux nor AppArmor is active");
            } else {
                for (t, l, v) in &s.lines {
                    let c = match t {
                        sys::controls::Tone::Good => "32",
                        sys::controls::Tone::Note => "0",
                        sys::controls::Tone::Warn => "33",
                        sys::controls::Tone::Bad => "31",
                    };
                    println!("{} {}", paint(&format!("{l:<13}"), "2"), paint(v, c));
                }
                for d in &s.denials {
                    println!("\n{} {} x{}{}", paint(&d.who, "1"), d.what, d.count, if d.allowed { paint(" (logged only)", "33") } else { String::new() });
                    if !d.cause.is_empty() {
                        println!("  why: {}", d.cause);
                    }
                    println!("  fix: {}", paint(&d.fix, "32"));
                }
            }
            return ExitCode::SUCCESS;
        }
        ("mac", Some("bool")) => match arg(2).as_str() {
            v @ ("on" | "off") => sys::mac::boolean_plan(&arg(1), v == "on").and_then(|p| sys::mac::boolean_here(sys::mac::BOOLEANS, &arg(1)).map(|()| p)),
            _ => Err("usage: ctrlpanel mac bool NAME on|off".into()),
        },
        ("mac", Some("mode")) => {
            let m = sys::mac::read();
            if m.kind != "selinux" {
                Err("SELinux isn't active here".into())
            } else {
                sys::mac::mode_plan(&m.mode, &util::read("/etc/selinux/config"), &arg(1))
            }
        }
        ("mac", Some("profile")) => {
            let m = sys::mac::read();
            let want = arg(2);
            match m.rules.iter().find(|r| r.name == arg(1)) {
                _ if m.kind != "apparmor" => Err("AppArmor isn't active here".into()),
                _ if !matches!(want.as_str(), "complain" | "enforce" | "disable" | "enable" | "remove" | "edit" | "local") => Err("usage: ctrlpanel mac profile NAME complain|enforce|disable|enable|remove|edit|local".into()),
                Some(r) if want == "edit" || want == "local" => {
                    // the profile itself, or the local/ override file a packaged profile includes;
                    // checked with apparmor_parser -Q, then loaded (sys::confedit)
                    let path = if want == "edit" { Some(r.file.clone()).filter(|f| !f.is_empty()) } else { sys::mac::local_override(&r.file, &util::read(&r.file)) };
                    let Some(path) = path else { return fail(format!("{}: {}", r.name, if want == "edit" { "no file in /etc/apparmor.d defines it" } else { "it doesn't include a local/ override file (edit the profile itself)" })) };
                    let root = fsys::Root::default();
                    let (initial, existed) = match root.read_string(&path) {
                        Some(t) => (t, true),
                        None => (format!("# Site-specific rules for {} (package updates keep this file).\n", r.name), false),
                    };
                    return match editor::edit(&path, &initial) {
                        Ok(Some(new)) => apply(&Engine::new(root, o.dry), &sys::confedit::plan(&path, &new, existed), o),
                        Ok(None) => {
                            println!("no changes");
                            ExitCode::SUCCESS
                        }
                        Err(e) => fail(e),
                    };
                }
                Some(r) if want == "disable" || want == "enable" => sys::mac::disable_plan(r, want == "disable"),
                Some(r) if want == "remove" => sys::mac::remove_profile_plan(r),
                Some(r) => sys::mac::profile_plan(r, want == "enforce"),
                None => Err(format!("no AppArmor profile named {}", util::sanitize(&arg(1)))),
            }
        }
        ("mac", Some("new-profile")) => {
            let (name, program) = (arg(1), arg(2));
            if sys::mac::read().kind != "apparmor" {
                Err("AppArmor isn't active here".into())
            } else if name.is_empty() || program.is_empty() {
                Err("usage: ctrlpanel mac new-profile NAME /path/to/program".into())
            } else {
                use std::os::unix::fs::PermissionsExt;
                let ok = std::fs::metadata(&program).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
                let exists = std::path::Path::new(&sys::mac::own_profile_file(&name)).exists();
                sys::mac::new_profile_plan(&name, &program, ok, exists, std::path::Path::new("/etc/apparmor.d/abi/3.0").exists())
            }
        }
        ("mac", Some("port")) => match (arg(1).as_str(), sys::mac::ports()) {
            ("", Ok(v)) => {
                if o.json {
                    let rows: Vec<serde_json::Value> = v.iter().map(|l| serde_json::json!({"type": l.ty, "proto": l.proto, "ports": l.ports, "local": l.local})).collect();
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap_or_default());
                } else {
                    for l in &v {
                        println!("{:<36} {:<5} {}{}", l.ty, l.proto, l.ports, if l.local.is_empty() { String::new() } else { format!("  (local: {})", l.local) });
                    }
                }
                return ExitCode::SUCCESS;
            }
            (_, Err(e)) => Err(e),
            (verb @ ("add" | "remove"), Ok(v)) => sys::mac::port_plan(&v, &arg(2), &arg(3), &arg(4), verb == "add"),
            _ => Err("usage: ctrlpanel mac port [add|remove TYPE tcp|udp PORT]".into()),
        },
        ("mac", Some("fcontext")) => match (arg(1).as_str(), sys::mac::fcontexts()) {
            ("", Ok(v)) => {
                if o.json {
                    let rows: Vec<serde_json::Value> = v.iter().map(|c| serde_json::json!({"path": c.spec, "file_type": c.ftype, "context": c.context})).collect();
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap_or_default());
                } else if v.is_empty() {
                    println!("no local file-context rules");
                } else {
                    for c in &v {
                        println!("{:<48} {:<16} {}", c.spec, c.ftype, c.context);
                    }
                }
                return ExitCode::SUCCESS;
            }
            (_, Err(e)) => Err(e),
            (verb @ ("add" | "set" | "remove"), Ok(v)) => {
                let spec = arg(2);
                let action = match verb {
                    "add" => sys::mac::FcAction::Add,
                    "set" => sys::mac::FcAction::Modify,
                    _ => sys::mac::FcAction::Remove,
                };
                // remove and set find the rule's file type; add takes it as the last word
                let ftype = match verb {
                    "add" => if arg(4).is_empty() { "all files".to_string() } else { arg(4).replace('-', " ") },
                    _ => v.iter().find(|c| c.spec == spec).map(|c| c.ftype.clone()).unwrap_or_else(|| "all files".into()),
                };
                let exists = sys::mac::relabel_path(&spec).is_some_and(|p| std::path::Path::new(&p).exists());
                sys::mac::fcontext_plan(&v, &spec, &ftype, &arg(3), action, exists)
            }
            _ => Err("usage: ctrlpanel mac fcontext [add PATH TYPE [all-files|directory|regular-file|...] | set PATH TYPE | remove PATH]".into()),
        },
        ("mac", Some("permissive")) => match (arg(1).as_str(), sys::mac::permissive()) {
            ("", Ok((builtin, custom))) => {
                if o.json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({"builtin": builtin, "local": custom})).unwrap_or_default());
                } else {
                    for t in &custom {
                        println!("{t:<40} local");
                    }
                    for t in &builtin {
                        println!("{t:<40} the policy's");
                    }
                }
                return ExitCode::SUCCESS;
            }
            (_, Err(e)) => Err(e),
            (verb @ ("add" | "remove"), Ok((builtin, custom))) => sys::mac::permissive_plan(&custom, &builtin, &arg(2), verb == "add"),
            _ => Err("usage: ctrlpanel mac permissive [add|remove DOMAIN]".into()),
        },
        ("mac", Some("module")) => match (arg(1).as_str(), sys::mac::semodules()) {
            ("", Ok(v)) => {
                if o.json {
                    let rows: Vec<serde_json::Value> = v.iter().map(|m| serde_json::json!({"name": m.name, "priority": m.prio, "kind": m.kind, "disabled": m.disabled})).collect();
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap_or_default());
                } else {
                    for m in &v {
                        println!("{:<40} {:>4} {:<4} {}", m.name, m.prio, m.kind, if m.disabled { "disabled" } else { "enabled" });
                    }
                }
                return ExitCode::SUCCESS;
            }
            (_, Err(e)) => Err(e),
            ("install", Ok(v)) => {
                let file = arg(2);
                if std::path::Path::new(&file).is_file() { sys::mac::module_plan(&v, "", &sys::mac::ModAction::Install(file), 0) } else { Err(format!("{} isn't a file here", util::sanitize(&file))) }
            }
            (verb @ ("enable" | "disable" | "remove"), Ok(v)) => {
                let action = match verb {
                    "enable" => sys::mac::ModAction::Enable,
                    "disable" => sys::mac::ModAction::Disable,
                    _ => sys::mac::ModAction::Remove,
                };
                sys::mac::module_plan(&v, &arg(2), &action, util::now_epoch())
            }
            _ => Err("usage: ctrlpanel mac module [enable|disable|remove NAME | install FILE.cil|FILE.pp]".into()),
        },
        ("mac", Some("lsm")) => {
            let root = fsys::Root::default();
            let l = sys::mac::read_lsm(&root);
            match arg(1).as_str() {
                "" => {
                    if o.json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({"active": l.active, "built_in": l.builtin, "default_order": l.default, "lsm_param": l.cmdline})).unwrap_or_default());
                    } else {
                        println!("active:   {}", l.active.join(","));
                        println!("built in: {}", if l.default.is_empty() { "unknown (no /boot/config for this kernel)".to_string() } else { l.builtin.join(",") });
                        if !l.default.is_empty() {
                            println!("default order: {}", l.default.join(","));
                        }
                        if !l.cmdline.is_empty() {
                            println!("lsm=      {}", l.cmdline);
                        }
                    }
                    return ExitCode::SUCCESS;
                }
                "set" => sys::mac::check_lsm_order(&l, &arg(2)).and_then(|order| {
                    let b = sys::startup::boot_info(&root, d.family);
                    let mut p = sys::startup::params_plan(&root, d.family, &b, &[&format!("lsm={order}")], true)?;
                    p.notes.push("the order applies from the next boot; /sys/kernel/security/lsm shows it then".into());
                    Ok(p)
                }),
                "reset" => {
                    let b = sys::startup::boot_info(&root, d.family);
                    sys::startup::params_plan(&root, d.family, &b, &["lsm"], false).map(|mut p| {
                        p.notes.push("the kernel's built-in order (CONFIG_LSM) applies from the next boot".into());
                        p
                    })
                }
                _ => Err("usage: ctrlpanel mac lsm [set ORDER | reset]".into()),
            }
        }
        ("swap", Some("add")) => match sys::volumes::parse_size(&arg(2)) {
            Some(size) => {
                let path = arg(1);
                let dir = path.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/" } else { d }).unwrap_or("/").to_string();
                let fstype = util::run(&["findmnt", "-no", "FSTYPE", "-T", &dir]).out.trim().to_string();
                sys::volumes::swapfile_plan(&Ctx::system(d.family), &path, size, &fstype)
            }
            None => Err("usage: ctrlpanel swap add PATH SIZE  (SIZE such as 2G or 512M)".into()),
        },
        // LVM as in Storage › Volumes: the lists, then each change the panel's keys make
        ("pv" | "vg" | "lv", None) => {
            let (vgs, lvs, _, pvs) = sys::volumes::read();
            let v: Vec<serde_json::Value> = match cmd {
                "pv" => pvs.iter().map(|p| serde_json::json!({"name": p.name, "vg": p.vg, "size": p.size})).collect(),
                "vg" => vgs.iter().map(|g| serde_json::json!({"name": g.name, "size": g.size, "free": g.free, "lvs": g.lvs})).collect(),
                _ => lvs.iter().map(|l| serde_json::json!({"vg": l.vg, "name": l.name, "size": l.size, "path": l.path, "origin": l.origin, "open": l.open})).collect(),
            };
            if o.json {
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else if v.is_empty() {
                println!("no {}", match cmd { "pv" => "physical volumes", "vg" => "volume groups", _ => "logical volumes" });
            } else {
                for p in &pvs {
                    if cmd == "pv" {
                        println!("{:<24} {:>10}  {}", p.name, util::fmt_bytes(p.size), if p.vg.is_empty() { "(no group)" } else { &p.vg });
                    }
                }
                for g in &vgs {
                    if cmd == "vg" {
                        println!("{:<24} {:>10}  {:>10} free  {} logical volume(s)", g.name, util::fmt_bytes(g.size), util::fmt_bytes(g.free), g.lvs);
                    }
                }
                for l in &lvs {
                    if cmd == "lv" {
                        println!("{:<24} {:>10}  {}{}", format!("{}/{}", l.vg, l.name), util::fmt_bytes(l.size), if l.open { "open" } else { "-" }, if l.origin.is_empty() { String::new() } else { format!("  snapshot of {}", l.origin) });
                    }
                }
            }
            return ExitCode::SUCCESS;
        }
        ("pv", Some("add")) => {
            if !sys::volumes::is_block(&arg(1)) {
                return fail(format!("{} isn't a block device here (ctrlpanel disk lists them)", util::sanitize(&arg(1))));
            }
            let (_, _, _, pvs) = sys::volumes::read();
            sys::volumes::pv_create_plan(&arg(1), &sys::volumes::device_use(&arg(1)), &pvs)
        }
        ("pv", Some("remove")) => match sys::volumes::read().3.iter().find(|p| p.name == arg(1)) {
            Some(p) => sys::volumes::pv_remove_plan(p),
            None => Err(format!("{} isn't a physical volume", util::sanitize(&arg(1)))),
        },
        ("vg", Some("add")) => {
            let (vgs, _, _, pvs) = sys::volumes::read();
            sys::volumes::vg_create_plan(&arg(1), rest.get(2..).unwrap_or(&[]), &pvs, &vgs)
        }
        ("vg", Some("extend")) => {
            let (vgs, _, _, pvs) = sys::volumes::read();
            if !vgs.iter().any(|g| g.name == arg(1)) {
                return fail(format!("no volume group {}", util::sanitize(&arg(1))));
            }
            sys::volumes::vg_extend_plan(&arg(1), &arg(2), &pvs)
        }
        ("vg", Some("remove")) => {
            let (vgs, _, _, pvs) = sys::volumes::read();
            match vgs.iter().find(|g| g.name == arg(1)) {
                Some(g) => sys::volumes::vg_remove_plan(g, &pvs),
                None => Err(format!("no volume group {}", util::sanitize(&arg(1)))),
            }
        }
        ("lv", Some("add")) => {
            let (vgs, lvs, _, _) = sys::volumes::read();
            match vgs.iter().find(|g| g.name == arg(1)) {
                None => Err(format!("no volume group {}", util::sanitize(&arg(1)))),
                Some(vg) => {
                    let size = match arg(3).as_str() {
                        "" | "all" => Ok(None),
                        x => sys::volumes::parse_size(x).map(Some).ok_or_else(|| "usage: ctrlpanel lv add VG NAME [SIZE|all]  (SIZE such as 500M or 2G)".to_string()),
                    };
                    size.and_then(|size| sys::volumes::lv_create_plan(vg, &arg(2), size, &lvs))
                }
            }
        }
        ("lv", Some("remove")) => {
            let (_, lvs, _, _) = sys::volumes::read();
            let want = arg(1);
            return match lvs.iter().find(|l| format!("{}/{}", l.vg, l.name) == want) {
                // one-way: the panel's typed confirmation, unless --yes
                Some(lv) => match sys::volumes::lv_remove_plan(lv, &lvs) {
                    Ok(p) => apply_typed(&Engine::new(fsys::Root::default(), o.dry), &p, o, &lv.name),
                    Err(e) => fail(e),
                },
                None => fail(format!("no logical volume {} (give it as VG/LV)", util::sanitize(&want))),
            };
        }
        ("lv", Some("grow")) => {
            let (vgs, lvs, _, _) = sys::volumes::read();
            let want = arg(1);
            match (lvs.iter().find(|l| format!("{}/{}", l.vg, l.name) == want), sys::volumes::parse_size(&arg(2))) {
                (Some(lv), Some(add)) => match vgs.iter().find(|g| g.name == lv.vg) {
                    Some(vg) => sys::volumes::grow_plan(lv, vg, add, &sys::volumes::fs_on(lv)),
                    None => Err(format!("volume group {} wasn't found", lv.vg)),
                },
                (None, _) => Err(format!("no logical volume {} (give it as VG/LV)", util::sanitize(&want))),
                (_, None) => Err("usage: ctrlpanel lv grow VG/LV SIZE  (SIZE such as 5G)".into()),
            }
        }
        ("container", None) => {
            let (items, errs) = sys::containers::all();
            if o.json {
                let v: Vec<serde_json::Value> = items.iter().map(|i| serde_json::json!({"engine": i.engine, "name": i.name, "image": i.image, "state": i.state, "status": i.status, "ports": i.ports, "restart": i.restart})).collect();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else {
                for i in &items {
                    println!("{:<8} {:<28} {:<10} {:<30} {}", i.engine, i.name, i.state, util::ellipsize(&i.image, 30), i.ports);
                }
                for e in &errs {
                    eprintln!("{e}");
                }
                if items.is_empty() && errs.is_empty() {
                    println!("no Docker, Podman or libvirt guests found");
                }
            }
            return ExitCode::SUCCESS;
        }
        ("container", Some(verb @ ("start" | "stop" | "restart" | "policy" | "rm"))) => {
            let (items, _) = sys::containers::all();
            match items.iter().find(|i| i.name == arg(1)) {
                None => Err(format!("no container or VM named {}", util::sanitize(&arg(1)))),
                Some(i) => match verb {
                    "policy" => sys::containers::restart_policy_plan(i, &arg(2)),
                    "rm" => sys::containers::remove_plan(i),
                    v => sys::containers::action_plan(i, v),
                },
            }
        }
        ("power", Some("cancel")) => Ok(Plan::new("Cancel the scheduled shutdown", "power").step(engine::Step::run(&["shutdown", "-c"]))),
        ("power", Some(what @ ("reboot" | "poweroff"))) => {
            use sys::power::{self, When};
            let w = rest.get(1).map(String::as_str).unwrap_or("now");
            let when = if w == "now" {
                Some(When::Now)
            } else if let Some(m) = w.strip_prefix('+') {
                m.parse::<u32>().ok().filter(|m| (1..=10_080).contains(m)).map(When::In)
            } else {
                power::parse_clock(w).map(|(h, m)| When::At(h, m))
            };
            match when {
                None => Err("when: now, +MINUTES (1 to 10080) or HH:MM".into()),
                Some(when) => {
                    let message = rest.get(2..).unwrap_or(&[]).join(" ");
                    let now = util::fmt_local(util::now_epoch() as i64);
                    let local = power::parse_clock(now.get(11..16).unwrap_or("00:00")).unwrap_or((0, 0));
                    let sessions = util::run(&["who"]).out.lines().count();
                    Ok(power::plan(what == "reboot", &when, &message, local, sessions, sys::sshkeys::ssh_connection().is_some()))
                }
            }
        }
        _ => Err(format!("unknown command: ctrlpanel {cmd} {}; see `ctrlpanel --help`", util::sanitize(sub.unwrap_or("")))),
    };
    match plan {
        Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
        Err(e) => fail(e),
    }
}

/// `service limits UNIT ...`: resource limits as ctrlpanel's drop-in, starting from the ones it
/// already set (the Services section's form, from the command line).
/// The Dashboard's settings: host name, time zone, network time, language and keyboard, and the
/// services that run replaced files; the listing only reads.
fn system_cmd(rest: &[String], o: &Opts) -> ExitCode {
    use sys::systemd;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let sub = rest.first().map(String::as_str);
    let value = rest.get(1).map(String::as_str);
    if rest.len() > 2 {
        return fail(format!("unexpected argument {}; see `ctrlpanel --help`", util::sanitize(&rest[2])));
    }
    if sub.is_none() {
        let t = systemd::time_settings();
        let (lang, keymap) = sys::locale::current();
        let needs = sys::power::needs(distro::detect().family);
        let host = util::read_trim("/proc/sys/kernel/hostname");
        if o.json {
            let v = serde_json::json!({
                "hostname": host, "timezone": t.timezone, "ntp": t.ntp, "synchronized": t.synced, "locale": lang, "keymap": keymap,
                "reboot_needed": needs.reboot, "services_to_restart": needs.services.iter().map(|(u, _)| u).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            return ExitCode::SUCCESS;
        }
        for (k, v) in [("host name", host), ("time zone", t.timezone), ("NTP", t.ntp), ("synchronized", t.synced), ("locale", lang), ("keymap", keymap)] {
            println!("{k:<14}{}", if v.is_empty() { "unknown".to_string() } else { v });
        }
        println!("{:<14}{}", "reboot", needs.reboot.unwrap_or_else(|| "not needed".into()));
        let svc: Vec<&str> = needs.services.iter().map(|(u, _)| u.as_str()).collect();
        println!("{:<14}{}", "restart", if svc.is_empty() { "no service runs replaced files".into() } else { svc.join(", ") });
        return ExitCode::SUCCESS;
    }
    if !util::is_root() && !o.dry {
        return fail(format!("ctrlpanel system {} needs root (try --dry-run to preview)", sub.unwrap_or("")));
    }
    let need = |what: &str| value.map(str::to_string).ok_or_else(|| format!("usage: ctrlpanel system {} {what}", sub.unwrap_or("")));
    let plan = match sub {
        Some("hostname") => need("NAME").and_then(|v| systemd::hostname_plan(&util::read_trim("/proc/sys/kernel/hostname"), &v)),
        Some("timezone") => need("ZONE").and_then(|v| systemd::timezone_plan(&systemd::time_settings().timezone, &v, &systemd::timezones())),
        Some("ntp") => match value {
            Some(v @ ("on" | "off")) => systemd::ntp_plan(&systemd::time_settings(), v == "on"),
            _ => Err("usage: ctrlpanel system ntp on|off".into()),
        },
        Some("locale") => need("LANG").and_then(|v| sys::locale::plan(&sys::locale::current(), &v, "")),
        Some("keymap") => need("MAP").and_then(|v| sys::locale::plan(&sys::locale::current(), "", &v)),
        Some("restart-services") if value.is_none() => {
            let n = sys::power::needs(distro::detect().family);
            if n.services.is_empty() {
                println!("no service runs replaced files{}", n.reboot.map(|r| format!("; a reboot is needed: {r}")).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            Ok(sys::power::restart_plan(&n.services))
        }
        Some(x) => Err(format!("unknown system command {}: hostname, timezone, ntp, locale, keymap, restart-services", util::sanitize(x))),
        None => unreachable!("handled above"),
    };
    plan_or_fail(plan, o)
}

/// A process: its scheduling and limits, a signal, or new settings (the Processes section's
/// control form). Signals check that the PID still names the process it named when asked.
fn proc_cmd(rest: &[String], o: &Opts) -> ExitCode {
    use sys::sched;
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let usage = "usage: ctrlpanel proc PID [--json], proc signal PID SIGNAL, proc set PID KEY VALUE... (nice, policy, rt, io, io-level, cpus, oom, nofile)";
    let (sub, pid_arg) = match rest.first().map(String::as_str) {
        Some(v @ ("signal" | "set")) => (v, rest.get(1)),
        Some(_) => ("show", rest.first()),
        None => return fail(usage.into()),
    };
    let Some(pid) = pid_arg.and_then(|p| p.parse::<i32>().ok()).filter(|p| *p > 0) else { return fail(usage.into()) };
    let Some(s) = sys::proctree::sample(&std::iter::once(pid).collect()).into_iter().next() else {
        return fail(format!("no process {pid}"));
    };
    let cur = match sched::read(pid) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    match sub {
        "show" => {
            if rest.len() > 1 {
                return fail(usage.into());
            }
            if o.json {
                let v = serde_json::json!({"pid": pid, "command": s.cmd, "nice": cur.nice, "policy": cur.policy, "rt_priority": cur.rt_prio, "io_class": cur.io_class, "io_level": cur.io_level, "cpus": cur.cpus, "oom_adj": cur.oom_adj, "nofile": cur.nofile, "threads": cur.tids.len()});
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            println!("{pid}  {}", s.cmd);
            for (k, v) in [("nice", cur.nice.to_string()), ("policy", cur.policy.clone()), ("rt", cur.rt_prio.to_string()), ("io", cur.io_class.clone()), ("io-level", cur.io_level.to_string()), ("cpus", cur.cpus.clone()), ("oom", cur.oom_adj.to_string()), ("nofile", cur.nofile.clone()), ("threads", cur.tids.len().to_string())] {
                println!("  {k:<10}{v}");
            }
            ExitCode::SUCCESS
        }
        "signal" => {
            if rest.len() != 3 {
                return fail("usage: ctrlpanel proc signal PID SIGNAL (TERM, KILL, HUP, STOP, CONT, a name or a number)".into());
            }
            if !util::is_root() && !o.dry && s.uid != util::euid() {
                return fail(format!("process {pid} belongs to another user: signalling it needs root (try --dry-run to preview)"));
            }
            let Some((name, sig)) = sched::parse_signal(&rest[2]) else { return fail(format!("unknown signal {}", util::sanitize(&rest[2]))) };
            plan_or_fail(sys::proc::signal_plan(pid, &s.cmd, s.start, sig, &name), o)
        }
        _ => {
            let pairs = rest.get(2..).unwrap_or(&[]);
            if pairs.is_empty() || pairs.len() % 2 != 0 {
                return fail(usage.into());
            }
            if !util::is_root() && !o.dry {
                return fail("changing a process's scheduling or limits needs root (try --dry-run to preview)".into());
            }
            let mut new = cur.clone();
            let num = |v: &str, what: &str| v.parse::<i64>().map_err(|_| format!("{what}: a whole number"));
            for p in pairs.chunks(2) {
                let v = p[1].as_str();
                let r: Result<(), String> = match p[0].as_str() {
                    "nice" => num(v, "nice").map(|n| new.nice = n as i32),
                    "policy" => {
                        new.policy = v.to_string();
                        Ok(())
                    }
                    "rt" => num(v, "rt").map(|n| new.rt_prio = n.max(0) as u32),
                    "io" => {
                        new.io_class = v.to_string();
                        Ok(())
                    }
                    "io-level" => num(v, "io-level").map(|n| new.io_level = n.max(0) as u32),
                    "cpus" => {
                        new.cpus = v.to_string();
                        Ok(())
                    }
                    "oom" => num(v, "oom").map(|n| new.oom_adj = n as i32),
                    "nofile" => {
                        new.nofile = v.to_string();
                        Ok(())
                    }
                    k => Err(format!("unknown setting {}: nice, policy, rt, io, io-level, cpus, oom, nofile", util::sanitize(k))),
                };
                if let Err(e) = r {
                    return fail(e);
                }
            }
            let ncpu = std::thread::available_parallelism().map_or(1, |n| n.get());
            plan_or_fail(sched::plan(pid, &s.cmd, &cur, &new, ncpu), o)
        }
    }
}

fn service_cmd(rest: &[String], o: &Opts) -> ExitCode {
    use sys::svclimits::{self, Limits};
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    if let (Some(verb @ ("start" | "stop" | "restart")), Some(unit)) = (rest.first().map(String::as_str), rest.get(1)) {
        if rest.len() > 2 {
            return fail(format!("unexpected argument {}; see `ctrlpanel --help`", util::sanitize(&rest[2])));
        }
        if !util::is_root() && !o.dry {
            return fail(format!("ctrlpanel service {verb} needs root (try --dry-run to preview)"));
        }
        let unit = if unit.contains('.') { unit.clone() } else { format!("{unit}.service") };
        return match sys::systemd::unit_here(&util::run, &unit).and_then(|()| sys::systemd::unit_action_now(&util::run, verb, &unit)) {
            Ok(p) => apply(&Engine::new(fsys::Root::default(), o.dry), &p, o),
            Err(e) => fail(e),
        };
    }
    let (Some("limits"), Some(unit)) = (rest.first().map(String::as_str), rest.get(1)) else {
        return fail("usage: ctrlpanel service start|stop|restart UNIT, or ctrlpanel service limits UNIT [memory SIZE|none] [cpu PERCENT|none] [tasks N|none] [nice N|none] [nofile N|none]".into());
    };
    let unit = if unit.contains('.') { unit.clone() } else { format!("{unit}.service") };
    if !unit.ends_with(".service") || unit.contains("@.") || !unit.chars().all(|c| c.is_ascii_alphanumeric() || "-_.@:".contains(c)) {
        return fail(format!("{} isn't a service unit", util::sanitize(&unit)));
    }
    if let Err(e) = sys::systemd::unit_here(&util::run, &unit) {
        return fail(e);
    }
    if !util::is_root() && !o.dry {
        return fail("writing a drop-in needs root (try --dry-run to preview)".into());
    }
    let path = svclimits::path(&unit);
    let mut l: Limits = svclimits::parse(&std::fs::read_to_string(&path).unwrap_or_default());
    let args = rest.get(2..).unwrap_or(&[]);
    if args.is_empty() || args.len() % 2 != 0 {
        return fail("give one or more of: memory SIZE, cpu PERCENT, tasks N, nice N, nofile N (none removes one)".into());
    }
    for pair in args.chunks(2) {
        let v = if pair[1] == "none" { String::new() } else { pair[1].clone() };
        match pair[0].as_str() {
            "memory" => l.memory_max = v,
            "cpu" => l.cpu_quota = v,
            "tasks" => l.tasks_max = v,
            "nice" => l.nice = v,
            "nofile" => l.nofile = v,
            k => return fail(format!("unknown limit {}: memory, cpu, tasks, nice or nofile", util::sanitize(k))),
        }
    }
    let text = match svclimits::dropin(&unit, &l) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let existed = std::path::Path::new(&path).exists();
    let mut p = sys::confedit::plan(&path, &text, existed);
    p.title = format!("Resource limits of {unit}");
    apply(&Engine::new(fsys::Root::default(), o.dry), &p, o)
}

/// The startup subcommands; the listing is `startup_list`.
fn startup_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    use sys::startup::{self as st, UnitAction};
    let root = fsys::Root::default();
    let fam = d.family;
    let arg = |i: usize| rest.get(i).map(String::as_str);
    // Only the subcommands that change something need root; unknown ones fall through to the
    // usage message below.
    let change = matches!(arg(0), Some("enable" | "disable" | "mask" | "unmask" | "on" | "off" | "timeout" | "param" | "default" | "guest" | "order"))
        || (arg(0) == Some("target") && arg(1).is_some());
    if change && !util::is_root() && !o.dry {
        eprintln!("changing startup settings needs root (try --dry-run to preview)");
        return ExitCode::from(1);
    }
    match arg(0) {
        None | Some("list") => startup_list(&root, fam, o),
        Some("boot") => {
            let r = st::boot_report(&root, fam);
            if o.json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            println!("{}", paint("Boot", "1"));
            for (k, v) in &r.facts {
                println!("  {:<16} {}", k, if k == "Changes" { paint(v, "2") } else { v.clone() });
            }
            println!("\n{}", paint("Slowest units this boot", "1"));
            for (u, s) in &r.blame {
                println!("  {s:>9.3}s  {u}");
            }
            println!("\n{}", paint("Critical chain", "1"));
            for l in &r.chain {
                println!("  {l}");
            }
            ExitCode::SUCCESS
        }
        Some(v @ ("enable" | "disable" | "mask" | "unmask")) => {
            let Some(name) = arg(1) else {
                eprintln!("usage: ctrlpanel startup {v} UNIT{}", if v.ends_with("able") { " [--now]" } else { "" });
                return ExitCode::from(1);
            };
            let u = match st::lookup_unit(name) {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            // --now makes enable and disable also start or stop the unit.
            let a = match (v, o.now) {
                ("enable", false) => UnitAction::Enable,
                ("enable", true) => UnitAction::EnableNow,
                ("disable", false) => UnitAction::Disable,
                ("disable", true) => UnitAction::DisableNow,
                ("mask", _) => UnitAction::Mask,
                _ => UnitAction::Unmask,
            };
            plan_or_fail(st::unit_plan(&root, &u, a), o)
        }
        Some(v @ ("on" | "off")) => {
            let Some(id) = arg(1) else {
                eprintln!("usage: ctrlpanel startup {v} ID  (IDs are listed by `ctrlpanel startup`)");
                return ExitCode::from(1);
            };
            match st::find_item(&root, fam, id) {
                Some(it) => plan_or_fail(st::toggle_plan(&root, &it, v == "on"), o),
                None => {
                    eprintln!("no startup item {id} (`ctrlpanel startup` lists them)");
                    ExitCode::from(1)
                }
            }
        }
        // With a target, change the default one; without, print it.
        Some("target") => match arg(1) {
            Some(t) => plan_or_fail(st::target_plan(t), o),
            None => match st::default_target_status() {
                Ok(t) => {
                    println!("{t}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("can't tell the default target: {e}");
                    ExitCode::from(1)
                }
            },
        },
        Some("timeout") => {
            let Some(secs) = arg(1) else {
                eprintln!("usage: ctrlpanel startup timeout SECONDS");
                return ExitCode::from(1);
            };
            let b = st::boot_info(&root, fam);
            plan_or_fail(st::timeout_plan(&root, fam, &b, secs), o)
        }
        Some("param") => {
            let (Some(op @ ("add" | "remove")), Some(p)) = (arg(1), arg(2)) else {
                eprintln!("usage: ctrlpanel startup param add|remove PARAM");
                return ExitCode::from(1);
            };
            let b = st::boot_info(&root, fam);
            plan_or_fail(st::param_plan(&root, fam, &b, p, op == "add"), o)
        }
        Some("entries") => {
            let b = st::boot_info(&root, fam);
            let e = st::boot_entries(&root, fam, &b);
            if o.json {
                println!("{}", serde_json::to_string_pretty(&e).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            if e.entries.is_empty() {
                println!("no boot entries ctrlpanel can change: {}", e.how);
            }
            for (i, x) in e.entries.iter().enumerate() {
                println!("  {:>2}  {}{}", i + 1, x.title, if x.default { paint("  (default)", "32") } else { String::new() });
                println!("      {}", paint(&format!("id {}", x.id), "2"));
            }
            if !e.entries.is_empty() {
                println!("change with: ctrlpanel startup default N   ({})", e.how);
            }
            ExitCode::SUCCESS
        }
        Some("default") => {
            let Some(pick) = arg(1) else {
                eprintln!("usage: ctrlpanel startup default N|ID  (ctrlpanel startup entries lists them)");
                return ExitCode::from(1);
            };
            let b = st::boot_info(&root, fam);
            let e = st::boot_entries(&root, fam, &b);
            plan_or_fail(st::default_entry_plan(&root, fam, &e, &b, pick), o)
        }
        Some("guests") => {
            let (guests, notes) = st::guests(&root);
            if o.json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({"guests": guests, "notes": notes})).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            print_guests(&guests, &notes);
            ExitCode::SUCCESS
        }
        Some(v @ "guest") => {
            let (Some(op @ ("on" | "off")), Some(id)) = (arg(1), arg(2)) else {
                eprintln!("usage: ctrlpanel startup {v} on|off ID  (IDs are listed by `ctrlpanel startup guests`)");
                return ExitCode::from(1);
            };
            match st::find_guest(&root, id) {
                Some(g) => plan_or_fail(st::guest_plan(&root, &g, op == "on"), o),
                None => {
                    eprintln!("no VM or container {id} (`ctrlpanel startup guests` lists them)");
                    ExitCode::from(1)
                }
            }
        }
        Some("order") => {
            let (Some(id), Some(spec)) = (arg(1), arg(2)) else {
                eprintln!("usage: ctrlpanel startup order ID SPEC");
                return ExitCode::from(1);
            };
            match st::find_guest(&root, id) {
                Some(g) => plan_or_fail(st::order_plan(&root, &g, spec), o),
                None => {
                    eprintln!("no VM or container {id}");
                    ExitCode::from(1)
                }
            }
        }
        Some(x) => {
            eprintln!("unknown startup command {x}\n\n{HELP}");
            ExitCode::from(1)
        }
    }
}

/// What starts at boot, at login and on a schedule, and the guests that start with the
/// host; or all of it as JSON.
fn startup_list(root: &fsys::Root, fam: Family, o: &Opts) -> ExitCode {
    use sys::startup as st;
    let (units, err) = match st::unit_files() {
        Ok(u) => (u, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    let items = st::autostart_items(root, fam);
    let sched = st::scheduled_items(root, fam);
    let timers = sys::systemd::timers().unwrap_or_default();
    let (guests, guest_notes) = st::guests(root);
    // Timers are listed under Scheduled. Without --all: the units that start at boot, masked
    // ones, and the runtime-enabled or generated ones.
    let shown: Vec<&st::UnitFile> = units.iter().filter(|u| u.kind != "timer" && (o.all || u.at_boot() || u.masked() || matches!(u.state.as_str(), "enabled-runtime" | "generated"))).collect();
    if o.json {
        let t: Vec<serde_json::Value> = units
            .iter()
            .filter(|u| u.kind == "timer")
            .map(|u| {
                let t = timers.iter().find(|t| t.unit == u.name);
                serde_json::json!({"unit": u.name, "state": u.state, "active": u.active, "activates": t.map(|t| t.activates.clone()), "next": t.map(|t| t.next.clone()), "last": t.map(|t| t.last.clone())})
            })
            .collect();
        let v = serde_json::json!({"default_target": st::default_target_status().ok(), "units": shown, "units_error": err, "autostart": items, "timers": t, "scheduled": sched, "guests": guests, "guest_notes": guest_notes});
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return ExitCode::SUCCESS;
    }
    let mut shown = shown;
    // At-boot units first, the slowest this boot first, then by name.
    shown.sort_by(|a, b| b.at_boot().cmp(&a.at_boot()).then(b.boot_secs.unwrap_or(-1.0).total_cmp(&a.boot_secs.unwrap_or(-1.0))).then(a.name.cmp(&b.name)));
    let target = st::default_target_status().unwrap_or_else(|e| format!("unknown, {e}"));
    println!("{}  (default target {target}; {})", paint("At boot", "1"), if o.all { "every unit file" } else { "--all lists every unit file" });
    if let Some(e) = err {
        println!("  {}", paint(&e, "33"));
    }
    for u in &shown {
        let label = format!("{:<16}", u.boot_label());
        let state = match u.state.as_str() {
            "enabled" => paint(&label, "32"),
            "disabled" => paint(&label, "2"),
            s if s.starts_with("masked") => paint(&label, "31"),
            _ => label,
        };
        let secs = u.boot_secs.map(|s| format!("{s:>7.2}s")).unwrap_or_else(|| " ".repeat(8));
        let desc = if u.dropins.is_empty() { u.description.clone() } else { format!("(+drop-in) {}", u.description) };
        println!("  {state} {:<9} {secs}  {:<40} {}", u.active, u.name, paint(&desc, "2"));
    }
    let item_line = |it: &st::Item| {
        let state = if it.enabled { paint(&format!("{:<4}", "on"), "32") } else { paint(&format!("{:<4}", "off"), "2") };
        for (i, l) in it.lines().iter().enumerate() {
            match i {
                0 => println!("  {state} {l}"),
                1 => println!("       {}", paint(l, "2")),
                _ => println!("       {}", paint(l, "33")),
            }
        }
    };
    println!("\n{}", paint("Apps & scripts (desktop autostart, rc.local, boot modules, lingering, user units)", "1"));
    if items.is_empty() {
        println!("  none found");
    }
    items.iter().for_each(item_line);
    println!("\n{}", paint("Scheduled (systemd timers, cron, cron.* folders)", "1"));
    for u in units.iter().filter(|u| u.kind == "timer") {
        let t = timers.iter().find(|t| t.unit == u.name);
        let on = u.at_boot() || u.running();
        let state = if on { paint(&format!("{:<4}", "on"), "32") } else { paint(&format!("{:<4}", "off"), "2") };
        println!("  {state} {:<16} {:<16} {:<14} {}  {}", "systemd timer", t.map(|t| t.next.clone()).unwrap_or_default(), "system", u.name, paint(&t.map(|t| format!("runs {}", t.activates)).unwrap_or_default(), "2"));
    }
    sched.iter().for_each(item_line);
    print_guests(&guests, &guest_notes);
    println!("\nchange: ctrlpanel startup enable|disable UNIT [--now], mask|unmask UNIT, on|off ID, guest on|off ID");
    ExitCode::SUCCESS
}

/// Print the VMs and containers with their autostart state, then notes about the tools that
/// couldn't be asked.
fn print_guests(guests: &[sys::startup::Guest], notes: &[String]) {
    println!("\n{}", paint("VMs and containers (Proxmox, libvirt, LXC, Incus, Docker, Podman)", "1"));
    if guests.is_empty() {
        println!("  none found");
    }
    for g in guests {
        let state = if g.autostart { paint(&format!("{:<4}", "on"), "32") } else { paint(&format!("{:<4}", "off"), "2") };
        let now = match g.running {
            Some(true) => "running",
            Some(false) => "stopped",
            None => "",
        };
        println!("  {state} {:<15} {:<8} {:<24} {}", g.kind.label(), now, g.name, paint(&g.state, "2"));
        let mut extra = format!("id {}", g.id);
        if !g.order.is_empty() {
            extra.push_str(&format!("  order {}", g.order));
        }
        println!("       {}", paint(&util::sanitize(&extra), "2"));
        if !g.note.is_empty() {
            println!("       {}", paint(&util::sanitize(&g.note), "33"));
        }
    }
    for n in notes {
        println!("  {}", paint(n, "33"));
    }
}
