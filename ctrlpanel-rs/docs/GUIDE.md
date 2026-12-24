# Guide

What every page of the panel shows, why it matters, what to look for, and what you can do there. Press `?` on a page to read its part, with the page's keys; `ctrlpanel guide` prints it. The documents named under "More" are references: in the panel a click, or Tab and Enter, opens them.

Every change is previewed first and can be rolled back from Security › Change history, unless its preview says that it can't.

## Dashboard

The machine at a glance: what it runs, its load, memory, network, disks and temperatures, who is logged in, and the latest changes and errors. A click on a box opens the section behind it.

**Why.** Most trouble shows here first: a failed unit, a full disk, a load well above the number of cores, memory with stalls beside it. "Hardening" is the share of the security checks that pass.

**Look for.** Red and yellow values. "Stall" is pressure stall information (PSI): the share of time in which work waited for CPU, memory or disk. It says more than usage does, since full memory without stalls is only a full cache.

**Do.** `h` host name, `t` time zone, `n` and `s` time synchronization, `l` language and keyboard, `r` restart what still runs replaced files after an update, `b` reboot or power off, now or later.

**More.** hostnamectl(1), timedatectl(1), https://docs.kernel.org/accounting/psi.html

## Processes

### List

Every process: its owner, CPU, memory, threads, state and command line. SIGNS marks what deserves a look, such as a program whose file was deleted, or one that runs from `/tmp`.

**Why.** This is where a slow machine and an unwanted guest both show. A sign isn't a verdict: a browser or a daemon updated on disk also runs from a deleted file until it restarts.

**Look for.** State D (waits for a disk or a share and can't be killed) and Z (ended, its parent hasn't noticed). Memory: RSS is what is in RAM, shared parts counted in each process.

**Do.** Enter opens everything about a process: its tree, files, sockets, limits, and what an investigation needs. `p` sets priority, CPUs and limits, `x` asks it to end, `K` ends it at once, `z` and `c` freeze and resume it, `E` exports it all as a report before you touch it.

**Careful.** Ending a process can't be undone. In an incident, export first: a killed process takes its evidence along.

**More.** proc(5), signal(7), T1036, T1059

### Tree

The same processes under the ones that started them, with what each listens on and talks to.

**Why.** Who started a process says more than its name. A shell under a web server, a database or a mail daemon is one of the plainest signs of a break-in, and the tree is where it stands out.

**Look for.** Shells, `python -c`, `nc`, `curl` or `base64` below a service. Processes that hang directly under PID 1 without being a service lost their parent, by accident or on purpose.

**Do.** Space folds a branch, `[` and `]` fold and unfold all, `t` shows kernel threads. Enter opens the process, with the same actions as in the list.

**More.** pstree(1), ps(1), T1059.004, T1036.009

### Disk I/O

Which processes read and write, how much a second and in total since they started.

**Why.** When a disk is busy, this names the cause: a backup, a database checkpoint, a log that grows, or something that reads every file on the machine.

**Look for.** Steady writes from a process that should be idle. Reads across the whole disk by an unknown program can be a search for data, or an encryption run at its start.

**Do.** `a` switches between the rate now and the totals. Enter opens the process; `p` lowers its I/O class, so it only runs when the disk is free.

**More.** ionice(1), iotop(8), T1486, T1005

## Services

### Services

The systemd services: running or not, started at boot or not, and how exposed each one is to the rest of the system by systemd's own rating.

**Why.** Every service that runs is something to update and something that can be attacked. One that failed is work that isn't being done.

**Look for.** "failed", and "enabled" services nobody can explain. EXPOSURE goes from 0 (locked in) to 10 (free to do anything): high is normal for sshd, and worth a look for a small network daemon.

**Do.** `s` `x` `r` start, stop and restart; `e` `d` decide about the next boot; `l` its log; `L` its CPU, memory and task limits; `o` a drop-in that changes only what you write, better than `u`, which replaces the unit file and hides later updates of it. `f` shows only failed ones.

**More.** systemctl(1), systemd.service(5), systemd.exec(5), T1543.002

### Timers

What systemd runs on a schedule: when next, when last, and which unit it starts.

**Why.** Backups, certificate renewals, log rotation and update checks hang on timers. One that hasn't run is silent until the day it is missed.

**Look for.** A LAST that is much older than the schedule, or empty. A timer you don't know: scheduled work is also a common way to stay on a machine.

**Do.** Enter shows the timer and its unit, `l` the log of what it ran, `s` starts it, `e` and `d` decide about the next boot. New jobs are made in Startup › Scheduled.

**More.** systemd.timer(5), systemd.time(7), T1053.006

### Sockets

Units that make systemd listen in a service's place and start it when somebody connects.

**Why.** A service that is stopped can still be reachable: its socket starts it again at the first connection. To shut the door, stop and disable the socket as well.

**Look for.** On Ubuntu, `ssh.socket` listens for SSH, so changes to the port in `sshd_config` need it restarted. A socket you don't know that accepts connections from the network.

**Do.** The same keys as for services. Enter shows the socket's address and the service behind it.

**More.** systemd.socket(5), sd_listen_fds(3), T1543.002

## Startup

### At boot

Every unit that starts at boot, how long it took, and whether it runs now.

**Why.** It answers two questions: what makes the machine slow to start, and what comes back after a reboot. An attacker's foothold has to be somewhere in here, too.

**Look for.** Units outside `/usr/lib` that you didn't add, names that imitate known ones, and long boot times: those above ten seconds usually wait for a network or a disk that isn't there.

**Do.** `e` `d` start at boot or not; `E` `D` also start or stop it now; `m` `M` mask it, so that nothing can start it, and unmask it; `a` shows every unit.

**Careful.** Disabling something others need can keep the machine from booting fully. The preview says what depends on it.

**More.** systemd-analyze(1), systemctl(1), T1543.002, T1037

### Apps & scripts

What starts by itself outside systemd's units: desktop autostart entries, login shell files, `profile.d`, old init scripts, `rc.local`, hooks of the network and of the package manager.

**Why.** These run as whoever logs in, or as root, without showing in any list of services. That makes them useful for administrators and for intruders alike.

**Look for.** Entries that fetch something, decode something, or run a file from a home directory or `/tmp`. The WHO column says as whom they run.

**Do.** Enter shows the file. `e` `d` or Space turn an entry on or off where that is possible without deleting it.

**More.** bash(1), systemd-xdg-autostart-generator(8), T1546.004, T1547.013, T1037.004

### Scheduled

Everything that runs at set times: timers, crontabs of every user, `/etc/cron.*`, anacron and `at` jobs, with the time of the next run.

**Why.** Scheduled work is spread over half a dozen places. Here it is one list, so that nothing is overlooked, a forgotten job as little as a planted one.

**Look for.** Jobs of users who shouldn't have any, jobs that run every minute, and commands that download or decode something.

**Do.** `n` makes a new job, as a timer or a cron entry, from plain fields. `e` `d` turn one off without losing it. `l` shows the log.

**More.** crontab(5), systemd.timer(5), at(1), T1053.003, T1053.006

### VMs & containers

Guests that start with the machine: libvirt, Proxmox, LXC, Incus, Docker and Podman.

**Why.** After a power cut the order matters: a database guest has to be up before the application that needs it.

**Look for.** Guests that run now but don't start at boot (they are gone after the next reboot), and the other way round.

**Do.** `e` `d` or Space choose whether a guest starts at boot; `o` sets its place in the order, with delays, where the platform has one.

**More.** virsh(1), https://docs.docker.com/engine/containers/start-containers-automatically/, https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html

### Boot

The boot loader: the entries, the default one, the menu's timeout, the kernel's command line, and whether the machine starts into a desktop or a console.

**Why.** Kernel parameters switch hardware support and protections on and off. A wrong one can keep the machine from starting.

**Look for.** `mitigations=off`, `selinux=0`, `apparmor=0`, `audit=0` or `init=` on the command line: each turns a protection off or replaces the first program.

**Do.** `p` `x` add and remove a parameter, `b` picks the default entry, `w` the timeout, `t` desktop or console. The changes take effect at the next boot.

**Careful.** Keep the timeout above zero until you know that the change boots, so that the menu offers a way back.

**More.** bootparam(7), kernel-command-line(7), https://docs.kernel.org/admin-guide/kernel-parameters.html, T1542.003

## Logs

### Overview

Where this machine's log messages go: into the journal, into files through a syslog daemon, to another machine, and how long each is kept.

**Why.** A log that isn't kept can't answer any question later. On many systems the journal lives in memory only and is gone after a reboot.

**Look for.** "volatile" storage, a journal with no size limit on a small disk, and a missing copy on another machine: logs that exist only here can be erased here.

**Do.** `j` `s` `a` `r` open the configuration of journald, syslog, auditd and logrotate in the editor, with a check before it is saved. Sending logs away is set up in Forwarding.

**More.** journald.conf(5), logrotate(8), SP 800-92, T1070.002

### Files

The files under `/var/log`: their size, when they were last written, by what, and what goes into them.

**Why.** It finds the log that fills the disk, and the one that stopped growing: a log that is silent since a certain hour is a finding.

**Look for.** Empty `wtmp`, `btmp` or `auth.log` files, gaps in the dates, and files that are written although nothing rotates them.

**Do.** Enter shows the file's rotation, the rules that write to it, and its text.

**More.** hier(7), logrotate(8), T1070.002, T1685.006

### Rules

Which messages go where: the syslog daemon's rules, one per row, with the file and line that say so.

**Why.** It explains why a message isn't in the file you looked at, and shows rules that throw messages away.

**Look for.** Rules that discard (`stop`, `~`), above all for `auth` and `authpriv`, and destinations you don't know.

**Do.** Enter shows the rule and its file. Overview opens the file in the editor; Forwarding adds a destination on another machine.

**More.** rsyslog.conf(5), syslog-ng(8), T1685

### Sources

The programs that write to the journal: how many entries since the boot, the worst level among them, and when the last one came.

**Why.** One program that writes a thousand lines an hour hides the ten that matter.

**Look for.** Many entries at "err", and a program that used to write and is now silent.

**Do.** Enter shows the program's latest entries. Journal filters them by time, unit and text.

**More.** journalctl(1), systemd.journal-fields(7)

### Journal

The journal itself, searchable: by boot, time, unit, level, program and text.

**Why.** It is the machine's own account of what happened. Its time stamps are the backbone of any investigation.

**Look for.** Errors around the time of the trouble, `sudo`, `sshd` and `useradd` entries, and holes where a busy machine says nothing.

**Do.** `f` sets the filters, `e` errors of this boot, `p` of the previous one, `K` the kernel's messages. Enter shows an entry with every field, among them the program's path and user as the kernel saw them: those can't be faked by the message.

**More.** journalctl(1), systemd.journal-fields(7), T1070.002

### Crashes

Programs that crashed and left a core dump: which one, when, by what signal, and where the dump is.

**Why.** A service that restarts by itself can crash for weeks without anybody noticing. Repeated crashes of a network daemon can also be somebody's failed attempts to exploit it.

**Look for.** The same program again and again, and signals 11 (bad memory access) and 6 (it stopped itself).

**Do.** Enter shows what `coredumpctl` knows, the stack included.

**Careful.** A dump holds the program's memory, passwords and keys among it. It is readable for root and the user only: keep it so.

**More.** coredumpctl(1), core(5), coredump.conf(5), T1003.007, T1211

### Forwarding

Sending this machine's logs to another one: through rsyslog, in the clear or over TLS, or the whole journal with systemd's own uploader.

**Why.** Whoever takes over a machine can erase its logs. A copy on another machine, written the moment the entry is made, stays.

**Look for.** Forwarding over UDP or without TLS: it can be read and lost on the way.

**Do.** `a` sends to a collector, `u` uploads the journal, `t` sends a test message, `x` takes back what the panel set up.

**More.** rsyslogd(8), systemd-journal-upload(8), SP 800-92, T1070.002, T1685.004

## Network

### Interfaces

The network interfaces: state, addresses, who manages them, and how much went through.

**Why.** Which tool manages an interface decides where a change has to be made. The panel writes to the right one: NetworkManager, netplan, systemd-networkd or ifupdown.

**Look for.** Promiscuous mode (the interface reads everybody's traffic), errors that grow, and interfaces nobody added.

**Do.** Enter changes the address, DNS, routes, MTU and IPv6; `u` `d` bring it up and down; `b` makes a bridge or a bond; `x` removes one.

**Careful.** A change that cuts you off is undone by itself unless you confirm within 180 seconds that you can still connect.

**More.** ip-address(8), networkctl(1), nmcli(1), T1040

### Listening

The ports programs wait on, and from where each can be reached: this machine only, or anywhere the firewall allows.

**Why.** This is the machine's surface to the network. Every line that says "anywhere" is a program strangers can talk to.

**Look for.** Databases, admin pages and caches open to everybody (3306, 5432, 6379, 9200, 2375), and ports whose program you don't know.

**Do.** Enter shows the socket and its process. To close a port, bind the service to 127.0.0.1 or stop it; Firewall and Rules decide who may reach it.

**More.** ss(8), T1571, T1190, T1133

### Connections

Who is connected right now, in and out, and which program holds each connection.

**Why.** An intruder has to talk to somebody. Connections out from a server that should only answer are the ones to explain.

**Look for.** Programs that shouldn't use the network, connections to unusual countries or ports, and many short ones to the same place.

**Do.** Enter shows the connection, `w` asks the registry who owns the other end, `G` gets databases that put a country and a network name beside each address. The machine asks for those, not your own computer: think about whether the other side may notice.

**More.** ss(8), T1071.001, T1041, T1571

### Routes & DNS

Where packets go and who answers names: the routing table, the resolvers, `/etc/hosts` and the search domains.

**Why.** Whoever controls the name servers or the hosts file decides which machine you reach under a name.

**Look for.** Name servers you don't know, entries in `/etc/hosts` that point known names (update servers, a security product) elsewhere, and a second default route.

**Do.** `e` edits the resolver settings, `h` the hosts file, `r` the file the routes come from.

**More.** resolv.conf(5), hosts(5), ip-route(8), resolvectl(1), T1557, T1071.004

### Firewall

The packet filter as it is now: which tool rules it, whether it is on, starts at boot, and what it does with traffic no rule names.

**Why.** A firewall that is off or allows everything looks the same as a working one until somebody tries. The default for incoming traffic should be to refuse.

**Look for.** "accept" as the default for incoming traffic, two tools that fight over the same filter, and a firewall that isn't started at boot.

**Do.** `s` sets one up that keeps your own connection open, `r` goes to the rules, `e` edits the rule file.

**Careful.** Changes are undone by themselves unless you confirm that you can still connect.

**More.** ufw(8), firewall-cmd(1), nft(8), SP 800-41, T1685

### Rules

Every rule of the firewall, by interface or as one list, with the hits each has had, and the rules other programs added.

**Why.** Rules collect over the years. Docker and other programs add their own, in front of yours: a port you closed in ufw can still be open through a container.

**Look for.** Rules that allow anything from anywhere, rules without a single hit in months, and "Docker" rows for ports you thought were closed.

**Do.** `n` adds a rule, `e` changes one, `x` removes one, `p` builds a rule set from what listens now or from a task such as "web server".

**More.** ufw(8), nft(8), iptables(8), https://docs.docker.com/engine/network/packet-filtering-firewalls/, T1685

### Traffic

Which programs send and receive now, and how much.

**Why.** It names what fills the line: a backup, an update, a stream, or data on its way out.

**Look for.** Much more sent than received by a program that shouldn't send. That is what copying data off a machine looks like.

**Do.** Enter shows the process and its connections. History and Usage show the same over days, Capture shows the packets.

**More.** ss(8), T1041, T1048, T1496.002

### Tools

The usual questions, answered with the tools this machine has: ping, a path trace, a name lookup, a port check, a TLS certificate, a download.

**Why.** Most network trouble is one of four things: no link, no route, no name, or a port that is closed. These tell which.

**Do.** `f` or Enter runs a tool with the target you give it. Diagnose runs through all layers by itself.

**More.** ping(8), tracepath(8), dig(1), nc(1), curl(1)

### Processes

The processes that use the network, with what they listen on and whom they talk to.

**Why.** The list of ports says where; this says who, with the tree above each, so that a shell behind a network connection stands out.

**Look for.** Interpreters and shells with a connection of their own: `bash`, `python`, `perl`, `nc`. A shell whose input and output are a socket is a reverse shell.

**Do.** Enter opens the process. `o` shows its connections, `x` ends it, `E` exports it all first.

**More.** ss(8), lsof(8), T1059.004, T1095

### Forwarding

Ports passed on to another machine or port, masquerading (many machines behind this one's address), and whether the kernel forwards packets at all.

**Why.** A machine that forwards is a router: it connects networks that may have been kept apart on purpose.

**Look for.** Forwarding switched on where nobody needs it (Docker and libvirt switch it on for their networks), and port forwards you didn't make.

**Do.** `n` adds a port forward, `m` masquerades out of an interface, `f` switches forwarding, `x` takes one away, `i` shows what the panel leaves alone.

**More.** iptables(8), firewall-cmd(1), nft(8), T1090, T1599

### Diagnose

A run through the layers, bottom to top: link, address, gateway, names, the way out, encryption, and time. Each says what it measured.

**Why.** Trouble higher up is usually caused further down. The first line that isn't green is the one to fix.

**Do.** `r` runs the checks, `t` picks the name and host to test with, `i` the interface. Enter shows the evidence, `g` goes where it is fixed.

**More.** ping(8), resolvectl(1), ip-route(8), RFC 1122

### Speed test

Download, upload, delay, and the delay while the line is full, to a public server.

**Why.** "The network is slow" is often not the speed but the delay under load: a full line whose router queues too much makes calls and shells stutter.

**Look for.** Loaded delay far above the idle one (bufferbloat). A smarter queue on the router, or the BBR and fq settings in Tuning, help.

**Do.** Enter or `r` asks for the server and the length first. `x` stops it, `p` hides your address for a screenshot.

**More.** https://fasterdata.es.net/, RFC 8290, tc-fq_codel(8)

### Path

The way to a host, hop by hop, with the loss and the delay at each.

**Why.** It shows where a connection gets slow or lost: at home, at the provider, or at the other end.

**Look for.** Loss that starts at one hop and stays for all after it. Loss at a single hop in the middle is harmless: many routers answer such questions last.

**Do.** `r` starts a trace, `t` picks the target, `i` the interface.

**More.** tracepath(8), mtr(8), traceroute(8), RFC 792

### Compare

The interfaces side by side: speed, delay and loss of each on the same target.

**Why.** With a cable and Wi-Fi, or two providers, it answers which one to use, and whether the second one works at all before it is needed.

**Do.** `r` measures all of them, Enter picks an interface for the other pages.

**More.** ip-route(8), iw(8), ethtool(8)

### LAN test

The speed between this machine and another one of yours, with iperf3 on both ends.

**Why.** It takes the internet out of the question. A gigabit link that gives 94 Mb/s runs at a hundred: a bad cable or an old switch.

**Do.** `r` asks whether this machine is the server or the client. The port is opened only while the test runs. `x` stops it.

**More.** iperf3(1), ethtool(8), https://fasterdata.es.net/

### Live rates

Each interface's traffic, second by second, with packets, errors and drops.

**Why.** Errors and drops that grow while you watch are a cable, a port, a driver or a queue that is too short. Totals since the boot don't show that.

**Look for.** Any error count that moves. Drops on receive under load: the ring buffer or the CPU is the limit.

**Do.** Enter shows the interface's counters.

**More.** ethtool(8), ip-link(8), https://docs.kernel.org/networking/statistics.html

### TCP health

What TCP itself reports: packets sent again, connections refused or reset, queues that overflowed.

**Why.** It tells a lossy network from a slow program. A listen queue that overflows means that a service doesn't accept connections fast enough.

**Look for.** More than about one percent sent again, and any overflow that grows.

**Do.** Enter explains a counter and what changes it; the settings themselves are in Tuning.

**More.** nstat(8), tcp(7), https://docs.kernel.org/networking/snmp_counter.html

### History

The network's quality over time, from samples the panel takes in the background when you switch that on.

**Why.** "It was slow last night" can only be answered by something that measured last night.

**Do.** `m` switches monitoring on or off, `[` `]` change the period, Enter shows a moment, `P` offers the numbers to Prometheus.

**More.** systemd.timer(5), RFC 2330

### Usage

How much each interface sent and received by hour, day and month.

**Why.** For a line with a limit, and for the question what changed: a month with ten times the usual traffic out has a reason.

**Look for.** Traffic at hours when nobody works, and sent data that outgrows received.

**Do.** `m` monitoring on or off, `[` `]` the period, `P` Prometheus.

**More.** ip-link(8), T1048, T1030

### Alerts

Your own rules on what the monitor measures: delay, loss, a target that doesn't answer, a new destination, too much traffic.

**Why.** Nobody looks at a graph all day. An alert goes to the journal and to a command you choose.

**Do.** `a` adds a rule, `e` changes one, `x` removes one, `l` shows what has fired, `E` opens the file.

**More.** journalctl(1), systemd.timer(5), SP 800-92

### Egress

Every destination this machine has contacted since monitoring began, when first and last, by which program, and whether it is new.

**Why.** Servers talk to the same few places for years. A new one is the cheapest warning there is of a program that shouldn't be there.

**Look for.** New destinations from shells, interpreters and web servers, and addresses without a name.

**Do.** Enter lists a program's destinations, `a` raises an alert on anything new, `G` adds countries and networks.

**More.** ss(8), T1071, T1041, T1568

### Capture

The packets themselves: recorded here with a limit on size and time, or read from a file, then sorted by protocol, conversation and name.

**Why.** Logs say what programs admit. Packets say what was sent.

**Look for.** Names asked for that look random, connections at even intervals, and data in protocols that carry little, such as DNS or ICMP.

**Do.** `s` starts and stops a capture, `o` opens a file, `[` `]` change the view, `w` asks who owns an address.

**Careful.** A capture holds other people's data, passwords in the clear among it. Record as little as answers the question, and check that you may.

**More.** tcpdump(8), pcap-filter(7), T1040, T1071.004, T1572

## Storage

### Mounts

The mounted file systems: size, space and inodes left, and the options they are mounted with.

**Why.** A full file system stops services in ways that look like anything but a full disk. Running out of inodes says "no space" while there is plenty.

**Look for.** Above 90 percent used, and `/tmp` or removable media without `nosuid`, `nodev` and `noexec`.

**Do.** Enter shows what uses the space. `M` remounts, which brings a network share back that lost its server.

**More.** mount(8), findmnt(8), df(1), T1564

### Block devices

Disks, partitions, volumes, RAID and encryption as they stack on each other, with their type, size and model.

**Why.** It answers "what is this disk?" before you do anything to it: a name such as `sdb` can change at every boot, the model and the serial number don't.

**Do.** Enter shows everything about the device and what is on it. Changes are made in Disks, Volumes and swap, and RAID.

**More.** lsblk(8), blkid(8), https://docs.kernel.org/admin-guide/devices.html

### Disk usage

What takes the space, biggest first, one directory at a time.

**Why.** It finds the forgotten dump, the log without rotation, and the container images nobody uses.

**Look for.** Big files in `/var/log`, `/var/lib/docker` and home directories. If a file system is full but nothing here is big, a deleted file is still held open by a process.

**Do.** Enter opens a directory, Backspace goes up, `p` and `o` change mode and owner, `i` shows details with ACLs, capabilities and security labels. Clean-up removes the usual things safely.

**More.** du(1), lsof(8), chmod(1), T1222.002

### fstab

What is mounted at boot, as written in `/etc/fstab`, and whether each line works.

**Why.** One wrong line can stop the boot at a console. A line with `nofail` can't.

**Look for.** Devices by name (`/dev/sdb1`) in place of `UUID=`, and network shares without `_netdev` or `nofail`.

**Do.** `n` adds a line, `m` mounts or unmounts it now, `x` removes it, `e` opens the file. Every change is checked with `findmnt --verify` first.

**More.** fstab(5), findmnt(8), systemd.mount(5)

### Volumes and swap

LVM's physical volumes, groups and logical volumes, and the swap space.

**Why.** With LVM, a file system can grow while it is in use, as long as its group has space left.

**Look for.** A group with no free space, a thin pool above 80 percent (full, it stops every volume in it), and swap that is always in use.

**Do.** `P` `g` `l` make a physical volume, a group and a logical volume, `a` adds a disk to a group, `e` extends a volume and its file system, `n` adds a swap file, `x` removes one.

**More.** lvm(8), lvextend(8), swapon(8), https://docs.kernel.org/admin-guide/mm/concepts.html

### Disks

Partitions: tables, new ones, file systems, mounting.

**Why.** This is where a new disk becomes usable: a table, a partition, a file system, a mount.

**Do.** `t` writes a partition table, `n` adds a partition, `f` makes a file system, `m` mounts it, now or at every boot, `u` unmounts, `d` deletes a partition.

**Careful.** A new file system destroys what was there, and no rollback brings it back: the preview says so and asks for the device's name. Disks in use, and those with a file system or encryption directly on them, are refused.

**More.** sfdisk(8), mkfs(8), mount(8), T1561.002

### Disk health

What the disks say about themselves (SMART): sectors that went bad, wear, temperature, hours, and the results of self-tests.

**Why.** Many disks announce their end. Bad sectors that keep growing are the signal to copy the data now, not next week.

**Look for.** "Pending" or "uncorrectable" sectors above zero, and an SSD near the end of its rated writes.

**Do.** `s` `L` start a short or long self-test (the disk stays usable), `x` aborts it, `e` switches SMART on, `d` loads the driver for SATA temperatures.

**More.** smartctl(8), smartd.conf(5), nvme(1)

### Automount

Shares and disks that are mounted when somebody opens their directory, and unmounted when nobody uses them (autofs).

**Why.** A share that is mounted on demand can't hold up the boot, and a server that is away doesn't freeze everything that lists the directory.

**Do.** `n` makes a directory whose entries are mounted on demand, `a` adds a share to one, `d` a single mount at a fixed place, `x` removes, `s` starts the service.

**More.** autofs(5), auto.master(5), automount(8), nfs(5)

### RAID

Linux software RAID: the arrays, their members, and what is being rebuilt or checked.

**Why.** RAID keeps running after a disk fails, and that is the danger: without a monitor nobody notices until the second one goes. It is no backup.

**Look for.** "degraded", a member marked failed, and a mismatch count that isn't zero after a check.

**Do.** `c` checks, `p` repairs, `a` adds a disk, `x` takes a member out, `m` starts the monitor, `S` checks on a schedule, `w` records the array so that it is found at boot.

**More.** mdadm(8), mdadm.conf(5), md(4), https://docs.kernel.org/admin-guide/md.html

### Btrfs

Btrfs file systems: the space as btrfs sees it, errors per disk, the last scrub, and the snapshots.

**Why.** Btrfs checks every block it reads, but only what is read. A scrub reads everything, so that damage is found while a good copy still exists.

**Look for.** Error counters above zero, no scrub in the last months, and unallocated space near zero: then even deleting can fail, and a balance helps.

**Do.** `c` scrubs, `b` balances, `n` takes a snapshot, `x` deletes one, `z` resets the counters after a disk was replaced.

**More.** btrfs(8), btrfs-scrub(8), btrfs-balance(8)

### Backups

The backup jobs found on this machine: which tool, when it last worked, when it runs next, and where the copies go.

**Why.** Backups fail silently. The number that counts is the age of the last good one.

**Look for.** No success in the last days, copies on the same machine only, and a timer that is off. What was never restored is a hope, not a backup.

**Do.** `r` runs a job now, `t` switches its timer, `l` shows its log, `e` opens its file.

**More.** SP 800-123, T1490, T1486, https://www.cisa.gov/stopransomware

### Network disks

Disks that are on another machine: NBD exports and iSCSI targets.

**Why.** They behave like local disks until the network stops. Then everything that touches them waits.

**Look for.** A disk that is connected but not set to come back at boot, and a mount on one without `_netdev`.

**Do.** `n` connects an NBD export, `s` logs in to an iSCSI target, `c` `d` connect and disconnect for now, `b` decides about the boot, `x` disconnects and forgets it.

**More.** nbd-client(8), iscsiadm(8), RFC 7143

### Shares

Directories this machine offers over NFS and Samba, and the shares of others it has mounted.

**Why.** A share is a door into the file system. Who may come in, and whether as root, is decided by a few words in a line.

**Look for.** `no_root_squash`, exports to `*`, guest access in Samba, and mounted shares whose server doesn't answer.

**Do.** `n` exports over NFS, `s` shares with Samba, `p` sets a Samba password, `m` mounts another machine's share, `M` reconnects one, `x` takes back what the panel made.

**More.** exports(5), smb.conf(5), nfs(5), T1021.002, T1135

## Users

### Accounts

The accounts, their groups, shells and passwords: people by default, `a` for all.

**Why.** Every account that can log in is a way in. The ones to know are those that can become root.

**Look for.** A second account with UID 0, an empty password, a system account with a login shell, and people who left.

**Do.** `n` adds an account, `p` sets a password, `e` its expiry, `g` its groups, `s` its shell, `L` `U` lock and unlock it, `x` deletes it, `F` clears failed logins that locked it.

**Careful.** Locking a password doesn't stop SSH keys: use the expiry, or take the key away. The panel refuses changes that would leave nobody who can become root.

**More.** passwd(5), shadow(5), usermod(8), T1136.001, T1078.003

### Groups

The groups and their members, and what the dangerous ones give away.

**Why.** Some groups are root under another name: `docker`, `lxd`, `disk`, `sudo` and `wheel` each lead to full control of the machine.

**Look for.** Members of those groups who don't need it. "WHY IT MATTERS" says what the group can do.

**Do.** `n` makes a group, `x` deletes an empty one; who belongs to it is changed in Accounts.

**More.** group(5), gpasswd(1), T1098.007, T1611

### sudo rules

Who may run what as whom, from every sudoers file, one rule per row.

**Why.** A rule for one harmless command can be a rule for everything: an editor, `less`, `find` or `tar` run as root can start a shell.

**Look for.** `NOPASSWD: ALL`, commands with a wildcard, and commands in directories that others can write to.

**Do.** `e` edits the file with a check by `visudo`, so that a typo can't lock everybody out of root.

**More.** sudoers(5), visudo(8), T1548.003

### SSH keys

The public keys that may log in here, for every account.

**Why.** A key in `authorized_keys` works without a password, survives a password change, and is one line in a file. It is among the most common ways to come back.

**Look for.** Keys without a comment you recognize, keys for root, old types (DSA, short RSA), and options such as `command=`.

**Do.** `n` adds a key, `x` removes one, `f` repairs permissions sshd would refuse.

**More.** sshd(8), authorized_keys(5), T1098.004, T1021.004

### Key pairs

The private keys on this machine, and where each of them logs in.

**Why.** Whoever takes this machine takes its keys, and with them every machine that trusts them. A key with a passphrase is worth much less to a thief.

**Look for.** Keys without a passphrase, above all root's, and keys nobody has used for years.

**Do.** `n` makes a key pair, `i` imports one, `c` copies the public half, `p` sets a passphrase, `a` lets the key log in here, `f` repairs permissions, `x` deletes it.

**More.** ssh-keygen(1), ssh-agent(1), T1552.004

### Recent logins

Who logged in, from where, when, and for how long.

**Why.** It is the first list to read when something is odd: a login at three at night, or from a country nobody works in.

**Look for.** Addresses that are new, sessions that overlap, and "gone" or crash entries without a reboot. The records can be edited by root: compare them with the journal.

**Do.** Enter shows the login. Investigate puts logins on one timeline with everything else.

**More.** last(1), wtmp(5), T1078, T1070.006

### Failed logins

Failed attempts by source address, with the names they tried.

**Why.** On the internet, thousands a day are normal and harmless when passwords are off. Attempts at names that really exist here aren't normal: somebody knows them.

**Look for.** A source with many failures and then a success in Recent logins.

**Do.** `b` shows what fail2ban has blocked, `u` lets an address in again. Keys only, set in Tuning › System settings, ends the guessing.

**More.** lastb(1), fail2ban-client(1), T1110.001, T1110.003

### Login environment

The files that set up every login: variables, limits, umask, banners, the list of valid shells.

**Why.** They explain why a program behaves differently after a login than under a service, and they run or apply for everybody.

**Look for.** `LD_PRELOAD` in `/etc/environment`, a `PATH` that starts with a directory others can write to, and scripts in `profile.d` that fetch something.

**Do.** Enter shows a file, `e` edits it, `n` makes a new limits or profile file.

**More.** environment(5), limits.conf(5), bash(1), T1546.004, T1574.007

### Directory

Accounts from a central directory (LDAP, through SSSD): the domains, how logins are checked, and a lookup.

**Why.** With a directory, somebody who leaves is locked out everywhere at once, and nobody has a forgotten local account.

**Look for.** Connections without TLS, and a machine nobody can enter when the directory is away: keep one local administrator.

**Do.** `j` joins a directory, `l` looks a user up, `c` clears the cache, `x` leaves it again.

**More.** sssd(8), sssd.conf(5), sssd-ldap(5), nsswitch.conf(5)

## Packages

### Updates

What can be updated, with the security updates marked.

**Why.** Most break-ins use holes that were fixed long before. An update that waits is the most common finding of every audit.

**Look for.** Security updates, and "needs a reboot" after a kernel or a library: until then the old one still runs.

**Do.** `S` installs only security updates, `U` all, `D` also those that need other packages removed, `r` asks the mirrors again. A package is held back in Installed.

**Careful.** Rolling back an upgrade means installing the old version, which its mirror may no longer have. The preview says which packages would be removed.

**More.** apt(8), dnf(8), needrestart(1), T1190, T1068

### Installed

Every installed package and its version.

**Why.** What isn't installed can't be exploited, and doesn't need updates.

**Look for.** Compilers, servers and desktop programs on a machine that needs none.

**Do.** `x` removes one (the preview shows what goes with it), `h` holds its version, Enter shows its description, files and origin, and whether its files still are as they were installed.

**More.** dpkg(1), rpm(8), apt-mark(8), T1072

### Search

The packages the sources offer, by name.

**Why.** A package from the distribution gets updates by itself. A program copied in by hand gets none.

**Do.** `f` searches, `i` installs, `l` installs a package file you have. The preview lists everything that would come along.

**Careful.** A package runs scripts as root while it is installed. Install files only from where you would trust with root.

**More.** apt(8), dnf(8), T1195.002

### Sources

Where packages come from: every repository, whether it is on, and which key signs it.

**Why.** Whoever can publish in one of these can run anything as root here, at the next update.

**Look for.** Sources without a signature check (`trusted=yes`, `gpgcheck=0`), plain `http` with those, and vendors whose software is long gone.

**Do.** `t` switches one on or off, `e` edits its file. Catalog adds and removes known ones with a checked key.

**More.** sources.list(5), apt-secure(8), dnf.conf(5), T1195.002

### Catalog

Repositories the panel knows how to add: the distribution's own optional ones, and those of common vendors.

**Why.** Vendors' instructions often pipe a script into a root shell. Here the key is compared with a fingerprint that is built in, and the repository may sign only its own packages.

**Look for.** "ORIGIN": the distribution itself, or a third party you then trust with root.

**Do.** `t` adds or removes one, `V` picks a release series, `K` gets a renewed key, Enter explains what it holds.

**More.** sources.list(5), apt-secure(8), T1195.002, T1553.004

### Recommended

Tools that make the other pages more useful, and whether they are here: disk health, network diagnosis, auditing.

**Why.** The panel works without them, but can't show what no program on the machine can tell it.

**Do.** Enter installs one, `a` all that are missing. Each row says what it adds.

**More.** apt(8), dnf(8), smartctl(8)

### Flatpak

Applications from Flatpak, and the remotes they come from.

**Why.** Flatpak programs come with their own libraries and run in a sandbox. They are updated here, not with the system's packages.

**Look for.** Programs with `filesystem=host`: their sandbox is open. Runtimes no program uses take gigabytes.

**Do.** `n` adds a remote, Enter shows what it offers, `i` installs, `u` updates all, `c` removes unused runtimes, `x` removes.

**More.** flatpak(1), https://docs.flatpak.org/en/latest/sandbox-permissions.html

## Security

### Checks

A hardening audit: each check says what it looks at, why, what it found, and what the fix would change.

**Why.** A fresh installation is built to work everywhere, not to be hard to attack. These are the settings the CIS benchmarks and the DISA STIGs ask for, with the reasons.

**Look for.** FAIL with "high" first. WARN needs your judgement, N/A doesn't apply here. A perfect score isn't the goal: a check you decided against for a reason is fine.

**Do.** Enter or `f` previews the fix, Space marks several, `F` fixes the marked, `a` marks those with little risk, `u` undoes the last change.

**More.** https://www.cisecurity.org/cis-benchmarks, SP 800-123, SP 800-53, https://kspp.github.io/Recommended_Settings

### Change history

Every change made with the panel: when, by whom, what exactly, and whether it still stands.

**Why.** It answers "what did we change last week?", and takes a change back without guessing what was there before.

**Do.** Enter shows what a rollback would do and does it when you confirm. Where a file was edited since, only this change's own lines go and the later edits stay. Where the two can't be told apart, the list says so in yellow: the old version then replaces the file, and the edited one is kept with the change's backups.

**Careful.** The backups can hold secrets, so the history is readable by root only.

**More.** journalctl(1), SP 800-128, SP 800-53

### Certificates

The TLS certificates this machine uses or trusts: whose they are, how long they are valid, and which program uses them.

**Why.** An expired certificate stops a service at a time of its own choosing. An authority nobody added on purpose can impersonate every site.

**Look for.** Less than 30 days left, keys below 2048 bits, and authorities beyond the distribution's own.

**Do.** Enter shows a certificate, `n` trusts an authority of your own, `x` stops trusting one.

**More.** x509(1), update-ca-certificates(8), SP 800-52, T1553.004

### Controls

The tools that watch or confine this machine: auditd, AppArmor or SELinux, fail2ban, AIDE. Whether each is installed, running, and starts at boot.

**Why.** They cover different things: auditd records, AppArmor and SELinux confine programs, fail2ban blocks guessers, AIDE notices changed files.

**Do.** Enter opens one, or installs it where it is missing.

**More.** auditd(8), apparmor(7), selinux(8), SP 800-53, T1685

### auditd

The kernel's audit log: its rules, the files they are in, and ready-made rule sets.

**Why.** It records who ran what and who touched which file, below the level where a program could lie about it. After an incident, this is the log that answers.

**Look for.** No rules at all (the daemon runs and records nothing useful), and a full disk's action: a log that stops is a gap.

**Do.** `n` adds a rule, `S` the STIG's set, `p` rules for every privileged program, `s` shows samples to pick from. `s`, `l`, `L`, `m` and `f` switch the lists.

**Careful.** Rules on busy paths cost speed and disk. The panel shows how much was logged.

**More.** auditctl(8), audit.rules(7), auditd.conf(5), T1685.004

### AppArmor

AppArmor's profiles: which programs are confined, in which mode, and what was denied.

**Why.** A confined program that is taken over can still only do what its profile allows.

**Look for.** Profiles in "complain" (they only log), network services without one, and denials that explain why something doesn't work.

**Do.** `e` enforces, `c` only logs, `d` switches one off, `E` edits, `n` makes a new one. Enter on a denial says why and offers the rule.

**More.** apparmor(7), apparmor.d(5), aa-logprof(8), https://docs.kernel.org/admin-guide/LSM/apparmor.html, T1685

### SELinux

SELinux: its mode, the booleans that open or close features, port and file labels, and what was denied.

**Why.** It confines every service by default. Switching it off because one thing doesn't work takes the protection from all others.

**Look for.** "permissive" as a leftover from a test, and denials: the fix is usually a boolean or a label, not a new policy.

**Do.** `m` changes the mode, `B` lists the booleans, `P` labels a port. Enter on a denial shows why and the narrowest fix.

**More.** selinux(8), semanage(8), booleans(8), audit2allow(1), T1685

### fail2ban

Addresses that failed too often and are blocked for a while, one jail per service.

**Why.** It keeps guessers from filling the log and from getting enough tries. It doesn't replace keys in place of passwords.

**Look for.** The `sshd` jail switched off, and your own address in the list.

**Do.** Enter switches a jail, `b` lists who is blocked, `u` lets one in again.

**More.** fail2ban-client(1), jail.conf(5), T1110

### AIDE

A list of the checksums of the system's files, and what differs from it now.

**Why.** It notices a changed program even when nothing logged the change, as long as the list was made while the machine was clean.

**Look for.** Changed files in `/usr/bin`, `/usr/sbin`, `/etc/pam.d` and `/lib` that no update explains.

**Do.** `c` compares now, `u` takes today's state as the new list, `w` shows what is watched and when it last ran.

**Careful.** The list on the machine itself can be changed by whoever changed the files. Keep a copy elsewhere.

**More.** aide(1), aide.conf(5), T1565.001, T1554

## Kernel

### Overview

The kernel: version, how long it has run, whether it is "tainted", which security modules are on, and how it handles the known processor flaws.

**Why.** The kernel can't be updated without a restart. A long uptime means old holes, however new the packages are.

**Look for.** "Vulnerable" among the processor flaws, a taint that says an unsigned or foreign module was loaded, and a newer kernel installed than the one that runs.

**Do.** Tuning and Security › Checks change the settings; this page reports.

**More.** https://docs.kernel.org/admin-guide/tainted-kernels.html, https://docs.kernel.org/admin-guide/hw-vuln/index.html, T1068

### Modules

The loaded kernel modules: what each is for, who made it, whether it is signed, and what uses it.

**Why.** A module runs with the kernel's full power. Rootkits are modules; so are your graphics and network drivers.

**Look for.** "out of tree", unsigned, or a module whose file isn't in any package.

**Do.** Enter explains one, `x` unloads it, `b` blocks it from being loaded, `u` lifts that, `m` loads one, `f` jumps to the next group.

**Careful.** Unloading the driver of your disk or network is refused. Blocking takes effect at the next boot for what is already loaded.

**More.** lsmod(8), modprobe.d(5), modinfo(8), T1547.006, T1014

### Could load

What the kernel would load by itself on demand: file systems, protocols and drivers it hasn't needed so far.

**Why.** Rarely used modules have had more than their share of holes, and an ordinary user can make the kernel load some of them.

**Look for.** Protocols and file systems you will never use, such as `dccp`, `sctp`, `cramfs` or `hfs`.

**Do.** `b` blocks one, Space marks several, `l` loads one now, `u` lifts a block.

**More.** modprobe.d(5), modules-load.d(5), T1547.006, T1068

### Rootkit scan

A comparison of what the machine says about itself in several ways: processes, sockets, modules, files, preloaded libraries, kernel hooks.

**Why.** A rootkit hides something from one way of looking. Two ways that disagree reveal it, without knowing the rootkit.

**Look for.** "alert" rows. "review" is unusual but often legitimate: monitoring and security products also hook the kernel.

**Do.** `S` runs the deep scan with a check of the installed files, `c` lists what was compared, Enter explains a finding, `o` takes a preloaded library out.

**Careful.** A clean result is a good sign, not proof: a running system can't be trusted to testify against itself. For certainty, look at the disk from another system. Collect evidence (Investigate) before you clean anything.

**More.** T1014, T1574.006, T1564.013, T1205.002, SP 800-86

### sysctl

Every kernel setting with its value now, the kernel's default, and the file that sets it at boot.

**Why.** It is the full list behind Tuning, for the setting an instruction names.

**Look for.** Values that differ from the default without a file that explains it: they were set by hand and are gone after a reboot.

**Do.** Enter changes one, now and at boot. The common ones, explained, are in Tuning › Settings.

**More.** sysctl(8), sysctl.d(5), https://docs.kernel.org/admin-guide/sysctl/index.html

### cgroups

What each service, user session and container uses: memory, processes and CPU time, as the kernel accounts it.

**Why.** A service is often many processes. This is the sum, and it is where limits apply.

**Look for.** Memory that only grows, and "throttled": a CPU limit that is reached.

**Do.** Enter shows a group and its limits. A service's own limits are set in Services.

**More.** cgroups(7), systemd.resource-control(5), systemd-cgtop(1), https://docs.kernel.org/admin-guide/cgroup-v2.html

### Boot

How the machine booted: the kernel's command line, Secure Boot, the TPM, and the lockdown mode.

**Why.** What starts before the system can't be checked by it. Secure Boot and lockdown keep unsigned code out of that part.

**Look for.** Secure Boot off on a machine that supports it, and parameters that switch protections off.

**Do.** This page reports; Startup › Boot changes the command line, the firmware's own menu changes Secure Boot.

**More.** kernel_lockdown(7), bootctl(1), https://docs.kernel.org/admin-guide/kernel-parameters.html, T1542.003

### Hardware

The hardware the kernel found, the driver of each device, and devices without one.

**Why.** "Doesn't work" is often "has no driver" or "misses its firmware file".

**Look for.** Devices without a driver, and firmware the kernel asked for and didn't get.

**Do.** Enter shows a device's identifiers and its modules.

**More.** lspci(8), lsusb(8), dmidecode(8), T1200

## Clean-up

Things that can go: package caches, packages nothing needs any more, old kernels, journal entries, temporary files, trash, unused container images. FREES says how much each would give back.

**Why.** Space that is taken by nothing useful, and leftovers that still count as installed software.

**Look for.** The journal, the package cache and container images are usually the biggest.

**Do.** Enter shows exactly what would be deleted, then does it. Nothing runs by itself.

**Careful.** Deleted files don't come back by a rollback. Databases, volumes and the kernel you run are left out.

**More.** journalctl(1), apt-get(8), tmpfiles.d(5), docker-system-prune(1)

## Tuning

### Settings

The kernel settings people change most, grouped, each with its value now, the default, and what it does.

**Why.** The defaults are good for most machines. A database, a router, a desktop and a hardened server each want a few of them different.

**Look for.** `c` shows only what differs from the default: that is what somebody decided.

**Do.** Enter changes a setting, now, at boot, or both, `i` explains it, `b` works out TCP buffers for a fast long line. Change one thing at a time, and measure before and after.

**More.** sysctl(8), https://docs.kernel.org/admin-guide/sysctl/index.html, https://docs.kernel.org/networking/ip-sysctl.html

### Suggestions

Settings that would suit this machine, worked out from its memory, disks, network and what runs on it, each with the reason.

**Why.** Lists of "best settings" on the web fit some other machine. These look at yours, and say why.

**Do.** `i` shows the reason, Enter previews one, `a` all of them.

**More.** https://docs.kernel.org/admin-guide/sysctl/vm.html, https://fasterdata.es.net/, tuned-adm(8)

### Profiles

Sets of settings for a purpose (throughput, latency, a virtual guest, saving power) from tuned's own profiles, and those you save.

**Why.** To set up the second machine like the first, and to go back to a known state after an experiment.

**Do.** Enter previews a profile, `n` saves the current values as one, `e` edits yours, `x` deletes it, `i` lists its values. "kernel-defaults" undoes tuning.

**More.** tuned-adm(8), tuned.conf(5), https://docs.fedoraproject.org/en-US/

### System settings

Settings of the system's own services, which otherwise live in a dozen files: the SSH server, passwords and lockouts, the journal, lid and power key, sleep, DNS and time, crash dumps, time-outs, automatic updates and, on Red Hat's family, the encryption that the whole system accepts.

**Why.** Each file has its own syntax, its own order of precedence and its own way to be read again. Here each is one line that says what it does, what it is now and which file decides that.

**Look for.** `c` shows what somebody changed. "Set by" in the details names the file, which matters when a value doesn't do what you expect: a drop-in may win over the file you edited. The note says what else keeps a value from working: an option on the SSH server's command line, a Match block, an option in PAM's own file, a timer that decides, a version that doesn't know the setting. What would have no effect is refused, with the place to change it.

**Do.** Enter changes a setting, `i` explains its values, `x` takes the panel's value back, `a` lists also what this system doesn't have, with the reason. The values go into a file of the panel's own where the program reads such files, so a package update doesn't ask about them.

**Careful.** A change that can shut everybody out of SSH (root and password logins, tries, time to log in, sessions), or one to the encryption policy, has to be confirmed within three minutes, or it is undone: log in from a second terminal first. Password logins can't be turned off before somebody who can become root has a key that works.

**More.** sshd_config(5), logind.conf(5), journald.conf(5), resolved.conf(5), login.defs(5), SP 800-63B, https://wiki.debian.org/UnattendedUpgrades

## Containers

Containers of Docker and Podman and libvirt's virtual machines: state, image, ports and restart policy.

**Why.** A container shares the machine's kernel. With `--privileged`, with the host's root directory, or with Docker's socket mounted into it, it is root on the machine.

**Look for.** "privileged", mounts of `/` or `/var/run/docker.sock`, ports published to everybody, and images nobody updates.

**Do.** `s` `x` `r` start, stop and restart, `l` shows the log, `p` the restart policy, `D` deletes a stopped one. Enter shows everything and what is risky about it.

**More.** podman(1), https://docs.docker.com/engine/security/, T1610, T1611, T1613

## Troubleshoot

### Health

What is wrong now, worst first, in plain words, with the place to look next.

**Why.** It asks the same questions of every resource (errors, saturation, use) and saves the walk through twenty pages.

**Look for.** Start at the top. What is further down is often a consequence.

**Do.** Enter goes to the page that shows or fixes it, `i` explains the finding, `r` looks again.

**More.** https://docs.kernel.org/accounting/psi.html, systemctl(1), vmstat(8)

### Right now (USE)

Every resource with its use, its saturation (work that waits) and its errors. The method is Brendan Gregg's USE method.

**Why.** Use alone misleads: a disk at 100 percent may be fine, a CPU at 60 percent with a queue isn't. Saturation is what people feel.

**Look for.** Errors first, saturation second, use last.

**Do.** Enter explains the numbers and where they come from.

**More.** vmstat(8), iostat(1), mpstat(1), https://docs.kernel.org/accounting/psi.html

### History

What the machine did earlier: CPU, memory, disks and network over the day, from the samples sysstat keeps.

**Why.** "It was slow at nine" can be looked up, if something recorded nine o'clock.

**Look for.** The busiest rows, and "Started": a restart in the middle of the day.

**Do.** `i` installs sysstat and starts recording, `n` sets how often, `d` how many days are kept, `[` `]` go through the days.

**More.** sar(1), sadc(8), sysstat(5)

## Investigate

### Start here

What to do when something looks wrong, in the order that loses the least: collect, look, then act. Each step leads to the page where it is done.

**Why.** The first reaction (restart, delete, clean) destroys what would explain it. Processes, connections and the kernel's state are gone with a restart, and a deleted file rarely comes back.

**Look for.** One thing you are sure of: a file, a login, a time. Work outwards from there.

**Do.** Enter goes to a step's page. Write down every step with its time, in a place outside this machine.

**Careful.** To contain it, take the machine off the network rather than switching it off, and only once you have the copy: some malware notices a lost connection. A machine on which somebody was root is installed anew from a clean source, with every password and key that it knew replaced: cleaning can't be proven complete. Tell whoever has to know: many incidents have reporting deadlines.

**More.** SP 800-61, SP 800-86, RFC 3227, https://attack.mitre.org/matrices/enterprise/linux/

### Timeline

Everything that happened, from a dozen sources, on one line of time: logins and refused ones, sudo, accounts, packages, services, jobs, files created or changed in the places that matter, kernel events, clock changes.

**Why.** Each log tells a part. What an intruder did shows in their order: a login, a file in `/tmp`, a new unit, a restarted service, all within two minutes.

**Look for.** Yellow and red events, a refused sudo, changes at hours when nobody works, and the same minute in several sources. A gap in a source that is usually busy says something, too.

**Do.** `t` shows the ten minutes around an event with everything in them, and goes back. `w` chooses the window, `o` leaves only what deserves a look, `a` `l` `c` `p` `m` choose the kind, `E` writes it for Timesketch or mactime.

**Careful.** A time can be set by hand, except a file's birth and change times. Trust what two independent sources say. Where there are more than 20,000 events, each kind keeps its newest, so that a flood of refused logins leaves room for the one that got in. The line above the list says what was cut and from when on a source is whole, also where the journal begins only at the last restart and no log file has what came before it.

**More.** SP 800-86, T1070.006, statx(2), wtmp(5), https://docs.kernel.org/filesystems/ext4/inodes.html

### Commands

What people typed, from the histories of bash, zsh, fish and the database consoles, compared with what intruders typically do. Passwords on command lines are left out.

**Why.** It is the nearest thing to looking over somebody's shoulder.

**Look for.** Downloads run at once, searches for setuid programs and keys, cleared histories, a stopped audit log or firewall, and commands of accounts that nobody logs in to.

**Do.** Enter shows a command with those before and after it, `o` shows every command in place of the notable ones.

**Careful.** A history is written when the shell ends, its owner can edit it, and most shells note no time. An empty one proves nothing. Of a very large one only the newest part is read, which the list says: filler can hide what was typed before it. These are people's own words: read them only with a reason, and within your rules.

**More.** bash(1), T1059.004, T1070.003, T1552.003

### Files

Files that deserve a look by where they are, and everything about one: content, checksums, all four times, rights, package, who runs it, what starts it, and the telling text inside.

**Why.** "What is this, and should it be here?" takes ten commands by hand. Here it is one page, with what stands out at the top.

**Look for.** No package, content that isn't what the package installed, a diversion that put another program in its place, a birth date that doesn't fit the content's date, a program with a picture's name, a packed program, and an address you don't know inside.

**Do.** Enter examines the file, `f` one that you name. The SHA-256 can be looked up elsewhere: the panel sends nothing anywhere.

**Careful.** Looking a checksum up is harmless, uploading the file isn't: it can hold your data, and it tells its author that it was found.

**More.** stat(1), elf(5), T1036.005, T1070.006, T1027.002, T1105

### Indicators

A search for known things: checksums, addresses, domains, paths and file names from a report, an advisory or another machine.

**Why.** When one machine is hit, this answers which of the others are, in a minute each.

**Look for.** Red: this machine has it, runs it or talks to it. Yellow: a log or a file name mentions it, which can be a failed attempt.

**Do.** `n` takes pasted text or a file and picks the indicators out of it, also written as `hxxp://evil[.]example` or `203.0.113[.]9:8080`. Enter shows where one was found, passwords in the line left out.

**Careful.** Nothing found doesn't mean clean: addresses and files change from victim to victim. What stays the same is behaviour, which the other pages look for. Each directory is searched up to a share of its own, so that a full `/tmp` hides nothing but itself; what was left out stands first in the line above the list. Names that every system has (`/etc/passwd`, `sshd.service`) and files of installed packages aren't looked for: whether one of those was replaced is what Files and Kernel › Rootkit scan tell. Compressed logs aren't read.

**More.** SP 800-150, T1071, T1105, https://www.cisa.gov/stopransomware

### Evidence

A copy of the evidence in one archive, taken in the order in which it disappears: processes and connections, the kernel's state, temporary files, then logs and configuration. With checksums of everything, a log of every step and a list of what was left out. Of the running programs it copies those that were deleted, exist only in memory, run from a temporary directory or belong to no package of this machine, as those in a container.

**Why.** It has to be there before anybody changes something, and it has to hold up later: what was taken, when, by whom, and that it is still the same.

**Look for.** The list of what wasn't collected (`not-collected.tsv`): too large, unreadable, a secret, no room. Each place has its own share, so a full `/tmp` can't crowd out the logs. And the clock's error in `volatile/time`.

**Do.** `n` collects, after asking for the case, the reason and where to. Write the SHA-256 it shows down elsewhere. Enter checks an archive member by member, `f` one from somewhere else.

**Careful.** Better write to another disk than to the machine itself. The archive holds personal data, histories and logs in which somebody may have typed a password, and with "Secrets" also password files and private keys: treat it so. It is no memory image and no disk image; for a court, take those as well, with a write blocker.

**More.** RFC 3227, SP 800-86, sha256sum(1), https://github.com/Truvis/AIP-LinuxControlPanel

## Settings

### Settings

The panel's own settings: colours, symbols, animations, where it opens, whether it starts at login.

**Why.** For a terminal that shows boxes where symbols should be, for eyes that see colours differently, and for a slow line.

**Do.** Enter changes a setting at once and saves it for your account. "Symbols: console" suits the Linux console, "ascii" everything else that draws boxes wrongly.

**More.** terminfo(5), console_codes(4)

### Report

A written report of the whole machine or one part of it, as Markdown.

**Why.** For documentation, for a ticket, for a second pair of eyes, and to compare with the report of last month.

**Do.** Enter asks where to write it. Passwords and keys are left out; names, addresses and versions are in it, so mind who gets it.

**More.** SP 800-123, https://www.cisecurity.org/cis-benchmarks

### About

The panel's version, license and makers, and where it keeps what it writes: the change history, your settings, and the reports.

**Why.** You need the version for a bug report, and the paths to back the history up or to remove the panel completely.

**Do.** The addresses can be clicked. The manual page has every command.

**More.** ctrlpanel's own pages: https://github.com/Truvis/AIP-LinuxControlPanel

## Apps

### Overview

One application the panel found on this machine: its services, version, ports, and what stands out.

**Why.** Everything about one program in one place, in place of a service here, a log there and a file somewhere else.

**Look for.** The findings at the top: a configuration that wasn't reloaded, a port that is open to everybody, a service that failed.

**Do.** The tabs show its activity, configuration, logs and processes. The keys below reload and check it.

**More.** systemctl(1), systemd.service(5)

### Activity

What the application is doing now, from its own statistics: requests, connections, queries, caches.

**Why.** The machine's numbers say that it is busy; the application's say with what.

**Look for.** "What it means" explains each number and says when it is a problem.

**Do.** Some applications only tell when their status page is on; the page says how to switch that on, for this machine only.

**More.** https://nginx.org/en/docs/http/ngx_http_stub_status_module.html, https://www.postgresql.org/docs/current/monitoring-stats.html

### Config

The application's configuration files, with the ones it includes.

**Why.** Settings are spread over many files, and the last one read wins.

**Do.** Enter shows a file, `e` edits it, `n` adds one, `t` switches a site or module on or off where the application has that, `c` checks it with the application's own test, `r` reloads it.

**Careful.** A change is saved only when the application's own check accepts it, where it has one.

**More.** systemctl(1), T1505.003

### Effective

The configuration as the application itself reads it, after all includes and defaults.

**Why.** It ends the question which of three files is right: this is what the program uses.

**Look for.** Values that aren't what the file says: another file overrides it, or the program wasn't reloaded.

**Do.** Search with `/`. To change something, go to Config.

**More.** sshd(8), postconf(1), https://nginx.org/en/docs/switches.html

### Logs

The application's own log files and its entries in the journal.

**Why.** Its own log says what the journal doesn't: requests, queries, refused logins.

**Look for.** Errors that repeat, and requests for pages that don't exist, one after another: a scan.

**Do.** Enter opens a log at its end. Logs › Journal filters by time and text.

**More.** journalctl(1), logrotate(8), T1190

### Processes

The application's processes as a tree, with their CPU, memory and connections.

**Why.** What an application starts is part of its behaviour. A web server that starts a shell is a finding.

**Look for.** Children that don't belong to it, and one worker that takes all the CPU.

**Do.** Enter opens a process, with the same actions as in Processes.

**More.** ps(1), T1505.003, T1059.004
