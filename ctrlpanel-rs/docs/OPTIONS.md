# ctrlpanel options reference

Everything ctrlpanel 0.7.1 accepts: commands, options, the keys of the full-screen panel, the
environment it reads, the files it writes and its exit status. `ctrlpanel --help` is the short
version and `man ctrlpanel` (or `ctrlpanel manpage | man -l -`) the long one. A unit test fails
if this page, the man page or a completion script misses a command or option from `--help`, or this
page or the man page a section of the panel or one of its tabs.

- [Two ways to run it](#two-ways-to-run-it)
- [Commands](#commands)
- [Options](#options)
- [The panel](#the-panel)
- [Words that pick connections](#words-that-pick-connections)
- [Looking closer](#looking-closer)
- [What a list of connections may lack](#what-a-list-of-connections-may-lack)
- [JSON of net connections](#json-of-net-connections)
- [Environment](#environment)
- [Files and the audit trail](#files-and-the-audit-trail)
- [Exit status and signals](#exit-status-and-signals)

## Two ways to run it

| | Panel | Commands |
|---|---|---|
| Start | `sudo ctrlpanel` | `sudo ctrlpanel COMMAND ...` |
| Without root | read-only: views work, some details are hidden; a change offers to restart the panel as root (`y`, with sudo or doas; so does a click on "read-only" at the top right) | listings and the audit work; changes, history and rollback need root |
| Preview only | `ctrlpanel --dry-run`: every change stops at its preview | `--dry-run` on any change |
| Needs | a terminal on stdin and stdout, `TERM` other than `dumb` | nothing beyond the tools of the feature |

Every change, from either side, goes through the same engine: preview (commands and diffs),
apply with backups, record, roll back. See [How changes work](../README.md#how-changes-work).

## Commands

"Root" says what the command needs to do its job; `--dry-run` previews of startup changes and
clean-up tasks work without it.

### Audit and fixes

| Command | What it does | Options | Root |
|---|---|---|---|
| `audit` | Run the 191 hardening checks; exit 2 if any fails | `--json`, `--fail-only` | no (checks that read root-only files report ERROR) |
| `fix ID...` | Preview, confirm, apply the fixes for the given checks | `--yes`, `--dry-run` | yes, previews too |
| `fix --failed` | The same for every failing check that is safe to fix in bulk; one that can't be fixed on this system (no separate /home, a PAM stack to edit by hand) is left out and named in the preview instead of stopping the rest | `--yes`, `--dry-run` | yes |
| `checks` | Every check with its risk and references | `--markdown` | no |

Check ids come from `ctrlpanel checks`, for example `ssh-root-login`, `kernel-kptr-restrict`.

### Change history

| Command | What it does | Options | Root |
|---|---|---|---|
| `history` | Recorded changes, newest first: applied, rolled back, interrupted, being applied now; a guarded change (firewall, SSH or network stop) also confirmed, waiting for confirmation, or undone by its safety timer | `--json` | yes (the backups can hold secrets) |
| `rollback ID` | Undo one change. A file edited since keeps the later edits, and only this change's own lines go, if it is certain what the file should be without them; if it isn't (one of them was edited, moved or doubled, an edit stands inside a block or a section that the change brought, or an older version's record doesn't say what it did), the preview says so, the old version replaces the file and the edited one is kept with the change | `--yes`, `--dry-run` | yes |
| `rollback latest` | Undo the newest change that can still be undone | `--yes`, `--dry-run` | yes |

### System profiles

| Command | What it does | Options | Root |
|---|---|---|---|
| `profile list` | The profiles saved in `/etc/ctrlpanel/system-profiles` (a directory only root can read) | | yes |
| `profile show FILE` | What a profile holds (its JSON) | | for those saved |
| `profile export NAME [AREA...]` | Save areas of this machine's configuration (tuning, checks, modules, holds, limits, firewall; all by default) as `/etc/ctrlpanel/system-profiles/NAME.json`; also Settings > System profile | `--yes`, `--dry-run` | yes |
| `profile load FILE [firewall]` | Bring this machine to the profile as one change (tuning set, failing checks fixed, modules blocked, holds, limits); `firewall` loads its firewall rules as a change that waits to be kept | `--yes`, `--dry-run` | yes |

### Reports

| Command | What it does | Options | Root |
|---|---|---|---|
| `report [full\|summary\|security\|firewall\|network\|users\|services\|packages\|storage\|hardware\|certificates\|modules\|tuning]` | A Markdown report on standard output: the full snapshot (default) or one section. Header: addresses and MACs, hardware, the time with its zone and whether the clock is synchronized. Summary: the high-severity failures to fix first with their fix, reachable ports, pending security updates, a reboot owed, automatic updates, full disks, expiring certificates. Audit: a bar per category, how the score is weighed, failing and warning checks most severe first with evidence, fix and references. Firewall: a Mermaid diagram of the traffic path and each listening port's verdict. Network: interfaces, routes, resolvers. Users: every account with a shell, password or SSH key, its password's age, last login and dormancy (45 days), and who can act as root. Packages: how fresh the lists are, the last change, a reboot owed, each pending update with its advisory (dnf). Storage: size, used, free and inodes per file system. Hardware: every temperature with its level and each limit with where it comes from, and SMART health (root, smartmontools). Certificates: what each covers, issuer, trust, key. The panel's Settings › Report saves one to `/var/lib/ctrlpanel/reports`, mode 0600, and lists the ones there | | no (root reads more) |
| `report process PID` | Everything about one process as Markdown, for an incident: signs with ATT&CK techniques, arguments one per line (the first 32 KiB of a command line), login user, the chain of parents and every process under it with their commands, network use, capabilities, seccomp, LSM label, namespaces, the executable's SHA-256 (through /proc/PID/exe, so a deleted program is hashed as it runs), its owning package and whether the file still matches it (`rpm -V`, `dpkg --verify`, `pacman -Qkk`), open files, the memory map (anonymous executable and writable-and-executable regions counted), the environment it started with (values only for variables that say how it started or change what it loads, such as `LD_PRELOAD`; credentials taken out of proxy URLs) and the raw /proc files. In the panel: `E` in Processes, Network › Processes and an app's Processes tab, or the button in a process's popup | `PID` | no (another user's process needs root for its exe, environment, files and map) |

### Tuning

| Command | What it does | Options | Root |
|---|---|---|---|
| `settings` | Settings of the system's own services: the SSH server, passwords and lockouts, the journal, lid and power key, sleep, DNS and time, crash dumps, time-outs, automatic updates, the system-wide encryption policy; each with its value now. `--all`: also those this system doesn't have, with why | `--all`, `--json` | to read everything |
| `settings show NAME` | One setting: what it does, what each value means, the default, the file that sets it, the manual | `--json` | to read everything |
| `settings set NAME VALUE` | Change one (`logind.HandleLidSwitch ignore`, `resolved.DNS 9.9.9.9 149.112.112.112`), in a drop-in of the panel's own where the program reads those; refused, with the place to change it, where something else decides. What can shut everybody out of SSH (root and password logins, `MaxAuthTries`, `LoginGraceTime`, `MaxSessions`), and the encryption policy, have to be confirmed within 180 seconds, or the change is undone | `--yes`, `--dry-run` | yes |
| `settings default NAME` | Take the panel's value back: another file's, or the default, applies | `--yes`, `--dry-run` | yes |
| `tune` | Kernel settings: the value now, the documented default, what boot sets (a disk's settings per disk) | `--json` | no |
| `tune suggest` | Suggestions for this machine, with the evidence and whose advice each follows | `--json` | no |
| `tune check` | The settings whose value here the panel doesn't offer or describe: a distribution's kernel can take values the kernel's documentation doesn't list (Debian's and Ubuntu's perf_event_paranoid 3 and 4). Exits 1 when a value has no description | `--json` | no |
| `tune apply` | Apply every suggestion, now and at boot, as one change | `--yes`, `--dry-run` | yes |
| `tune set SETTING VALUE` | Change one setting now and at boot; SETTING is a sysctl key, a /sys setting's name or `io_scheduler:DISK`, `read_ahead_kb:DISK`. A sysctl takes any value its kernel takes, also one off its listed choices (a distribution's own level, a bitmask's combination): the preview says what the value means where it is known, and the kernel refuses one it doesn't take | `--yes`, `--dry-run` | yes |
| `tune profiles` | The built-in profiles and those saved in /etc/ctrlpanel/profiles | `--json` | no |
| `tune profile NAME` | Apply a profile, now and at boot, as one change | `--yes`, `--dry-run` | yes |
| `tune buffers MBIT RTT_MS` | TCP buffer limits for a link (ESnet's cases by bandwidth-delay product; limits only raised) | `--yes`, `--dry-run` | yes |

### SSH keys, trust, access control, storage, containers and power

| Command | What it does | Options | Root |
|---|---|---|---|
| `sshkey USER` | The user's authorized keys: type, fingerprint, comment, options | `--json` | no (reads what it can) |
| `sshkey add USER KEY...` | Add a public key line, checked, with the right owner and permissions | `--yes`, `--dry-run` | yes |
| `sshkey remove USER FINGERPRINT` | Remove a key by fingerprint (never the one this session logged in with) | `--yes`, `--dry-run` | yes |
| `sshkey fix USER` | Fix the owner and permissions of `~/.ssh`, the keys file and each key pair (0600, the .pub 0644) | `--yes`, `--dry-run` | yes |
| `sshkey pairs [USER]` | Key pairs in each `~/.ssh` (or USER's), found by content: type and size, fingerprint, comment, format, passphrase or not, what is wrong; then the host keys | `--json` | no (reads what it can) |
| `sshkey new USER [TYPE] [NAME]` | Make a key pair: TYPE ed25519 (default), rsa (4096), ecdsa (P-256) or ecdsa384; ssh-keygen asks for the passphrase in the terminal, as USER | `--yes`, `--dry-run` | yes |
| `sshkey import USER [NAME] [PUBFILE]` | Import a private key from stdin (OpenSSH, PEM, PKCS#8; not echoed at a terminal) with its .pub; never shown in the preview, only its hash in the history | `--yes`, `--dry-run` | yes |
| `sshkey export USER NAME [PATH]` | Print the public key; with PATH, copy the private key to a new 0600 file (a rollback deletes it) | `--yes`, `--dry-run` | with PATH |
| `sshkey passphrase USER NAME` | Set or change the passphrase (ssh-keygen -p in the terminal, as USER) | `--yes`, `--dry-run` | yes |
| `sshkey delete USER NAME` | Delete the private key and its .pub for good (no copy kept) | `--yes`, `--dry-run` | yes |
| `sshkey hostkeys` | This server's host keys: fingerprints, known_hosts lines, SSHFP records | `--json` | no |
| `ca trust FILE`, `ca untrust FILE` | Add a CA certificate to the system trust store, or remove one added there | `--yes`, `--dry-run` | yes |
| `mac` | SELinux or AppArmor: mode, booleans or profiles | `--json` | no |
| `mac summary` | SELinux or AppArmor in words: the mode now and at boot, the policy, booleans on and changed from the policy (or set without -P), the changes made with semanage, AppArmor's profiles by mode and the processes they confine; then today's denials, grouped, each with why (audit2why) and the narrowest fix: a port or file label for the services whose types are known, then the boolean | `--json` | to read the denials and semanage |
| `mac bool NAME on\|off` | Set an SELinux boolean, now and at boot | `--yes`, `--dry-run` | yes |
| `mac mode enforcing\|permissive` | The SELinux mode, now and at boot | `--yes`, `--dry-run` | yes |
| `mac profile NAME complain\|enforce\|disable\|enable\|remove\|edit\|local` | An AppArmor profile's mode (one that allows everything on purpose, `flags=(unconfined)`, can't be enforced); disable or enable it; remove one ctrlpanel created; edit it or its `local/` overrides (checked, then loaded) | `--yes`, `--dry-run` | yes |
| `mac new-profile NAME PROGRAM` | A new AppArmor profile in complain mode, checked and loaded | `--yes`, `--dry-run` | yes |
| `mac port` | SELinux port labels | `--json` | no |
| `mac port add\|remove TYPE PROTO PORT` | Label a port, or remove a local label | `--yes`, `--dry-run` | yes |
| `mac fcontext` | The local SELinux file-context rules | `--json` | no |
| `mac fcontext add PATH TYPE [FILETYPE]`, `set PATH TYPE`, `remove PATH` | A file-context rule, and the relabel of its files; not for a whole system directory or home | `--yes`, `--dry-run` | yes |
| `mac permissive` | SELinux permissive domains | `--json` | no |
| `mac permissive add\|remove DOMAIN` | Make a domain permissive, or enforced again | `--yes`, `--dry-run` | yes |
| `mac module` | SELinux policy modules | `--json` | no |
| `mac module enable\|disable\|remove NAME`, `install FILE` | Enable, disable, install (priority 400) or remove a local module | `--yes`, `--dry-run` | yes |
| `mac lsm` | The active LSMs and the built-in order | `--json` | no |
| `mac lsm set ORDER`, `mac lsm reset` | Set or remove the `lsm=` kernel parameter | `--yes`, `--dry-run` | yes |
| `swap add PATH SIZE` | A swap file, on now and in `/etc/fstab` | `--yes`, `--dry-run` | yes |
| `disk` | Disks: tables, partitions, free space, what is in use and why | `--json` | no (root reads more) |
| `disk table DISK gpt\|dos` | A new, empty partition table; the rollback writes the old one back (or wipes the new one, where there was none); refused while the disk itself holds a file system, LUKS, LVM, RAID or swap, with the command that clears it; asks for the disk's name | `--yes`, `--dry-run` | yes |
| `disk part DISK SIZE\|all [linux\|swap\|efi]` | A partition in the first free stretch that holds SIZE (all: the largest); refused on the system's disk and past four on dos | `--yes`, `--dry-run` | yes |
| `disk format PART ext4\|xfs\|btrfs\|vfat\|swap [LABEL]` | A file system on a partition nothing uses: one-way; asks for the partition's name | `--yes`, `--dry-run` | yes |
| `disk delete PART` | Delete a partition nothing uses; the rollback writes the old table back; asks for its name | `--yes`, `--dry-run` | yes |
| `disk mount PART DIR [OPTIONS]` | Mount it for this boot; `--boot` adds an `/etc/fstab` line by UUID too | `--boot`, `--yes`, `--dry-run` | yes |
| `disk umount PART\|DIR` | Unmount it (the system's own mount points are refused) | `--yes`, `--dry-run` | yes |
| `disk remount DIR` | Mount it again in place with its /etc/fstab options (`mount -o remount`); a network share is reconnected | `--yes`, `--dry-run` | yes |
| `pv`, `pv add DEV`, `pv remove DEV` | LVM physical volumes: list, make one of an empty device, stop using one no group holds | `--json`; `--yes`, `--dry-run` | for changes |
| `vg`, `vg add NAME DEV...`, `vg extend VG DEV`, `vg remove VG` | Volume groups: list, create, add a physical volume, remove an empty one | `--json`; `--yes`, `--dry-run` | for changes |
| `lv`, `lv add VG NAME [SIZE\|all]`, `lv remove VG/LV` | Logical volumes: list, create, remove one nothing has open (one-way; asks for its name) | `--json`; `--yes`, `--dry-run` | for changes |
| `lv grow VG/LV SIZE` | Grow a logical volume and its file system | `--yes`, `--dry-run` | yes |
| `container` | Docker and Podman containers and libvirt VMs | `--json` | no |
| `container start\|stop\|restart NAME` | Start, stop or restart one | `--yes`, `--dry-run` | yes |
| `container policy NAME POLICY` | A Docker restart policy (no, always, unless-stopped, on-failure) | `--yes`, `--dry-run` | yes |
| `container rm NAME` | Delete a stopped container | `--yes`, `--dry-run` | yes |
| `power reboot\|poweroff [now\|+MINUTES\|HH:MM] [MESSAGE...]` | Reboot or power off, now or later; a scheduled one is cancelled by rollback | `--yes`, `--dry-run` | yes |
| `power cancel` | Cancel a scheduled reboot or power off | `--yes`, `--dry-run` | yes |
| `system [--json]` | The host name, time zone, NTP and whether the clock is synchronized, locale, keymap, and whether a reboot or a service restart is needed | `--json` | no |
| `system hostname NAME` | Set the host name (`hostnamectl`); the rollback sets the old one | `--yes`, `--dry-run` | yes |
| `system timezone ZONE` | Set the time zone, one `timedatectl list-timezones` lists | `--yes`, `--dry-run` | yes |
| `system ntp on\|off` | Network time synchronization on or off | `--yes`, `--dry-run` | yes |
| `system locale LANG`, `system keymap MAP` | The system language (if generated here) and the console keyboard layout (`localectl`; on Debian and Ubuntu `/etc/default/keyboard`) | `--yes`, `--dry-run` | yes |
| `system restart-services` | Restart the services that still run files a package update replaced (`systemctl try-restart`) | `--yes`, `--dry-run` | yes |
| `proc PID [--json]` | A process's nice value, policy and realtime priority, I/O class and level, CPUs, OOM adjustment and open-files limit | `--json` | no |
| `proc signal PID SIGNAL` | Send a signal (TERM, KILL, HUP, STOP, CONT, a name or a number); the PID is checked to still name the same process; not PID 1 or ctrlpanel | `--yes`, `--dry-run` | for another user's process |
| `proc set PID KEY VALUE...` | Change `nice`, `policy`, `rt`, `io`, `io-level`, `cpus`, `oom`, `nofile` for as long as it runs; the rollback sets the old values | `--yes`, `--dry-run` | yes |

### Clean-up

| Command | What it does | Options | Root |
|---|---|---|---|
| `cleanup` | What each task would free | `--json` | no |
| `cleanup run TASK` | Preview and run one task with the distribution's own tool | `--yes`, `--dry-run` | yes |

Tasks: `pkg-cache`, `orphans`, `old-kernels`, `journal` (older than 4 weeks), `tmp`
(systemd-tmpfiles), `crash-dumps`, `rotated-logs` (older than 30 days), `containers` (docker or
podman prune; volumes and tagged images kept), `snap-revisions`, `journal-size` (journal over
500 MB: vacuum to 500 MB), `dpkg-configs` (settings left by removed Debian packages: `dpkg
--purge`, the files saved first; a package whose purge script could remove more than settings is
left alone and named), `flatpak-unused` (runtimes no app uses), `thumbnails`,
`dev-caches` (pip, npm, yarn, Go build, Cargo registry caches in each home) and `trash`.

### Startup

| Command | What it does | Options | Root |
|---|---|---|---|
| `startup` | What starts at boot, at login and on a schedule, with the id of each item | `--all` (every unit file), `--json` | no |
| `startup boot` | Boot time, slowest units, critical chain, boot loader, kernel command line | `--json` | no |
| `startup enable UNIT` | Start the unit at boot | `--now` (also start it now), `--yes`, `--dry-run` | yes |
| `startup disable UNIT` | Stop starting it at boot; the preview names the units that need it | `--now` (also stop it now), `--yes`, `--dry-run` | yes |
| `startup mask UNIT` / `unmask UNIT` | Block a unit from starting at all, or lift the block; the preview names the units that need it | `--yes`, `--dry-run` | yes |
| `startup on ID` / `off ID` | Turn a listed item on or off (autostart app, rc.local, boot module, generator, login, sshrc or motd script, udev rule, ld.so.preload, network or cloud-init hook, lingering, cron or anacron line, at job) | `--yes`, `--dry-run` | yes |
| `startup target` | Print the default target (exit 1 with the reason when there is no systemctl) | | no |
| `startup target graphical` / `multi-user` | Boot into the desktop or the console (`desktop`, `console`, `text` and the `.target` names work too) | `--yes`, `--dry-run` | yes |
| `startup timeout SECONDS` | GRUB menu timeout | `--yes`, `--dry-run` | yes |
| `startup param add PARAM` / `remove PARAM` | Kernel command line: GRUB, grubby, Proxmox systemd-boot (`/etc/kernel/cmdline`) | `--yes`, `--dry-run` | yes |
| `startup entries` | Boot entries and the default one | `--json` | no |
| `startup default N` / `default ID` | Boot this entry by default: GRUB (saved or fixed default), grubby, bootctl, proxmox-boot-tool kernel pin | `--yes`, `--dry-run` | yes |
| `startup guests` | VMs and containers that start with the host: Proxmox, libvirt, LXC, Incus, Docker, Podman, quadlets | `--json` | no (Docker and some others need root to answer) |
| `startup guest on ID` / `off ID` | Start a guest at boot, or not | `--yes`, `--dry-run` | yes |
| `startup order ID SPEC` | Startup order: Proxmox `order=N,up=S,down=S`, LXC a number (lower first) | `--yes`, `--dry-run` | yes |

Item ids look like `profile:/etc/profile.d/bun.sh` or `cron:/etc/cron.d/e2scrub_all:a5b743e9`,
guest ids like `pve-lxc:101` or `docker:web`; both are printed by the listing commands.

### Apps

| Command | What it does | Options | Root |
|---|---|---|---|
| `apps` | Installed server software found from running, enabled and socket-activated services: state, package, version, configuration files (and how many changed from the package), check command | `--json` | no |
| `apps show APP` | Units, listening ports, every configuration file with its origin (package, changed, local, named by the unit, drop-in) | `--json` | no |
| `apps check APP` | Run the app's own configuration check (`nginx -t`, `sshd -t`, `haproxy -c -f ...`, `apache2ctl configtest`, ...) | | for some apps |
| `apps edit APP FILE` | Edit a configuration file (or a new one in the app's directories) in `$SUDO_EDITOR`/`$VISUAL`/`$EDITOR` as the sudo user on a private copy, then preview, write, check, reload; any failure undoes it; sshd changes need confirmation within 180 s | `--yes`, `--dry-run` | yes |
| `apps reload APP` | Check, then reload (or restart) the running units | `--yes`, `--dry-run` | yes |
| `apps stats APP [SECONDS]` | What the app is doing, from its own interfaces (stub_status and access logs, mod_status, the HAProxy socket, GLOBAL STATUS, pg_stat views, Redis INFO, Memcached stats, postqueue, doveadm, unbound-control, rndc, fail2ban-client, Squid's cache manager, PHP-FPM's status page over FastCGI, exim -bp, varnishstat and varnishadm, smbstatus, lpstat, rabbitmqctl; a Prometheus /metrics page for other apps) read twice SECONDS apart (default 2) for rates; CPU, memory, disk I/O, connections; findings against its limits with whose threshold each is; its sessions, servers, queue or top paths. Exit 2 on a critical finding | `--json` | no |
| `apps act APP ACTION [ROW]` | An action on a row of `apps stats`: kill-query, kill (MariaDB); cancel, terminate (PostgreSQL); drain, maint, ready (HAProxy); flush, deliver, hold, release, delete (Postfix; ALL refused); flush-cache, reload (Unbound, BIND); unban (fail2ban); kick (Dovecot); flush, deliver, freeze, thaw, delete (Exim); sick, auto, flush-cache (Varnish); kick, close-share (Samba); cancel, hold, release, stop, start (CUPS); purge (RabbitMQ) | `--yes`, `--dry-run` | yes |
| `apps setup APP status-page\|control` | Turn on what `apps stats` offers: nginx's or Apache's status page (local only), Unbound's control socket, PHP-FPM's status page (pm.status_path, answered only on the pool's socket); checked, reloaded, undone if either fails | `--yes`, `--dry-run` | yes |

### Network interfaces

Each interface is traced to the tool that configures it (NetworkManager, netplan in front of
systemd-networkd, systemd-networkd, ifupdown, ifupdown2), and changes go through that tool. Every
change that can take an interface down needs confirmation within 180 s (`keep`), or a systemd
timer undoes it, even if the session drops. While `/etc/network/interfaces.new` holds Proxmox VE
changes that aren't applied, ifupdown interfaces are locked.

| Command | What it does | Options | Root |
|---|---|---|---|
| `net` (`net list`) | Interfaces, the tool that configures each one, IPv4 settings, the file behind it, and where a new configuration would go | `--json` | for netplan's settings |
| `net show IFACE` | One interface, with its tool's own view (`nmcli connection show`, `netplan get`, `networkctl status`, `ifquery`) | `--json` | for netplan's settings |
| `net set IFACE dhcp\|static [ADDR/PREFIX,...] [gw IP\|none] [dns IP,...\|none] [mtu N\|default] [ipv6 keep\|auto\|static\|off] [addr6 ADDR6/PREFIX] [gw6 IP6] [routes 'NET/PREFIX via IP [metric N], ...'\|none]` | Change the IPv4 method, addresses, gateway, name servers and MTU through the interface's tool; what isn't given stays. IPv6 changes only when `ipv6` is given (or IPv6 addresses): `auto` (router advertisements, DHCPv6 where offered), `static` (`addr6`, `gw6`), `off`. `routes` replaces the static routes, IPv4 and IPv6 (NetworkManager's ipv4/ipv6.routes, netplan's routes, systemd-networkd's [Route] sections, ifupdown's `up ip route replace` lines; on ifupdown2 the routes taken away are deleted too); routes with a table, on-link or a source are left alone and stop a change of routes. Other options are left alone | `--yes`, `--dry-run` | yes |
| `net add IFACE dhcp\|static ...` | Configure an interface nothing configures yet, with the host's usual tool | `--yes`, `--dry-run` | yes |
| `net edit IFACE` | Edit the file behind it (netplan YAML, keyfile, `.network`, interfaces stanza) in the editor, then check (`netplan generate`, `nmcli --offline`, `ifquery --list`, `ifup -a -s`) and apply it | `--yes`, `--dry-run` | yes |
| `net remove IFACE` | Remove its configuration (profile, definition, file or stanza); for a bridge or bond, the device and its members' place in it too | `--yes`, `--dry-run` | yes |
| `net bridge NAME [MEMBER...] dhcp\|static ADDR/PREFIX [gw IP] [dns IP]\|none` | Make a bridge of the members with the host's usual tool (NetworkManager profiles, a netplan `bridges` definition, a systemd-networkd .netdev and .network files, an interfaces stanza with bridge ports), STP off; the members lose their own addresses; `none`: no address of its own (a bridge for VMs and containers, with or without members) | `--yes`, `--dry-run` | yes |
| `net bond NAME MEMBER... [mode MODE] dhcp\|static ...\|none` | Make a bond the same way, with MII link monitoring every 100 ms; MODE is active-backup (the default), balance-rr, balance-xor, broadcast, 802.3ad, balance-tlb or balance-alb | `--yes`, `--dry-run` | yes |
| `net up IFACE`, `net down IFACE` | Bring it up or down the way its tool does | `--yes`, `--dry-run` | yes |
| `net diagnose [IFACE] [target HOST]` | Check an interface layer by layer, out of that interface (the default route's when none is named): link, address, route, gateway, DNS (each server asked directly, and the system resolver), the internet over IPv4 and IPv6, the web (a captive portal or filter answers anything but 204), path MTU (black holes), clock, proxy, errors and drops. The first failure is the verdict; exit status 2 when a layer fails | `--json` | no (binding to an interface needs Linux 5.7 or later as a user) |
| `net speed [IFACE] [server URL\|cloudflare] [size small\|normal\|large] [streams N]` | Speed test with curl against speed.cloudflare.com or your own LibreSpeed server: latency at rest, download and upload over N connections (default 4), latency under load (bufferbloat, round trips per minute), loss. Data: small up to 25 MB down and 10 up, normal 50 and 20, large 100 and 25 | `--json` | no |
| `net path HOST [IFACE]` | Loss and latency per hop (mtr), else the hops and path MTU (tracepath, which takes no interface) | `--json` | no |
| `net compare [target HOST]` | The quick checks on every interface that is up, side by side | `--json` | no |
| `net lan HOST [IFACE] [port N] [seconds N] [streams N] [reverse]`, `net lan serve [IFACE] [port N]` | iperf3 to another machine running `iperf3 -s`, or wait here for one test from another machine | `--json` | no |
| `net tcp` | TCP health per established connection: RTT, retransmissions, congestion window (`ss -ti`) | `--json` | no (other users' connections need root) |
| `net history` | Past diagnoses, speed, path and LAN tests | `--json` | no |
| `net monitor [status]`, `net monitor on\|off`, `net monitor keep DAYS` | Network monitoring: a systemd timer (or cron) runs `net sample` every minute, adding a row per interface to /var/lib/ctrlpanel-net and checking the alert rules in /etc/ctrlpanel/net-alerts.conf; off keeps the samples and rules; kept 30 days by default | `--json`, `--yes`, `--dry-run` | on, off and keep |
| `net usage [IFACE] [range 1h\|6h\|24h\|7d\|30d]` | Traffic per interface from the samples: averages, the busiest minute, totals, errors, drops, minutes without carrier | `--json` | no |
| `net alerts`, `net alerts log`, `net alerts add RULE...`, `net alerts remove N` | The alert rules and their state; the alerts as they started and ended (also in the journal as ctrlpanel-netmon); add or remove a rule (rate, errors, drops, down, flap, gateway loss, dns, internet, egress new-program/new-port/new-dest) | `--json`, `--yes`, `--dry-run` | add and remove |
| `net sample` | One sample now (what the timer runs) | `--json`, `--dry-run` | yes (but --dry-run) |
| `net egress [PROGRAM]` | The egress profile: each program that connects out, its unit, ports and destinations with first and last seen | `--json` | for the destinations (others get counts) |
| `net metrics [--http]` | The monitor's metrics in Prometheus's text format; `--http` answers one request on stdin/stdout (the socket's service) | | no |
| `net monitor prometheus on [listen ADDR:PORT] [allow ADDR\|CIDR...]`, `net monitor prometheus off` | Serve the metrics at http://ADDR:PORT/metrics (127.0.0.1:19100 by default) through a systemd socket; a sandboxed `net metrics --http` per scrape, other addresses refused | `--yes`, `--dry-run` | yes |
| `net monitor textfile [DIR\|off]` | Write DIR/ctrlpanel_net.prom at each sample for node_exporter's textfile collector | `--yes`, `--dry-run` | yes |
| `net capture [IFACE\|any] [seconds N] [count N] [snap BYTES] [size MB] [write FILE] [promisc] [quiet] [whole] [filter WORDS...]` | Capture packets: a line each (DNS, TLS and QUIC server names and ALPN, HTTP host, DHCP, ARP, ICMP, SSH, NTP and [the other protocols](#protocols)) with the local program, then conversations, names, hosts and protocols. A request line ends at its `?`, as tokens stand after it; `whole` shows all of it. `write` saves a pcap (LINUX_SLL2, 0600, 100 MB unless `size`), always complete; Ctrl-C stops. A process without any rights reads the packets | `--json` | yes (CAP_NET_RAW) |
| `net capture read FILE [count N] [quiet] [whole] [filter WORDS...]` | The same from a pcap or pcapng file | `--json` | no |
| `net connections [all] [filter WORDS...]` | Every TCP connection as the kernel has it now, and UDP where a program connected its socket: age (`-` for one that was there already), program and PID, direction (`in :80`: the port here it came to; `out :36902`: the port here it went out from), other end, state, bytes a second, round trip, container, and where the other end is when a GeoIP database is there; it looks twice, a second apart. `all`: also those between this machine's own programs. The last line says [what may be missing](#what-a-list-of-connections-may-lack) and why. Filter: [Words that pick connections](#words-that-pick-connections) | `--json` ([names](#json-of-net-connections)) | no (other users' programs and containers need it) |
| `net connections watch [all] [seconds N] [packets [IFACE]] [hook] [filter WORDS...]` | A line as each connection opens and closes, with how long it lasted and what went over it, until Ctrl-C or for N seconds; then a last look and a sum, with what was missing at any time (a second Ctrl-C ends it at once, without them). `new`: asked for, no answer yet (`opened` follows if one comes); `failed`: it never opened; "was open before": there already when the watch began; "its start wasn't seen": it closed just as the watch began, or was in a namespace that couldn't be read, or beyond the 20,000 kept; "at least": the count of the last look, as nobody told the final one. `packets` and `hook` [look closer](#looking-closer) for as long as it runs: packets name the protocol and the site and count UDP, on every interface or on IFACE; the kernel notes which process makes each socket | `--json` (an event a line) | no (as above); `packets` and `hook` yes |
| `net geoip [ADDRESS\|NAME...]` | Where addresses are (country, AS number and holder, network) from MaxMind DB files on this machine; nothing is sent; with none named, the databases found | `--json` | no |
| `net geoip update\|remove` | Download DB-IP's free Country and ASN Lite databases (CC BY 4.0) into /var/lib/ctrlpanel-net/geoip, or remove them | `--dry-run` | yes |
| `net whois ADDRESS\|AS-NUMBER\|DOMAIN` | The registry's record over RDAP (HTTPS): holder, network, abuse contact, contacts, dates; private, reserved and documentation numbers answered without asking | `--json` | no |

### Accounts, fstab, packages and firewall rules

Account changes go through useradd, userdel, usermod, gpasswd, groupadd and groupdel, after the
account files (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/subuid`,
`/etc/subgid`) are saved, so a rollback puts them back exactly.
A change after which nobody could become root any more is refused, also where nothing here shows how
the account that it is about logs in. Where it can't be told for certain whether somebody is left
(accounts from a directory, a certificate, a key with a limit), the preview warns with `CHECK FIRST`
instead: look at it with `--dry-run` before you use `--yes`.

| Command | What it does | Options | Root |
|---|---|---|---|
| `user add NAME [shell PATH] [groups G,...] [name FULL-NAME] [admin]` | Add an account with a home directory (`admin`: the sudo or wheel group); it has no password until `passwd` sets one | `--yes`, `--dry-run` | yes |
| `user del NAME` | Delete an account; its home directory and files stay (not root, system accounts, the sudo user, or the last account that can become root where root itself can't log in) | `--yes`, `--dry-run` | yes |
| `user groups NAME G,...\|none` | Set its supplementary groups; refused when nobody could become root afterwards | `--yes`, `--dry-run` | yes |
| `user shell NAME PATH` | Set its login shell (from `/etc/shells`, or a nologin shell, which the last account that can become root doesn't get) | `--yes`, `--dry-run` | yes |
| `user lock NAME`, `user unlock NAME` | Lock or unlock its password (`usermod -L`/`-U`), unless it is that already; root is refused (lock it from the Security section), and so is the last account that can become root | `--yes`, `--dry-run` | yes |
| `user reset NAME` | Reset its failed logins (`faillock --reset`) | `--yes`, `--dry-run` | yes |
| `group add NAME`, `group del NAME` | Add or delete a group (not a system group, anyone's primary group, or the one that lets the last account become root) | `--yes`, `--dry-run` | yes |
| `fstab` | `/etc/fstab` entries and whether each is mounted (swap: on) | `--json` | no |
| `fstab add DEVICE MOUNTPOINT TYPE [OPTIONS]` | Add an entry (the mount point is made if missing); `findmnt` checks the file, which may not have more errors than before; systemd reloads | `--now` (mount it too), `--yes`, `--dry-run` | yes |
| `fstab remove MOUNTPOINT\|DEVICE` | Remove an entry, unmounting it first | `--yes`, `--dry-run` | yes |
| `fstab edit` | Edit `/etc/fstab` in the editor, checked the same way | `--yes`, `--dry-run` | yes |
| `fstab mount\|umount MOUNTPOINT\|DEVICE` | Mount or unmount an entry (swap: on or off) | `--yes`, `--dry-run` | yes |
| `pkg search TERM` | Search package names (`apt-cache search --names-only`, `dnf search`, `pacman -Ss`) | `--json` | no |
| `pkg recommended` | The tools that let the panel show more (disk health, hardware, sockets, certificates, route tracing, crashes, audit rules, the family's package helpers), whether each is installed, and what it adds | `--json` | no |
| `pkg recommended install` | Install the missing ones as one change (rollback removes them); also in Settings and Packages > Recommended | `--yes`, `--dry-run` | yes |
| `pkg hold PACKAGE`, `pkg unhold PACKAGE` | Keep a package at its version, or let it update again | `--yes`, `--dry-run` | yes |
| `pkg repos` | The repository catalog: the distribution's own repositories (Debian's and Ubuntu's components and pockets, source packages; Fedora's, AlmaLinux's, Rocky's and RHEL's repository ids; Arch's and CachyOS's pacman sections), which are on by default, what each holds and what to know first, and common third-party ones (EPEL, RPM Fusion, ELRepo, Docker CE, Microsoft, HashiCorp, Google Chrome, PostgreSQL, Node.js, nginx, MariaDB, MySQL, Redis, MongoDB, PHP, Grafana, Elastic, Zabbix, Netdata, Wazuh, Falco, Trivy, Tailscale, Kubernetes, GitLab Runner, Jenkins), each with its state here, the page its facts come from, and when a key ctrlpanel stored expires | `--json` | no |
| `pkg repo on\|off ID` | Turn a catalog repository on or off by the smallest edit (a component, a suite, `enabled=`, a pacman section; subscription-manager on RHEL). A third-party one is added with its vendor's signing key, downloaded and refused unless every key in it has the pinned fingerprint (the vendor's published one, or where none is published, the one recorded from the vendor's key), or removed again (a key file another repository names is kept); repositories the system needs are only turned back on | `--yes`, `--dry-run` | yes |
| `pkg repo on ID SERIES` | Add a catalog repository that has release series with the one named (MariaDB 11.8, 11.4, 10.11, 12.3; MySQL 8.4, 9.7; PostgreSQL 18 to 14 on dnf; Elastic 9.x, 8.x; Kubernetes 1.37, 1.36, 1.35; `pkg repos` lists those offered for the release), or move one ctrlpanel added to it: its repository files rewritten for that series, its key fetched from the series' address and checked against the same pin. Installed packages stay as they are until an upgrade | `--yes`, `--dry-run` | yes |
| `pkg repo refresh ID` | Download a third-party repository's signing key again, check it against the same pin, and write it if it changed (vendors such as Kubernetes, MySQL and Grafana extend an expiring key with a new self-signature); `pkg repos` shows when each stored key expires | `--yes`, `--dry-run` | yes |
| `pkg refresh` | Refresh the package metadata (`apt-get update`, `dnf makecache`). A source that fails while others refresh (a repository that moved or lost its Release file, a missing key) no longer stops this or any other change that refreshes first: it is left out and named in a warning, with where a vendor moved it (Plex: repo.plex.tv) | `--yes`, `--dry-run` | yes |
| `pkg upgrade [security\|full]` | Refresh the metadata first (`apt-get update`, `dnf --refresh`, `pacman -Sy` with the keyring first), say what the upgrade will do, then upgrade everything an upgrade can install without removing anything, or the security updates only (unattended-upgrade, `dnf --security`; Arch upgrades only in full), or `full` (`apt-get dist-upgrade`, `dnf distro-sync`: may remove or replace packages, listed first). Changed configuration files are kept; apt waits up to 5 minutes for another package manager. Held, phased (Ubuntu) and kept-back packages are named, with why: where apt's 3.0 solver is in charge (Ubuntu 26.04) it won't remove a package installed by hand even in a full upgrade, so the preview names that package and offers `pkg install NAME`. A source that doesn't refresh (an unsigned or unreachable third-party repository) no longer stops the upgrade: apt upgrades from the sources that did refresh and dnf leaves the repository out (`--setopt=skip_if_unavailable=True`), and the preview names each one with why. When no source refreshes at all it stops and says so, rather than reporting everything up to date. `--dry-run` previews from the cached metadata. Not rolled back | `--yes`, `--dry-run` | yes |
| `pkg repair` | Finish an install that was cut short ("dpkg was interrupted"): `dpkg --configure -a`, then `apt-get -f install` (Debian, Ubuntu) | `--yes`, `--dry-run` | yes |
| `flatpak` (`flatpak list`) | Flatpak remotes (installation, unsigned, disabled), installed apps and runtimes (branch, version, origin, size) | `--json` | no |
| `flatpak available REMOTE` | The apps a remote offers (`flatpak remote-ls --app`) | `--json` | no |
| `flatpak remote-add NAME LOCATION [unsigned]` | Add a remote to the system-wide installation from a `.flatpakrepo` file, an https:// repository URL, or a local repository; `remote-add flathub` alone adds Flathub; `unsigned` (no GPG checks) only for a local repository; rolled back by deleting it | `--yes`, `--dry-run` | yes |
| `flatpak remote-delete NAME` | Delete a remote nothing is installed from; its configuration and signing key are saved for the rollback | `--yes`, `--dry-run` | yes |
| `flatpak install REMOTE APP-ID [BRANCH]` | Install an app and the runtime it needs; rolled back by removing the app | `--yes`, `--dry-run` | yes |
| `flatpak remove APP-ID [BRANCH]` | Remove an app, or a runtime no app needs; rolled back by installing it again from its remote | `--yes`, `--dry-run` | yes |
| `flatpak update` | Update every app and runtime (system-wide); not rolled back | `--yes`, `--dry-run` | yes |
| `flatpak unused` | Remove runtimes no installed app uses | `--yes`, `--dry-run` | yes |
| `autofs` (`autofs list`) | autofs mount points (master map and /etc/auto.master.d), their maps and shares; warnings for executable maps (run as programs by root), files others can write, NFS without mount.nfs | `--json` | no |
| `autofs add-dir MOUNT NAME [SECONDS]` | A new automount directory: the map /etc/auto.NAME (0644) and its master line in /etc/auto.master.d/NAME.autofs, with `--timeout=SECONDS` | `--yes`, `--dry-run` | yes |
| `autofs add MOUNT KEY LOCATION [OPTIONS]` | A share MOUNT/KEY from LOCATION (server:/export, or :/path with fstype=bind); `automount -m` must list it as meant | `--yes`, `--dry-run` | yes |
| `autofs add-direct PATH LOCATION [OPTIONS]` | A direct mount at PATH (the direct map, created with its `/-` line if needed) | `--yes`, `--dry-run` | yes |
| `autofs remove MOUNT [KEY]` | Remove a share, or a mount point and its map when empty | `--yes`, `--dry-run` | yes |
| `autofs start` | Start autofs and enable it at boot (rolled back as it was) | `--yes`, `--dry-run` | yes |
| `raid` (`raid list`) | Software RAID: md arrays (/proc/mdstat, /sys/block/md*/md) with level, health (degraded, rebuilding, checking with progress and speed), mismatched sectors, whether mdadm.conf names them, members and their roles (active, spare, rebuilding, faulty); whether mdadm's monitor runs and the arrays are checked on a schedule | `--json` | no |
| `raid check\|repair\|idle MD` | Start a check (copies that differ are counted) or a repair (they are rewritten to agree) of a redundant array, or stop it (`mdadm --action`); a rollback stops or restarts it | `--yes`, `--dry-run` | yes |
| `raid remove MD DEV` | Take a member out, failing an active one first; refused when the array can't lose it; a rollback adds it back (`--re-add`) | `--yes`, `--dry-run` | yes |
| `raid add MD DEV` | Add a disk: rebuilt into a degraded array at once, else a spare; refused when mounted, holding a signature (but a former member of the same array), used by something, or smaller than each member; a rollback takes it out and clears its superblock | `--yes`, `--dry-run` | yes |
| `raid conf` | Record the arrays mdadm.conf doesn't name (their `mdadm --detail --scan` lines); Debian and Ubuntu rebuild the initramfs after the change and after a rollback | `--yes`, `--dry-run` | yes |
| `raid monitor` | Start mdadm's monitor (mdmonitor.service), writing what its unit needs first (/etc/mdadm.conf on the RHEL family, MAILADDR on Debian's) | `--yes`, `--dry-run` | yes |
| `btrfs` (`btrfs list`) | Btrfs file systems: space as btrfs allocates it (data and metadata used of allocated, unallocated; df can show space btrfs can't use), each device's error counters and whether it is missing, the last scrub and what it found, a balance running, the snapshots | `--json` | no |
| `btrfs scrub\|scrub-cancel MOUNT` | Start a scrub in the background, or cancel the one running (a rollback cancels or resumes it) | `--yes`, `--dry-run` | yes |
| `btrfs balance MOUNT [USAGE]` | Relocate the data chunks up to USAGE% used (default 50; 0 frees empty chunks and needs no work space), giving their space back as unallocated; one-way | `--yes`, `--dry-run` | yes |
| `btrfs snapshot MOUNT NAME` | A read-only snapshot of the subvolume at MOUNT as MOUNT/.snapshots/NAME; a rollback deletes it | `--yes`, `--dry-run` | yes |
| `btrfs delete SNAPSHOT` | Delete a snapshot (one-way); subvolumes that aren't snapshots are refused | `--yes`, `--dry-run` | yes |
| `btrfs reset MOUNT` | Reset the device error counters once their cause is dealt with (one-way; the preview lists them) | `--yes`, `--dry-run` | yes |
| `backups` (`backups list`) | The backup jobs found (systemd services and timers, cron entries) for restic, borg, borgmatic, rsnapshot, duplicity, rclone sync and others, snapper and timeshift snapshots, and backup agents: schedule, last success and failure, next run, where they write, and whether failing, overdue or off | `--json` | no |
| `backups run JOB` | Run a job now in the background (its service, or a cron line's command in a transient service, with the crontab's variables and cron's reading of %) | `--yes`, `--dry-run` | yes |
| `backups enable\|disable JOB` | Turn a job's timer on or off (a rollback turns it back) | `--yes`, `--dry-run` | yes |
| `logs forward` (`logs forward list`) | Every way logs leave this machine: rsyslog and syslog-ng network rules, systemd-journal-upload, auditd's au-remote plugin, running log-shipping agents; rsyslog's version and whether it reads the journal | `--json` | no |
| `logs forward add HOST[:PORT] [udp\|tcp\|tls] [CAFILE]` | Send a copy of every message to a collector with rsyslog (/etc/rsyslog.d/60-ctrlpanel-forward-HOST.conf, checked with `rsyslogd -N1`): TCP by default; TCP and TLS queue while it is down (on disk when rsyslog stops, up to 1 GB); TLS checks the collector's certificate against CAFILE | `--yes`, `--dry-run` | yes |
| `logs forward remove HOST\|journal` | Stop a forward the panel set up (its rsyslog file, or the journal's upload) | `--yes`, `--dry-run` | yes |
| `logs forward upload URL [KEY CERT CA]` | Upload the journal with systemd-journal-upload (/etc/systemd/journal-upload.conf.d/60-ctrlpanel.conf); https needs the key, certificate and CA | `--yes`, `--dry-run` | yes |
| `logs forward test` | Log a test message (logger, tag ctrlpanel) with a marker to look for on the collector | | no |
| `shares` (`shares list`) | NFS exports (with each client's access in words and whether it is exported now), Samba shares as testparm loads them, the users with a Samba password, other machines' NFS and SMB shares mounted here with whether each answers (2 s, then whether its server's port does); what is risky or broken. Exit 2 when something is risky or a mounted share doesn't answer | `--json` | for Samba passwords |
| `shares nfs add PATH CLIENTS [rw\|ro] [OPTIONS]` | Export PATH (read-only unless rw) in /etc/exports.d/ctrlpanel.exports; `exportfs -ra` must not report an error; the NFS server installed and started where missing | `--yes`, `--dry-run` | yes |
| `shares nfs remove PATH [CLIENT]` | Stop exporting PATH (to CLIENT), the panel's exports only | `--yes`, `--dry-run` | yes |
| `shares smb add NAME PATH [rw\|ro] [USERS\|guest]` | Share PATH as NAME with Samba (a marked block in smb.conf, checked by `testparm -s`, then `smbcontrol all reload-config`) | `--yes`, `--dry-run` | yes |
| `shares smb remove NAME` | Stop sharing NAME, the panel's shares only | `--yes`, `--dry-run` | yes |
| `shares smb password USER` | Set USER's Samba password (`smbpasswd -a` asks for it; a rollback takes a first one away again, or puts the old one back while no other Samba password changed since) | `--yes`, `--dry-run` | yes |
| `shares mount nfs HOST:/PATH DIR` | Mount an NFS export at DIR (fstab with _netdev, nofail, x-systemd.automount; mounted now) | `--yes`, `--dry-run` | yes |
| `shares mount smb //HOST/SHARE DIR [USER\|guest] [OWNER]` | Mount an SMB share at DIR; the password is asked for and kept in a file of the mount's own in /etc/ctrlpanel/cifs (0600), not in fstab; OWNER owns the files here | `--yes`, `--dry-run` | yes |
| `shares unmount DIR` | Unmount a share and forget it (its fstab line and the panel's credentials file) | `--yes`, `--dry-run` | yes |
| `shares remount DIR` | Reconnect a share mounted from /etc/fstab: `umount -f`, mount it again, check that it answers | `--yes`, `--dry-run` | yes |
| `netdisk` (`netdisk list`) | Network block devices: NBD devices (nbdtab, connected or not, size, at boot, mounts) and iSCSI targets (node records and sessions, portal, disks, node.startup, mounts), the initiator name | `--json` | no |
| `netdisk nbd connect HOST EXPORT [port N] [device nbdN] [noboot]` | Connect an NBD export as /dev/nbdN: nbd-client where missing, the module (also at boot), /etc/nbdtab, `nbd-client nbdN`, nbd@nbdN.service wanted by remote-fs-pre.target unless noboot, with a drop-in that waits for the network and retries (systemd 244 and later) | `--yes`, `--dry-run` | yes |
| `netdisk nbd disconnect DEVICE` | Disconnect it (not while mounted), its nbdtab line and boot unit taken away | `--yes`, `--dry-run` | yes |
| `netdisk iscsi discover PORTAL` | The targets a portal offers (sendtargets, nothing saved) | | yes |
| `netdisk iscsi login PORTAL TARGET [noboot]` | Log in: open-iscsi where missing, the node record, node.startup automatic unless noboot (and the unit that logs in at boot enabled if it is off), the login (its disk appears as /dev/sdX) | `--yes`, `--dry-run` | yes |
| `netdisk iscsi logout TARGET` | Log out (not while its disk is mounted) and delete the node record | `--yes`, `--dry-run` | yes |
| `netdisk boot DEVICE\|TARGET on\|off` | Connect or log in at boot, or not | `--yes`, `--dry-run` | yes |
| `netdisk up DEVICE\|TARGET` | Connect an NBD device from its nbdtab line, or log in to an iSCSI target from its node record, now; boot settings unchanged | `--yes`, `--dry-run` | yes |
| `netdisk down DEVICE\|TARGET` | Disconnect or log out for now (not while mounted); nbdtab, the node record and boot settings stay, so `up` brings it back | `--yes`, `--dry-run` | yes |
| `ldap` (`ldap show`) | Where accounts come from (nsswitch.conf), SSSD's domains with their server, base, TLS and certificate checking, the PAM wiring (authselect, pam_sss, home directories), nslcd; a domain without verified TLS is flagged | `--json` | for sssd.conf (root's only) |
| `ldap join SERVER BASE [tls starttls\|ldaps\|none] [ca FILE] [name NAME] [nohome] [nocache]` | Join an LDAP directory through SSSD: packages, the domain in sssd.conf (0600), sssctl config-check, NSS and PAM (authselect on RHEL with a backup, pam-auth-update on Debian and Ubuntu), home directories at first login, sssd started; waits to be kept after a directory user logs in | `--yes`, `--dry-run` | yes |
| `ldap leave NAME` | Remove an SSSD domain; with none turned on any more sssd stops, and with none left the file goes | `--yes`, `--dry-run` | yes |
| `ldap lookup USER` | Look a user up as logins do (getent passwd, id): local or from the directory | | no |
| `ldap flush` | Clear SSSD's cache (sss_cache -E) | `--yes`, `--dry-run` | yes |
| `raid schedule` | Check the arrays on a schedule: checkarray (AUTOCHECK=true) or the mdcheck timers on Debian, raid-check.timer on the RHEL family | `--yes`, `--dry-run` | yes |
| `pkg install PACKAGE`, `pkg install /path/FILE`, `pkg remove PACKAGE` | Install or remove a package, or install a package file on this machine (.deb, .rpm, .pkg.tar.zst; the rollback removes it by the name inside it; one installed already is upgraded, which has no undo); the preview lists what the dry run pulls in or takes away, and first what apt would remove to make room for a package that conflicts with it (a rollback doesn't bring those back) | `--yes`, `--dry-run` | yes |
| `fw status` | Whether there is a firewall, from the loaded rules: incoming IPv4 and IPv6 are filtered when an input chain drops or rejects what nothing allowed (nft or iptables installed is not a firewall); who is in charge (ufw, firewalld, nftables, iptables, nothing), the chains that drop, tools and services, other software's rules (Docker, libvirt, Kubernetes, fail2ban: left alone), and what needs attention | `--json` | for the rules |
| `fw setup` | Where no firewall is in charge: turn ufw or firewalld on (SSH allowed first, undone unless kept), or install the family's usual one first | `--yes`, `--dry-run` | yes |
| `fw` | The rules added to the firewall in charge, numbered: ufw's, firewalld's default zone, or the ones ctrlpanel added to a hand-written nftables ruleset (inserted into its input chain with a `ctrlpanel:` comment, kept in `/etc/nftables.d/ctrlpanel.nft` loaded last by the main configuration, checked with `nft -c -f`) or to iptables (saved unless other software's chains would be saved too) | `--json` | yes |
| `fw rules [IFACE\|all]` | Every packet filter rule, by interface as OPNsense organizes its rules: with no interface the rules that name none, and the policies; with one, those that name it (in or out). Per direction (to this server, passing through, from this server) in the order checked, a jump's chain after the jump, IPv4 and IPv6 copies of a rule once, and who made each (ctrlpanel, wg-quick's PostUp lines, the saved rules file, Docker, ufw, firewalld, fail2ban) | `--json` | yes (to read the rules) |
| `fw add ACTION PORT [tcp\|udp\|any] [from ADDRESS] [on IFACE]` | Add a rule to the firewall in charge (allow, deny, reject, or limit with ufw; a port, a range like 6000:6007 or a service name); keep it within 180 s or it is undone | `--yes`, `--dry-run` | yes |
| `fw edit N ACTION PORT [tcp\|udp\|any] [from ADDRESS] [on IFACE]` | Change rule N of `fw` in place: the old rule out and the new one in, as one change with the same keep | `--yes`, `--dry-run` | yes |
| `fw edit N as RULE...` | Change rule N to RULE as the tool writes it (ufw: the words after `ufw`, a comment in quotes; firewalld: `port P/PROTO`, `service NAME` or a rich rule), for rules the fields can't describe; the tool checks it, a refusal rolls back | `--yes`, `--dry-run` | yes |
| `fw delete N` | Delete rule N of `fw`, with the same keep | `--yes`, `--dry-run` | yes |
| `fw preset` | The rule sets: presets by task (ssh, web, mail, dns, ntp, dhcp, files, postgres, mysql, redis, mongodb, desktop) and `listening` | | no |
| `fw preset NAME\|listening [from ADDRESS] [only]` | Allow a preset's ports, or one per port the services listening now can be reached on (client and ephemeral ports skipped), as one change with the keep timer; SSH is always allowed (sshd's ports and this session's); `from` limits the rest to a network; `only` removes the other allow rules, so everything else incoming is denied (the DHCP client ports stay) | `--yes`, `--dry-run` | yes |
| `fw nat` | Port forwards and masquerading through the firewall in charge (firewalld's forward ports and masquerade, ufw through /etc/ufw/after.init, raw nftables' `ip ctrlpanel_nat` table, iptables nat rules tagged `ctrlpanel:`), other NAT rules (left alone), IPv4 forwarding | `--json` | no |
| `fw forward add\|remove tcp\|udp PORT TO [in IFACE]` | Forward connections for PORT to TO: ADDRESS:PORT of another machine (DNAT, forwarded traffic let through, IPv4 forwarding on) or :PORT of this one (REDIRECT); keep prompt | `--yes`, `--dry-run` | yes |
| `fw masquerade add\|remove [IFACE]` | Connections leaving through IFACE take its address (firewalld: the zone's); keep prompt | `--yes`, `--dry-run` | yes |
| `fw ipforward on\|off` | IPv4 forwarding, live and at boot | `--yes`, `--dry-run` | yes |
| `fw bans` | The addresses fail2ban has banned, by jail | `--json` | yes |
| `fw unban JAIL ADDRESS` | Lift a fail2ban ban (a rollback bans it again) | `--yes`, `--dry-run` | yes |
| `service limits UNIT [memory SIZE] [cpu PERCENT] [tasks N] [nice N] [nofile N]` | Resource limits as ctrlpanel's drop-in, starting from the ones already set; `none` removes one; they apply at the next start | `--yes`, `--dry-run` | yes |
| `service start\|stop\|restart UNIT` | Start, stop or restart a unit now; start and stop roll back as the opposite, and are refused when the unit runs, or doesn't, already; a warning when it is the SSH server or a core service, and the units that need it when it is stopped or restarted | `--yes`, `--dry-run` | yes |

### Loader and kernel modules

| Command | What it does | Options | Root |
|---|---|---|---|
| `preload` | `/etc/ld.so.preload` (read through libc and with direct system calls), LD_PRELOAD, LD_AUDIT and LD_LIBRARY_PATH in login, shell, systemd and sudo settings and users' dotfiles, systemd's manager environment, every running program's starting environment, executable code from temporary directories, memfd or deleted files, the library search path, and processes hidden from libc's /proc listing; exits 2 on an alert | `--json` | to read every process |
| `preload off` | Rename `/etc/ld.so.preload` to `/etc/ld.so.preload.ctrlpanel-off` (rollback renames it back) | `--yes`, `--dry-run` | yes |
| `controls [list]` | Security controls: auditd, AppArmor, SELinux, fail2ban and AIDE, each installed or not, doing its job or not, its rules in a few words, and whether it starts at boot | `--json` | to read every control's rules |
| `controls install TOOL` | Install `auditd`, `apparmor`, `fail2ban` (sshd jail on; EPEL on the RHEL family) or `aide` (database built, daily check scheduled) | `--yes`, `--dry-run` | yes |
| `controls auditd [summary]` | auditd in words: on, off or locked; whether system-call recording is turned off ("-a task,never"); lost records, the queue, the failure mode, login ids, early boot, rules.d files that hold no rules; then the loaded rules grouped by what they record, each recording or stopped | `--json` | yes |
| `controls auditd rules\|files\|samples` | The audit status and every loaded rule with what it records, the files in /etc/audit/rules.d, or the sample sets: ctrlpanel's, one per kind of attack, then the distribution's | `--json` | yes |
| `controls auditd mine` | Your own rules: the default file /etc/audit/rules.d/50-ctrlpanel-custom.rules, each rule with its comment and key | `--json` | yes |
| `controls auditd pick SAMPLE [KEY...]` | Copy a sample set's rules (or those with these keys), with their comments, into the default file and load them; ctrlpanel's own sets are listed by `samples`; calls this machine lacks are left out | `--yes`, `--dry-run` | yes |
| `controls auditd watch PATH [PERMS] [KEY]` | Record access to a file or folder (PERMS of r w x a, default wa; x alone: a program run) in the default file | `--yes`, `--dry-run` | yes |
| `controls auditd rule add -- RULE...` / `rule remove KEY` | Add one rule as written to the default file, or take one (by key or text) and its comment out; a rule the kernel refuses is rolled back | `--yes`, `--dry-run` | yes |
| `controls auditd add SAMPLE...` | Copy sample rule files into rules.d and load them with augenrules (refused while the rules are locked by -e 2) | `--yes`, `--dry-run` | yes |
| `controls auditd get-samples` | Where dpkg leaves /usr/share/doc out (minimized images), bring the sample rule sets back: a path-include in /etc/dpkg/dpkg.cfg.d/zz-ctrlpanel-audit-samples and auditd reinstalled | `--yes`, `--dry-run` | yes |
| `controls auditd stig` | Add the STIG set: 10-base-config, 30-stig, 31-privileged, 99-finalize | `--yes`, `--dry-run` | yes |
| `controls auditd privileged` | Write 31-privileged.rules from the setuid, setgid and file-capability programs found (the STIG set's copy only says how), one rule each for 32- and 64-bit calls, and load it | `--yes`, `--dry-run` | yes |
| `controls auditd syscalls-on` | Comment out "-a task,never" in the rules.d files that have it (Fedora's audit.rules does), so the system-call rules and file watches record again, and load the rules | `--yes`, `--dry-run` | yes |
| `controls auditd remove FILE` | Take a file out of rules.d and load the rest | `--yes`, `--dry-run` | yes |
| `controls fail2ban [jails]` | The running jails with their banned addresses and counters, and the configured jails that are off | `--json` | yes |
| `controls fail2ban on\|off JAIL` | Turn a jail on or off (jail.d/60-ctrlpanel-JAIL.local), tested with `fail2ban-client -t`, then reloaded | `--yes`, `--dry-run` | yes |
| `controls fail2ban unban JAIL IP` | Let an address in again | `--yes`, `--dry-run` | yes |
| `controls aide [rules]` | AIDE's database, its scheduled check and what it watches | `--json` | to read the database |
| `controls aide check` | `aide --check` now: what was added, removed and changed; exit 2 if anything was | `--json` | yes |
| `controls aide update` | Accept the system as it is as the new baseline (the old database is kept for a rollback) | `--yes`, `--dry-run` | yes |
| `autostart [status]` | Whether the panel opens on SSH logins, for whom, and the hooks in place | `--json` | no |
| `autostart on all\|USER\|@GROUP...` | Open the panel on interactive SSH logins for everyone or these users and groups: /etc/ctrlpanel/autostart.conf and a hook for sh and bash (/etc/profile.d), zsh (a marked block in /etc/zsh/zprofile where it doesn't read /etc/profile) and fish (/etc/fish/conf.d). Never for `ssh host command`, scp, sftp or rsync; quitting leaves the shell | `--yes`, `--dry-run` | yes |
| `autostart off` | Stop opening it: the hooks and the configuration go | `--yes`, `--dry-run` | yes |
| `autostart me on\|off` | For your own account: `off` creates ~/.config/ctrlpanel/no-autostart, `on` removes it | | no |
| `autostart allowed [USER]` | Exit 0 if the panel opens for USER (default: you); what the hook asks | | no |
| `temps` | Every temperature sensor: hwmon and thermal zones, batteries, NVIDIA GPUs (nvidia-smi), the BMC (ipmitool, as root) and, as root with smartctl, the drives with no hwmon sensor. Its level (good, warm, hot, critical) and each limit with where it comes from: the driver's own (coretemp Tcontrol and TjMax, NVMe over-temperature threshold and CCTEMP, a drive's SCT limits, thermal trip points, a battery's charging limit, a GPU's slowdown and shutdown temperatures, the BMC's upper thresholds), or `~` for ctrlpanel's rule of thumb where the hardware gives none; then what would read more (drivetemp, the motherboard's sensor chip) | `--json` | no |
| `smart [DRIVE]` | SMART health of every drive (as root, smartmontools 7.0+): the drive's verdict, temperature, power-on time, bad sectors, wear, last self-test, worst first; with a DRIVE (sda, nvme0) everything about it: every attribute, the NVMe health log, the self-test log, what each finding means. A spun-down drive isn't woken without `--wake`. Exit 2 when a drive is failing | `--wake`, `--json` | yes |
| `smart test DRIVE short\|long` | Start a self-test; the drive runs it on its own (a rollback aborts it) | `--yes`, `--dry-run` | yes |
| `smart abort DRIVE` | Stop the self-test running on a drive | `--yes`, `--dry-run` | yes |
| `smart on DRIVE` | Turn SMART on, with attribute autosave (ATA and SCSI) | `--yes`, `--dry-run` | yes |
| `troubleshoot [SECONDS]` | What is wrong right now, worst first (errors, then saturation, then utilization), each with why and where to look next, and the USE grid, from a SECONDS-long sample (default 3); exits 2 on a critical finding | `--json` | to read every process and the kernel log |
| `troubleshoot history [DAY]` | Performance history from sysstat (sar): a day's samples (CPU, I/O wait, memory in use, swapping, load, blocked tasks, the busiest disk, the network) with peaks and restarts. DAY: the newest (default), `today`, `yesterday`, `-N` days back or `YYYY-MM-DD`; `--json` gives the status and the day | `--json` | no |
| `troubleshoot history days` | The days recorded, with their files and sizes | `--json` | no |
| `troubleshoot history on\|off` | Start or stop recording (sysstat's timers; ENABLED in /etc/default/sysstat on Debian and Ubuntu); off keeps the days | `--yes`, `--dry-run` | yes |
| `troubleshoot history every MIN` | A sample every MIN minutes (1, 2, 5, 10, 15, 20, 30 or 60): a drop-in for sysstat-collect.timer, removed again at 10 | `--yes`, `--dry-run` | yes |
| `troubleshoot history keep DAYS` | Keep DAYS days (HISTORY in sysstat's configuration file) | `--yes`, `--dry-run` | yes |
| `investigate timeline [FROM [TO]] [csv]` | What happened, on one line of time: logins and refused ones, sudo, accounts, packages, services, jobs, files created or changed in the places that matter, kernel events, clock changes, the panel's own changes; what deserves a look says why. FROM and TO: `2026-12-24`, `2026-12-24T10:00`, or how long ago (`90m`, `6h`, `3d`; default `1d`). `csv` writes the columns Timesketch reads. What couldn't be read, or not whole, goes to standard error (with `--json` it is in `read`) | `--json` | to read everything |
| `investigate bodyfile` | Every file's times in the format of mactime (The Sleuth Kit). Of more than 400,000 files each place gets its share, and a line that starts with `#`, which mactime skips, names the places that weren't read to their end | | to read everything |
| `investigate commands` | Commands in the shell and database histories that deserve a look (downloads run at once, cleared histories, read password hashes), or all with `--all`; the passwords it recognises are left out; of a very large history the newest part is read, which is said; exits 2 on an alert | `--all`, `--json` | to read other accounts' |
| `investigate files` | Files that deserve a look by where they are: programs in temporary directories, programs of no package, hidden files among the system's programs, running programs whose file was deleted. An account other than root's has 200 rows at most, so that nobody can push the others out; the last line names what was left out. Exits 2 on an alert, 3 when there was none but something was left out | `--json`: an object with `files` and `left_out` | to read everything |
| `investigate file PATH` | One file in depth: content, checksums, all its times, rights, package, who uses it, what starts it, the telling text inside, with what stands out first; read as root, its access time stays as it is; exits 2 on an alert. A name that isn't text, or has a control character, is written as the lists print it: `\xff`, `\x0a` | `--json` | to read everything |
| `investigate sweep FILE\|-\|INDICATOR...` | Look on this machine for the checksums, addresses, domains, paths and file names of a report, also written as `hxxp://evil[.]example` or `203.0.113[.]9:8080`; from a file, standard input (`-`; up to 256 MiB) or the command line (paths to look for, each as it stands: `sweep path /tmp/x "/tmp/a b"`). Lines that start with # are comments, and what is in them is named. What only looks like an indicator, and what every system has, isn't looked for and is named with the reason. Programs, names and checksums are searched in `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`, `/usr/libexec`, `/usr/games`, `/usr/share`, `/usr/local`, `/etc`, `/boot`, `/opt`, `/srv`, `/var/www`, `/var/spool/cron`, `/var/lib`, `/run/user`, the temporary directories, the homes and right in `/`; text in `/var/log`, the journal, `/etc`, the units, `/var/spool/cron`, `/usr/local`, `/opt`, `/srv`, `/var/www`, the temporary directories and the homes' hidden files. Each is searched up to a share of its own (60,000 names, 240,000 in `/usr/lib` and `/usr/share`, and 8 GiB; the homes together that of four; 5,000 links to other places, 2,000 in a home or a temporary directory), and the last line names what was left out. Nothing is sent anywhere. Exits 2 when the machine has one, runs it or talks to it (an alert), 3 when there was no alert but something was left out, and 0 when there was no alert: there can still be finds to review, in a log, by a name, or a file that a package installed (`matches` in the JSON) | `--json` | to read everything |
| `investigate collect [DIR] [case ID] [by NAME] [why TEXT] [files off] [secrets on]` | Copy the evidence into one archive in the order in which it disappears (RFC 3227): processes and connections, the kernel's state, temporary files, then logs, configuration and start-up entries, with a checksum of each member, a log of every step and a list of what was left out and why. DIR: default `/var/lib/ctrlpanel/evidence`, better another disk (no file is copied that would leave less than 512 MiB there, 64 MiB for a program that would be gone with its process); `files off`: only what a restart would erase; `secrets on`: also password files, private keys, the programs' environments and the passwords on command lines | `--json`, `--dry-run` | yes |
| `investigate list [DIR]` | The evidence archives there | `--json` | to read them |
| `investigate verify ARCHIVE` | Check an archive, member by member, against its manifest and the checksum beside it; exits 2 when something was changed, added or removed | `--json` | to read it |
| `guide [SECTION [PAGE]]` | What each page of the panel is for, what to look for, what to do and what to mind, with references; without SECTION, the list of the pages (the same text as [GUIDE.md](GUIDE.md) and the Help box) | | no |
| `scan` | The rootkit scan's quick checks: mounts over /proc/PID and, in every mount namespace, files mounted over programs; process signs (kernel-thread disguises, memfd, temporary or "..." programs, BPFDoor's disguises, argv[0] naming another file, the loader run directly); the loader's /etc/ld.so.preload string and the core programs' PT_INTERP; blank or cut wtmp and btmp records; sockets hidden from /proc/net; packet filters (BPFDoor); the kernel log cleared since boot (read from /dev/kmsg); sockets hidden inside other network namespaces; netfilter hooks owned by unlisted modules; programs using io_uring; the files only a package should have put there (NSS modules, polkit rules granting without a password, D-Bus system services and NetworkManager dispatcher scripts, init= and rdinit= and the grub.d, initramfs-tools and dracut hooks, programs in the program directories: set-user-ID or backdated ones an alert); eBPF programs hidden from the kernel's list, and the risky helpers each program calls; kprobes on sensitive functions; ftrace hooks; modules in ftrace's list but not /proc/modules; known rootkit files; hidden directory entries (link counts); taint, and taint cleared by kernel code; immutable files; processes under kthreadd; exits 2 on an alert | `--json` | yes, for most checks |
| `scan deep` | The quick checks, every PID and every TCP and UDP port probed, and the system's tools, libraries and PAM modules checked against their packages | `--json` | yes |
| `modules` | Autoload helper (`kernel.modprobe`), `modules_disabled`, signature enforcement, lockdown, command line blocks; modprobe.d install and remove lines and what they run; module files depmod doesn't know, loaded modules without a file, modules missing from `/proc/modules` or `/sys/module`, unaccounted taint flags; then each module not from the kernel package with its state, then every loaded module that isn't plainly the kernel's with a verdict (third-party, no known file, odd taint, hidden, known rootkit name; `loaded` in the JSON); exits 2 on an alert, a hidden module or a rootkit name | `--all` (every module), `--json` | no |
| `modules idle` | What uses each loaded module (references, modules that need it, devices it drives, mounts, the boot file that loads it); the idle ones by default, every loaded module with `--all` | `--all`, `--json` | no |
| `modules block MODULE...` / `unblock MODULE...` | Add or remove `install MODULE /bin/false` and `blacklist MODULE` in `/etc/modprobe.d/60-ctrlpanel-hardening.conf`, several in one edit; blocks in other files are named, not changed; the preview names the modules that need them and so can't load either, loaded ones first | `--yes`, `--dry-run` | yes |
| `modules load MODULE...` / `unload MODULE...` | Load or unload modules now with `modprobe` (the rollback does the opposite; one loaded already is left out); not kept across a reboot. Unloading also unloads the modules holding them, holders first, and refuses when a device, a mount or a program holds one, or when one has network interfaces of its link kind (unloading would delete them) | `--yes`, `--dry-run` | yes |
| `modules tree MODULE` | What a module requires (modinfo depends, recursively; soft dependencies) and what uses it (holders, recursively; network interfaces), as trees | `--json` | no |
| `modules add MODULE [KEY=VALUE...]` | Load a module now and/or at every boot with parameters it takes: `/etc/modules-load.d/ctrlpanel-MODULE.conf`, and the parameters in `/etc/modprobe.d/zz-ctrlpanel-MODULE.conf`, read after every other modprobe.d file so its values win | `--now`, `--boot` (neither: both), `--yes`, `--dry-run` | yes |

### Shell integration

| Command | What it does | Root |
|---|---|---|
| `completions bash` / `zsh` / `fish` | Print the completion script for that shell | no |
| `manpage` | Print the man page as roff | no |

```bash
ctrlpanel completions bash > ~/.local/share/bash-completion/completions/ctrlpanel
ctrlpanel completions zsh  > ~/.zfunc/_ctrlpanel        # with fpath=(~/.zfunc $fpath) before compinit
ctrlpanel manpage | man -l -
```

```fish
ctrlpanel completions fish > ~/.config/fish/completions/ctrlpanel.fish
```

The completions offer commands and options, and look up check ids, unit names, startup items,
guests, boot entries and change ids as you type (quietly offering nothing where a lookup needs
root or systemd).

## Options

| Option | Short | With | Effect |
|---|---|---|---|
| `--dry-run` | `-n` | the panel, every change | show previews, change nothing |
| `--yes` | `-y` | every change | don't ask before applying. Changes to the firewall, to NAT or to a network interface, edits of the SSH server's configuration, SSH and encryption settings that can shut people out, joining or leaving a directory, and stopping the SSH server or networking still ask to be kept within 180 seconds, or a timer rolls them back |
| `--now` | | `startup enable`, `startup disable`, `modules add`, `fstab add` | also start or stop the unit now; load the module now; mount it now |
| `--boot` | | `modules add`, `disk mount` | load the module at every boot; add an `/etc/fstab` line |
| `--wake` | | `smart` | read a spun-down drive too (it spins up) |
| `--all` | | `startup`, `modules`, `modules idle`, `settings`, `investigate commands` | list every unit file, not only those that start at boot; every module; also the settings this system doesn't have; every command in the shell histories |
| `--json` | | `audit`, `history` and the commands that list or show something (above, by command) | machine-readable output |
| `--fail-only` | | `audit` | only the checks that fail or warn |
| `--failed` | | `fix` | every failing check that is safe to fix in bulk |
| `--markdown` | | `checks` | a Markdown table |
| `--http` | | `net metrics` | answer one HTTP request on standard input and output (what the metrics socket runs) |
| `--help` | `-h` | | the summary |
| `--version` | `-V` | | the version |
| `--` | | | end of options: `ctrlpanel startup disable -- -.mount` |

Options can go anywhere on the line. A negative number is an argument, not an option (`proc set PID
nice -5`, `troubleshoot history -1`). Arguments with control characters are refused, and an unknown
option or command, or an option the command doesn't have (`checks --json`), exits 1 with a pointer to
`--help`.

## The panel

### Sections

| Key | Section | Tabs (a click, or `v`; in an app's section ← → too) | Keys of its own |
|---|---|---|---|
| `1` | Dashboard | | `h` host name, `t` time zone, `n` NTP on/off, `l` language and keyboard layout, `d` (or a click on the Disk I/O panel) which processes use the disks, `s` time synchronization (sources and offset), `c` every temperature with its limits, `b` reboot or power off (now or scheduled), `r` restart what needs it; a click on Failed units, Hardening, Updates or SSH failures, or on a recent change, opens that section |
| `2` | Processes | List, Tree, Disk I/O | Enter (or a double click) the process popup, the same window wherever a process is opened (here, Network › Traffic and Processes, an app's Processes): its signs with their techniques, network use, the chain of parents, storage I/O, internals, scheduling and limits, the raw /proc files; its buttons, also keys on any process row: `E` export everything to a Markdown file in the reports folder (see `report process`), `p` priority, CPUs and limits, `x` TERM, `K` KILL, `H` HUP, `z`/`c` freeze and resume, `s` any signal; `f` suspicious only; Tree: `space` fold, `[`/`]` fold or unfold all, `t` kernel threads; Disk I/O: processes reading or writing storage now with their rates (from /proc/PID/io), `a` totals since each started |
| `3` | Services | Services, Timers, Sockets | `s` start, `x` stop, `r` restart, `e` enable, `d` disable, `l` the unit's newest journal entries, `u` edit the unit file, `o` an override drop-in, `L` a service's resource limits (memory, CPU quota, tasks, nice, open files, as a drop-in), `f` failed only (Services, Sockets), Enter details |
| `4` | Startup | At boot, Apps & scripts, Scheduled, VMs & containers, Boot | see below |
| `5` | Logs | Overview, Files, Rules, Sources, Journal, Crashes, Forwarding | Enter details; Journal: `f` filters, `e` errors this boot, `p` errors in the previous boot, `K` kernel, `a` everything, `r` ask again; Crashes: Enter runs `coredumpctl info`; Forwarding: `a` send a copy of every message to a collector with rsyslog (TCP, TLS or UDP), `u` upload the journal (systemd-journal-upload), `x` remove a forward the panel set up, `e` edit its file, `t` log a test message to look for on the collector; Overview: `j`, `s`, `a`, `r` edit journald.conf, the syslog configuration, auditd.conf, logrotate.conf; Files and Rules: `e` edits the file behind the row (each edit is checked with the program's own checker, then the program reloads) |
| `6` | Network | Interfaces, Listening, Connections, Routes & DNS, Firewall, Rules, Traffic, Tools, Processes, Forwarding, Diagnose, Speed test, Path, Compare, LAN test, Live rates, TCP health, History, Usage, Alerts, Egress, Capture | see below |
| `7` | Storage | Mounts, Block devices, Disk usage, fstab, Volumes and swap, Disks, Disk health, Automount, RAID, Btrfs, Backups, Network disks, Shares | see below |
| `8` | Users | Accounts, Groups, sudo rules, SSH keys, Key pairs, Recent logins, Failed logins, Login environment, Directory | sudo rules: `e` edits /etc/sudoers (checked with `visudo -c`); `a` all or people, `L` lock, `U` unlock, `n` new user (Groups: new group), `x` delete, `g` groups, `s` shell, `p` password, `e` aging and expiry, `F` reset failed logins; SSH keys: `n` add, `x` remove, `f` fix permissions; Key pairs (each account's ~/.ssh and the host keys): Enter details (the public key, where it logs in here, ssh-copy-id; for a host key its known_hosts line and SSHFP record), `n` new (ssh-keygen asks for the passphrase in the terminal), `i` import by paste (the key is never shown), `c` copy the public key (OSC 52), `a` let it log in here, `E` export a copy of the private key (ticked confirmation), `p` set the passphrase, `x` delete (type its name), `f` fix permissions; Failed logins: `b` fail2ban's bans, `u` unban the selected address; Directory: `j` join an LDAP directory, `x` leave the selected domain, `l` look a user up, `c` clear SSSD's cache; Login environment: Enter show, `e` edit, `n` a new limits.d or profile.d file |
| `9` | Packages | Updates, Installed, Search, Sources, Catalog, Recommended, Flatpak | Installed: `h` hold the package at its version, or let it update again; Sources: `t` a repository on or off, `e` edit its file; Catalog: `t` turn a repository on or off (a third-party one is added with its key, or removed), `V` its release series, `i` or Enter about it, `K` fetch its signing key again; Recommended: Enter installs the selected tool, `a` every missing one; Flatpak: `n` add a remote, Enter what a remote offers (there `i` or Enter installs, `b` goes back), `i` install an app by its ID, `x` remove the selected remote, app or runtime, `u` update all, `c` remove the runtimes no app uses; `r` refresh, `U` upgrade (the lists refreshed and the upgrade worked out first), `S` security updates only, `D` full upgrade (may remove packages; listed first), `F` fix an interrupted install, `f` find packages, `i` install, `x` remove, `l` install a package file (.deb, .rpm, .pkg.tar.zst: a full path; the rollback removes it by the name inside it; one installed already is upgraded, which has no undo) |
| `0` | Security | Checks, Change history, Certificates, Controls, auditd, AppArmor, SELinux, fail2ban, AIDE (the last five under Controls in the sidebar tree, their pages on a "Show" tab bar, as an app's tabs) | Controls: one row per control (auditd, AppArmor, SELinux, fail2ban, AIDE), Enter opens its sub-section or offers its installation, `i` install, `O`/`D`/`P`/`X`/`F`/`I` jump to Controls, auditd, AppArmor, SELinux, fail2ban and AIDE; auditd: `l`/`L`/`m`/`f`/`s` rules by purpose, every rule, your own rules (the default file 50-ctrlpanel-custom.rules), rules.d files, sample sets (ctrlpanel's, one per kind of attack, then the distribution's), `n` a new rule (a file or folder watched, a program run, system calls; who; a key) into the default file, My rules: `x` remove a rule with its comment, `E` edit the file; Samples: `a` add a set as its own file (fitted to the machine: paths and calls it lacks commented out with why, one copy per home of the /root rules), `r` pick rules from it (space picks, `a` adds them to the default file), `S` the STIG set, `g` get the samples back; Files: `x` remove a file; `p` privileged-program rules, `e` turn system-call recording back on; AppArmor or SELinux (the one the kernel enforces; the other says so): `O` overview (Enter why something was refused and what fixes it; SELinux: `l` label the port or files, `f` turn on the boolean; AppArmor: `o` the profile's local overrides, `E` edit it, `c` complain mode), `L` the LSM order (Enter set it, `x` back to the built-in one; with neither in force: `i` installs AppArmor); SELinux: `B` booleans (Enter or `space` flips one, `c` changed ones only, `m` SELinux mode), `P` the port labels (`n` label a port: a new one, or a relabel of one the policy labels; `x` remove a local label), `F` file contexts (`n` add a rule, `e` change its type, `x` remove it), `D` permissive domains (`n` make one permissive, `x` enforce it again), `M` policy modules (Enter enable or disable, `i` install, `x` remove a local one); AppArmor: `P` profiles (`c`/`e` complain or enforce, `d` disable or enable, `E` edit, `o` local overrides, `n` new, `x` remove one the panel made); fail2ban: Enter a jail on or off, `u` unban, `b` banned list; AIDE: `w`/`l` what it watches, the last check, `c` check now, `u` update the database; Certificates: Enter details, `n` trust a CA, `x` stop trusting one, `r` read again; Checks: `f` fix, `space` select, `a` select low-risk, `F` fix selected, `c` clear, `o` problems only, `z` the other tab, `u` undo last, `J`/`K` scroll details; Change history: Enter rolls back |
| `-` | Kernel | Overview, Modules, Could load, Rootkit scan, sysctl, cgroups, Boot, Hardware | Modules: Enter why the verdict and what uses it, `a` `n` `t` `k` `i` the groups (All, Check, Third-party, With Linux, Idle), `f` the next group, `b`/`u` block or unblock, `x` unload now; Modules and Could load: `space` marks several for `b`, `u`, `x` and `l`, `m` add a module (with parameters, now, at boot); Could load: `l` loads now; sysctl: Enter or `e` changes a value (now, and with Keep after reboot in /etc/sysctl.d/99-zzz-ctrlpanel-custom.conf); Could load: `b` block module, `u` unblock, Enter details (with modinfo); Rootkit scan: `S` the deep scan (every PID and port, the packages), `c` what was checked, `o` turn `/etc/ld.so.preload` off, Enter details |
| `=` | Clean-up | | Enter or `x` preview and run, `J`/`K` scroll details |
| `+` | Tuning | Settings, Suggestions, Profiles, System settings | Settings: Enter or `e` change (a disk setting per disk; Keep after reboot writes sysctl.d, tmpfiles.d or a udev rule), `i` details, `c` changed only, `b` TCP buffers for a link; Suggestions: Enter preview, `a` apply all, `i` why; Profiles: Enter apply, `n` save current, `e` edit, `x` delete, `i` values; System settings: Enter change, `i` details, `x` remove the panel's value (the default, or another file's, applies), `c` changed only, `a` also what isn't here, `r` read again |
| `*` | Containers | | Enter settings, `s` start, `x` stop, `r` restart, `l` logs, `p` restart policy, `D` delete a stopped one |
| `!` | Troubleshoot | Health, Right now (USE), History | Enter go to the view that narrows it down, `i` why, `r` read again; History: `[` `]` older and newer day, Enter a sample, `e` recording on or off, `n` every N minutes, `d` days kept, `r` read again, `i` install sysstat when it is missing |
| `@` | Investigate | Start here, Timeline, Commands, Files, Indicators, Evidence | Start here: Enter goes to a step's page. Timeline: `a` `l` `c` `p` `m` everything, logins, changes, programs, machine, `o` only what deserves a look, `t` the ten minutes around the event (and back), `w` window, `E` export (CSV, JSON, body file), Enter details. Commands: `o` every command, Enter with those around it. Files: Enter examines the file, `f` one you name. Indicators: `n` new search, Enter details. Evidence: `n` collect, Enter check and show, `f` check another archive. `r` read again |
| `,` | Settings | Settings, Report, About | Settings: Enter changes the selected one; Report: Enter writes a report, or opens one written before |
| (below) | each discovered app | Overview, Activity, Config, Effective, Logs, Processes | Activity: `l`/`L` the next or previous list, Enter the row in full, `s` set up what is offered (a status page, a control socket), `p` log in (MariaDB, PostgreSQL, Redis), and the actions of `apps act` for the app, listed in the key bar and by `?` (`x` stops a query, `d` drains a server, `u` lifts a ban); Config: Enter view, `e` edit, `n` new file, `x` remove a local file, `t` turn a `*-available` file on or off; Processes: the app's process tree, Enter the process popup (as in Processes; `c` stays check here, so resume is the popup's button); Overview, Activity, Effective and Logs: `e` edit the main configuration file; everywhere: `c` check, `r` reload |

Startup:

| View | Keys |
|---|---|
| At boot | `e`/`d` start at boot or not, `E`/`D` the same and start/stop now, `m`/`M` mask/unmask, `a` every unit file, `l` logs, Enter details |
| Apps & scripts | `e`/`d` on/off, `space` toggles, Enter shows the file, F2 edits it |
| Scheduled | `e`/`d` on/off, `space` toggles, `l` logs, Enter details, F2 edits the file, `n` a new job: a systemd timer or cron entry, hourly to monthly or custom, or once at a date and time (a timer; with cron chosen, at) |
| VMs & containers | `e`/`d`/`space` start at boot or not, `o` startup order, Enter details |
| Boot | `t` default target, `w` menu timeout, `p`/`x` add/remove a kernel parameter, `b` default entry |

Network (`G` on Connections, Egress and Capture: the GeoIP databases that say where an address is,
to download or remove):

| View | Keys |
|---|---|
| Interfaces | Enter (or a double click, `s` or `a`) opens the settings window for any interface (one nothing configures yet opens filled in from what it has now, saved with the system's tool; with no network tool at all the window says so), `i` the details, `e` edit the file behind it, `x` remove its configuration, `u`/`d` up/down, `b` a new bridge or bond; also as buttons |
| Listening | none of its own: Enter opens the selected socket |
| Connections | the live list, as the kernel has it: Enter everything about the selected one, `p` its program, `c` hides or shows closed ones (they stay five minutes, at most 2,000 of them, those made from here last to go), `a` hides or shows those between programs of this machine, `w` WHOIS of the remote end, `s` [looks closer](#looking-closer) (a form first; the same key stops it), `t` who tried ports here, when it looks closer and somebody did; `/` takes [words that pick connections](#words-that-pick-connections). The list stops two minutes after the page is left and then begins anew; its title says [what it lacks](#what-a-list-of-connections-may-lack) |
| Routes & DNS | `e` edits the resolver settings (systemd-resolved's file when it manages /etc/resolv.conf), `h` /etc/hosts, `r` the file of the default route's interface |
| Firewall | `s` set one up where none is in charge, `e` edit the ruleset file (nftables, iptables), `r` the rules, to add, edit or delete |
| Rules | by interface (OPNsense's layout): the interface chips (click, or `i`/`I`) show the rules that name no interface, then each interface's, per direction in the order checked, with who made each rule and its hits; `a` shows ufw's and firewalld's housekeeping rules, `m` the list of rules the tool in charge manages, and back; `n` adds a rule for the interface shown; `e` edit the selected rule (the same form, filled in; deleting the old rule and adding the new one is one change with one keep timer), `x` delete it (on a rule ctrlpanel didn't add they say where it comes from); `p` a rule set, by task or what listens now; also as buttons |
| Traffic | the live list added up by program, the busiest first: Enter (or a double click) the process popup (as in Processes, with its keys on the row), `o` its connections: the Connections tab with a filter for it, which Esc clears. The bytes of UDP are in it while Connections [looks closer](#looking-closer) |
| Tools | `f` runs ping, a route lookup, a DNS lookup or a TCP port test |
| Processes | the process tree of processes with sockets (keys and popup as in Processes) |
| Forwarding | `n` a new port forward, `m` masquerade out of an interface, `x` take the selected one away, `f` IPv4 forwarding on or off, `i` or Enter the NAT rules that aren't ctrlpanel's (left alone) |
| Diagnose | `r` run the checks, Enter the selected check's evidence, `g` go to where it is fixed, `i` which interface, `t` the name to look up and host to reach |
| Speed test | `r` run it (a form first says how much is sent, and to whom), `x` stop, `i` which interface, `p` hide this machine's public address |
| Path | `r` trace, `t` the host to reach, `i` which interface |
| Compare | `r` check every interface, Enter pick the selected one for the other tests |
| LAN test | `r` run iperf3 (a form first: to another machine, or wait here for one), `x` stop, `i` which interface |
| Live rates | none of its own: every interface, each second |
| TCP health | `r` read again |
| History | Enter a past run |
| Usage | `[` `]` a shorter or longer range (1 hour to 30 days), Enter details, `m` monitoring on or off, `P` metrics for Prometheus, `r` read again |
| Alerts | `a` add a rule, `e` change it, `x` remove it, Enter its state and history, `l` the alert log, `E` edit the rules file, `m` monitoring on or off, `P` metrics for Prometheus, `r` read again |
| Egress | Enter a program's ports and destinations, `a` an alert when it does something new, `m` monitoring on or off, `P` metrics for Prometheus, `r` read again |
| Capture | `s` capture (a form first) or stop, `o` open a pcap or pcapng file, `[` `]` packets, conversations, names, hosts and protocols, Enter details, `a` the packet with all its bytes, also those that can be a secret (Enter leaves those out and says so), `w` WHOIS, `c` clear, once it has stopped |

Storage:

| View | Keys |
|---|---|
| Mounts | Enter what uses the space (Disk usage), `M` mount it again in place (a network share reconnects) |
| Block devices | none of its own: Enter opens the selected device |
| Disk usage | Enter opens a directory, Backspace goes up (/proc, /sys and network shares mounted there are listed, not counted), each entry with its mode and owner (world-writable and setuid ones marked), `i` its details (mode, owner, ACL, SELinux context, capabilities, what to watch), `p` permissions (octal), `o` owner and group, `r` restore its SELinux context (restorecon; the rollback sets the old one), never through a symbolic link |
| fstab | `n` add an entry, `x` remove one, `e` edit the file, `m` mount or unmount |
| Volumes and swap | `P` a physical volume from an empty device, `g` a volume group from unused physical volumes, `a` add one to the selected group, `l` a logical volume (a size, or all the free space), `e` extend a logical volume, `x` remove the selected logical volume (not one in use; type its name: one-way), empty volume group or unused physical volume, `n` a new swap file |
| Disks | `t` new partition table (GPT or MBR), `n` new partition, `f` format, `m` mount, `M` mount it again in place, `u` unmount, `d` delete, `r` read again (destructive steps ask for the device name; the old partition table is saved, so a rollback restores it; formatting is one-way) |
| Disk health | Enter everything SMART says about the drive, `s` a short self-test, `L` a long one, `x` stop the test, `e` turn SMART on, `w` wake a sleeping drive and read it, `d` load drivetemp when it is what's missing, `r` read again |
| Automount | `n` a new automount directory, `a` a share in the selected one, `d` a direct mount, `x` remove the selected share or mount point, `e` edit its file, `s` start autofs, now and at boot |
| RAID | `c` check the selected array, `p` repair, `s` stop that, `x` take the selected member out, `a` add a disk, `w` record the arrays in mdadm.conf, `m` start the monitor, `S` check on a schedule, `e` edit mdadm.conf, `i` or Enter details |
| Btrfs | `c` scrub, `s` stop the scrub, `b` balance, `n` a new snapshot, `x` delete the selected snapshot, `z` reset the error counters, `i` or Enter details |
| Backups | `r` run the job now, `t` its timer on or off, `l` its log, `e` edit its file, `i` or Enter details |
| Network disks | `n` connect an NBD export, `s` log in to an iSCSI target, `c` connect or log in now, `d` disconnect or log out for now, `x` disconnect or log out and forget it, `b` at boot or not |
| Shares | `n` export a directory over NFS, `s` share one with Samba, `m` mount another machine's share, `M` reconnect one, `p` set a Samba password, `x` remove what the panel made, `e` edit the file behind the row, Enter details |

### Everywhere

| Keys | Action |
|---|---|
| `1`-`9`, `0`, `-`, `=`, `+`, `*`, `!`, `@`, `,`, or a click on the section | jump to a section (`+` is Tuning, `*` Containers, `!` Troubleshoot, `@` Investigate, `,` Settings) |
| `Tab`, `Shift-Tab` | next, previous section |
| arrows, `j`/`k`, PgUp, PgDn, Home, End, mouse wheel | move |
| `←` | the keyboard to the sidebar, where it starts: `↑` `↓` change the section, opening each (the current one's sub-sections show under it, nested ones a step further in: click one, or `v` in the section); `→` or Enter go into the section, and any other key acts in the section (in an app's section, `←` `→` step through its tabs on top first) |
| a click on a sub-section in the sidebar, or `v` | open it / the next one |
| a click or drag on a scrollbar | move there |
| `/`, or a click on the filter box | type in the filter box; Enter keeps the filter, Esc clears it. Each word must start a word in some column (`active` shows active units, not inactive ones), every word must match, and a word that starts no word anywhere matches inside words |
| `<`, `>`, or a click on a column header | sort by the previous, next column (again on the same header: the other way round) |
| Enter, or a double click on a row | open it: its details in a popup with a button for each of its actions (Edit among them); a single click selects it, and the key bar along the bottom names it (▸ NAME) and lists its name and a button per action |
| in the file editor | arrows, Home/End, PgUp/PgDn, Ctrl-Home/End, typing, Enter (keeps the indentation), Backspace, Delete, Tab, a click to place the cursor; Shift with the arrows, or a drag, selects; Ctrl-A selects all, Ctrl-C copies, Ctrl-X cuts, Ctrl-V pastes, Ctrl-Z undoes; Ctrl-S or F3 saves to a checked, reversible preview; F2 opens `$EDITOR`; Esc closes (twice with unsaved changes) |
| a click on a toolbar toggle or a hint-bar key | as its key |
| `R`, F5 | read the page again |
| `y` | copy the selected row, the table, the page or the screen to the clipboard or a file, or hand the mouse to the terminal |
| `?` | the keys of this section |
| `A`, or a click on the mark at the top left | Settings › About: version, copyright, website, contact, GitHub, and where the panel keeps its settings, changes, reports and profiles |
| a click on a header meter | the live meters on the header's bottom row, once a second: CPU, memory, swap, the one-minute load against the CPUs, disk and network bytes per second, the hottest sensor. CPU, memory and swap open Processes; load, Troubleshoot › Right now (USE); disk, Processes › Disk I/O; network, Network › Traffic; temperature, the Dashboard |
| `T` | next colour theme: Night, Day, High contrast, Amber, Forest, Ocean, Rose, Slate, Neon, Starship, Dusk, Fjord, Ember, Mocha, Lagoon, Phosphor, Graphite, Solar, Paper, Sakura, Colour-safe, Colour-safe light, Midnight, High contrast light, Desert, Arctic, Copper, Royal, Aurora, Terminal (and turns Auto off); in Settings a drop-down list; kept in `$XDG_CONFIG_HOME/ctrlpanel/config` (`CTRLPANEL_THEME` overrides it) |
| a click in the status line | on a file the message names (a report just saved, a settings file): opens it in a popup, a Markdown file formatted (headings, tables, lists, code; `e` opens the text in the editor); anywhere else: copies the message (to the terminal's clipboard with OSC 52) |
| `W`, or a click on Columns in the toolbar | table columns at full width: each as wide as its longest value, fixed and last columns too, nothing cut short; `→` brings in the columns past the right edge (it jumps straight to a column wider than the rest of the screen). `W` again fits them to the screen. Saved as `wide_columns=on` in the settings file |
| `,` (or click Settings in the sidebar) | the Settings section. Settings tab: each setting and its value; Enter changes it: animations and wide columns flip at once; the colour theme, the symbols, the section to open at, opening on SSH logins, and exporting or loading a system profile open a form; the recommended tools open their install preview; the settings file opens. Report tab: write the full report or one section, or open one written before (newest first). About tab. Saved in `$XDG_CONFIG_HOME/ctrlpanel/config` (else `~/.config/ctrlpanel/config`; as root, root's own home's, never a home kept from the user by sudo or su), as `theme=` (a theme, or `auto`), `motion=on\|off`, `start=`, `day_theme=`, `night_theme=`, `day_start=HH:MM`, `night_start=HH:MM`, `wide_columns=on\|off` and `symbols=auto\|unicode\|console\|ascii` lines |
| a click on a key in the key bar | as the key (every action of the section is there; the toolbar above a table holds only the filter, the toggles and the sort). The bar takes two rows, three where the terminal has 30 rows or more; where the keys still don't fit (an 80x24 terminal), it ends with ? more keys, and ? lists every key of the section |
| F12, or a click on F12 terminal in the key bar | the terminal panel: a shell (`$SHELL`, else `/bin/sh`) in the lower part of the window, as the user the panel runs as; F12 again hides it and the shell keeps running; while it has focus every key goes to the shell; Ctrl-] gives the keys back to the panel and a click on the terminal takes them again; Shift-PgUp and Shift-PgDn (or the mouse wheel) scroll its history; Enter starts a new shell after `exit`. Commands typed there run outside the change engine (no preview, no roll back); opening it is logged to the journal (`ctrlpanel` tag); off in `--dry-run` |
| `q`, Ctrl-C | quit (not while a change is being applied or waits to be kept); while you type in a form, a question, the filter box or the editor, Ctrl-C copies the text instead |
| Ctrl-W | close every open box at once (not while a change is being applied or waits to be kept, nor with unsaved text in the editor) |
| any other Ctrl or Alt with a letter | nothing, but for Ctrl-U in a form and the editor's keys, so a habitual Ctrl-D, Ctrl-Y or Ctrl-S can't act as `d`, `y`, `s` |

### Dialogs

| Dialog | Keys |
|---|---|
| Preview of a change | Enter or `y` (or the Apply button) apply, Esc, `n` or `q` (or Cancel) cancel, arrows, PgUp, PgDn, Home, End, the wheel and the scrollbar scroll |
| Roll back | Enter or `y` (or the Roll back button) roll back, Esc, `n` or `q` cancel, scrolled as a preview |
| Form (interface settings, new user, fstab entry, firewall rule) | Tab, Shift-Tab, ↑ ↓ (or a click) move between fields; options (◉ ○) and checkboxes change with ← →, space or a click; fields that don't apply are hidden and sent empty; one longer than the screen follows the field being edited, and PgUp, PgDn, the wheel and the scrollbar scroll it; Ctrl-U clears a text field; Enter (or Preview) previews the change; F2 (or Edit file, where a file is behind the form) opens the file instead; Esc cancels; a value that doesn't check out keeps the form open with the reason |
| Keep this change? (firewall, SSH server, networking) | `k` or `y` keep, `r`, `n` or Esc roll back now; after 180 seconds a timer rolls it back |
| Details, help | Esc, Enter or `q` close; so does a click beside them. Tab and Shift-Tab pick a file or a reference the text names, and Enter opens it on top; Esc or Backspace then goes back one box, `q` closes them all; `e` edits the file shown |
| A reference | `r` or Enter reads the page here, as text (with curl or wget), `o` opens it in the browser (in a desktop session on this machine), `y` copies the address, Esc closes |
| Root needed | Enter or `y` restarts the panel as root with sudo or doas, Esc or `n` stays read-only |
| About | Enter, Esc, space, `q` or `A` close |

## Words that pick connections

`ctrlpanel net connections filter WORDS...`, and `/` on Network › Connections. Every word must hold. A
word with a colon looks at one thing, any other at the program with its path and script, the unit, the
container, the state, the protocol, the site, the place, the PID and both addresses and ports (not at the
direction, the user or the rates: that is `is:` and `user:`).

| Word | Holds when |
|---|---|
| `process:curl` | the program's name, its path or its script has this in it |
| `pid:4121` | that process; also a list or a range: `pid:812,900`, `pid:4000-5000` |
| `unit:ssh.service` | its systemd unit |
| `user:www-data`, `user:33` | whose socket it is: a name in /etc/passwd, or any number |
| `container:web` | the container: its name, the start of its ID (4 characters or more), its engine (`container:docker`); `container:*` any, also a network namespace of its own that no engine made (the column shows both; `container:namespace` only those) |
| `port:443`, `sport:22`, `dport:443` | the port of either end, of this end, of the other: whole numbers, lists and ranges (`port:80,443,8000-8100`) |
| `host:10.0.0.0/8`, `src:10.0.0.5`, `dst:2001:db8::/32` | the address of either end, of this end, of the other: an address, a network, or the start of an address (`host:10.0.`, `host:2001:db8:0`); names aren't looked up. `not host:` drops what has it at either end, this machine's own address too: for the other end write `not dst:` |
| `state:closed`, `state:new,failed` | new (asked for, no answer yet), open, idle (UDP without a packet for half a minute, while packets are read; after a minute it counts as closed, also when its socket is still open), ending (one side is done), closed or failed (never opened); or the kernel's word, `state:close-wait`. Of a refused one the kernel often forgets the other end's port. TIME-WAIT isn't listed: both ends have closed, and only the kernel still remembers it |
| `proto:udp`, `proto:tcp` | UDP or TCP; also the words of `app:` |
| `app:tls`, `app:dns,quic` | (while [packets are read](#looking-closer)) its bytes were recognised as this [protocol](#protocols), one of several, or one that begins like that. What only its port says doesn't count: `port:443 not app:tls` finds what goes there and isn't TLS |
| `name:example.com`, `sni:`, `domain:` | (the same) the site it asked for, or the name a DNS connection asks for; `name:.example.com` is that domain and all in it |
| `iface:eth0`, `vlan:12` | (the same) the interface it was seen on, and its VLAN: of one in another (802.1ad) the outer one, as on the cable |
| `is:out`, `is:in`, `is:local`, `is:ipv6` | this machine started it; it came in; both ends are this machine; IPv6. The kernel's counters say who started a TCP connection (Linux 4.19 and later), so listening on the port it connects from hides no program; where this machine refused some of what one sent, its counters say nothing, and `-` stands there; before that, for UDP and for one that was reset or over between two looks, it is told by what listens and by the ports, or not at all. `not is:in` also keeps those whose direction nobody can tell |
| `where:DE`, `where:US,DE`, `where:hetzner` | two letters: the country, or one of several; more: part of what the GeoIP databases say of the other end (`net geoip update` gets them; without them only what needs none is known: `where:private`, loopback, link-local and the like) |
| `not WORD`, `!WORD`, `-WORD` | the word doesn't hold (on the command line `-WORD` goes after `--`) |

Values fit when they are in there somewhere, in either case; `=curl` is the whole value, `*` and `?`
are as in a shell (`process:=sshd`, `dst:*.77`). Quotes keep blanks together and make everything
inside plain text: `"a b"`, `"port:443"` (on the command line inside another pair: `'"a b"'`).

There is no `and`, `or` or `( )` as in `net capture`: every word must hold, and where one of several
will do, a list says so (ports, PIDs, states, protocols, countries).

What isn't known (a program that was gone, a direction nobody can tell) fits no word, so it stays with
every `not`. The last line counts what was left out for that reason alone: `3 more whose program, user,
port or direction isn't known: leave that word out to see them` (and that protocols, names and interfaces
aren't known, when `app:` and its like ask for them and no packets are read). Without root the programs of other
users aren't in that number: the last line says that they aren't named. What leaves a 10.x network on an odd
port is therefore `not is:in not dst:10.0.0.0/8 not dport:80,443`.

## Words of the list and the watch

| It says | That is |
|---|---|
| `nginx (listener)` | no look saw which process had the connection: the program that listens on its port |
| `- (user 33)`, `no process (user 33)` | whose it is; its program can't be looked into, or no process has it open (one that a program has left to an io_uring alone is found since Linux 6.14, unless it closed that one's descriptor too) |
| `python3 -c`, `perl -e`, `php -r`, `python3 -m NAME` | the program was given as text (which is never shown), or is a module; no script: it came from standard input |
| `web (user 1000)` as a container or a unit | an ordinary user made it, and gave it that name |
| `3f2a91c04b7e (in 91c04b7e3f2a)` as a container | a container in a container |
| `a container on the card` as a container | (with `packets`) one of several that have a part of this network card, or are on one bridge, sent it in this machine's name, or another container's: [which, nothing tells](#looking-closer). It can be a virtual machine too |
| `over between two looks` | it opened and closed within a second or so, and only the kernel's message tells of it |
| `reset by its program, bytes not known` | the program closed it with SO_LINGER 0: the kernel clears the counters first |
| `received 1 B` of an empty one | once the other end is done, its FIN counts as a byte |
| `messages were lost` | more closed at once than there was room for: some lines are missing |
| `2 of them without a count` | in the sum: closed ones whose bytes nobody knows |
| `TLS www.example.com`, `DNS nope.example` | (with `packets`) the protocol, and the site the client asked for or the name a DNS connection asks for |
| `QUIC?` | only its port is QUIC's: nothing in its packets says that it is |
| `Redis, login in the clear` | a password went over it unencrypted; the panel's PROTO has a `!` then. `filter '"in the clear"'` picks such connections |
| `"sh"` | (with `hook`) the kernel noted the process, but that had ended before it could be looked into: its name is only what it called itself; `"tokio-runtime-w" (thread)`: what one of its threads did |
| `silent` | (with `packets`) UDP whose socket isn't connected, so only its packets tell of it: none came for a minute, or none are read any more. Its socket can still be open |
| `received at least 1.2 KiB` of UDP | counted from its packets: it was there before they were read, or the kernel dropped some |
| `Tried here without an answer: 203.0.113.77 (4211 ports)` | in the sum: who asked for connections that nothing here took. They are no connections, so no line tells of them |

`seconds N` goes up to 86400 (a day); 0 is until Ctrl-C.

## Looking closer

`s` on Network › Connections, and `packets` and `hook` of `net connections watch`. Never by itself, and only as
root. In the panel it ends with the list, two minutes after nobody looks at that any more, and doesn't begin again
by itself; the title says when it ended.

| | Reading packets (`packets`) | Asking the kernel who (`hook`) |
|---|---|---|
| Brings | the protocol, the site (TLS and QUIC server names, HTTP's Host, DNS), the bytes of UDP, UDP that is sent without connecting its socket, who tried ports here | the program of a connection that was over before anybody could look; the one that connects, also where another had made the socket |
| How | a packet socket (packet(7)). A process without any rights reads it: another user, no capabilities, no file or socket it could open, nothing it could send. The kernel leaves out TCP's large packets, whose bytes it counts itself | an eBPF program of 24 instructions (bpf(2)), loaded for new sockets and for connect(2) over IPv4 and IPv6. It notes process, user, control group, time and name, and can only say yes |
| Costs | one processor at most, at a low priority; a busy DNS or voice server feels it. Packets that come faster are dropped, and counted | about half a microsecond for each new socket, 2 MB of memory; Linux 5.8, or RHEL 8.10 |
| Leaves behind | nothing; the system log has start and end (identifier ctrlpanel-capture) | nothing; the system log has start and end. Where only cgroup v1 is mounted (RHEL 8): a line `0::/` in every /proc/PID/cgroup until a restart |
| Audit log, with this panel's rules | cp_c2_sockfilter | cp_rootkit_bpf, cpb_rootkit_bpf, and the kernel's own records with the program's number; with cgroup v1 alone also cpb_escape_ns and cpb_escape_mount |

A detection agent may report either. No packet, address or name is kept or sent anywhere, and no name is looked up:
they come from the traffic itself. A client says the site's name at the start, so a connection that was open before
packets were read stays without one. Packets are read where the panel runs: what a container sends over its own
loopback, or to another one without passing this machine's interfaces, is in the list without protocol and name.
What a site is called is what the client asked for, which it can choose; with an
Encrypted ClientHello it may be a front. Where the name comes from DNS, any program here can have asked for it, and
asked a server of its own; what a container was told names that container's connections alone.

Root in a container can give itself any address, and write any sender into its packets. So which container a
connection belongs to is told by the interface its packets come and go by (the container's veth pair, or its part of a
network card), and where there are none of its own (a published port) by this machine's routes, never by what is
said inside. What it sends over its veth pair in this machine's name, or with an address that nobody in its network has,
is a line of its own; what it sends in another container's name is nobody's.

A container with its own part of a network card (macvlan) sends by that card itself, as does a virtual machine with one
(macvtap), and so does one on a bridge that the card is plugged into. There the link address tells: this machine has those
of the card, its VLANs, its bond and its bridge, and of macvlans of its own (keepalived makes one). What goes out with
another one wasn't sent here, whatever its packets say: it has a line of its own, also beside one of this machine's with
the same addresses and ports. Where one container has a part of that card the line is that one's; of several nothing tells
which it was, so it says `a container on the card` and names no program. Not told apart, so that a line can still name the
program here that has that port:

- a container with an ipvlan, a macvlan in passthru mode, or a VLAN of the card that was moved into it: all of them have
  the card's own link address
- one that writes whole frames with this machine's link address, or on a bridge gives itself that address. The first takes
  CAP_NET_RAW, which Docker gives unless told otherwise (`--cap-drop NET_RAW`), the second CAP_NET_ADMIN
- one whose part of the card never had an address since the reading began: it isn't known to have one
- what passes an Open vSwitch, which can write other link addresses into it
- what has the same addresses and ports as a connection that this machine has by another interface: it can be that, passed on by
  a router, so it has no line and counts nowhere

And the other way round where a single interface is read (`packets eth0`): what this machine sends by way of a container or a
virtual machine that is its router, and translates nothing, comes by the card in that one's frames and is taken for that one's.
And what a container on a bridge sends, in this machine's name, to somebody who asked a port here that didn't answer looks like
the answer of a published port. Reading every interface tells them apart.

### Protocols

Recognised by their bytes, on any port unless the protocol itself says too little (FTP elsewhere than on port 21, say):
DNS, mDNS, LLMNR, TLS, HTTP, SSH, DHCP, NTP, QUIC, MySQL, PostgreSQL, Redis, MQTT, FTP, WireGuard, OpenVPN,
SNMP, STUN, BitTorrent, SSDP and NetBIOS.
Where only the port fits there is a question mark. Of what they carry nothing is shown that can be a secret: no
password, key, query, topic, community, path or user name; that a login goes unencrypted is said. Not seen are Google's
own QUIC, OpenVPN with a static key, and tunnels (OpenVPN, WireGuard) that ran already when the reading began.

## What a list of connections may lack

`net connections` says it in its last line, `watch` as it starts and in its sum, `--json` as `missing`,
and the panel in the page's title and boxes. Three things none of them says, as they are always so. A
network namespace that only a single thread is in, or that no process is in and `ip netns` doesn't
list, isn't found. TCP is what the kernel's own sockets have: what a program makes up by itself with a raw or packet socket
(a TCP of its own, a port scanner) has no line, here or in a container, whoever's name it bears; `net capture` shows it. And
UDP is listed only where a program connected its socket. What is sent without that (sendto(2): many DNS and
QUIC servers, a tunnel through DNS) has no other end the kernel could name. Network › Listening shows
such a socket with its program (also one that only a thread with files of its own has, or an io_uring since Linux 6.14, as long
as that has a descriptor),
[reading packets](#looking-closer) (or `net capture`) where it sends. Two looks are a second apart, and further
(30 seconds at most) where reading takes more than a thirtieth of a processor's time.

| It says | Because, and what helps |
|---|---|
| the programs of other users, and connections inside containers | without root neither may be looked into |
| the program of N connections: gone before it could be looked up | they were over before the next look, a second later; the kernel told of them as they closed. [`hook`](#looking-closer), or `s` in the panel, has the kernel note their program. auditd can name them too: the rule for connect(2) of every program stands commented out in the broad set of Security › Controls › auditd. It has the IPv4 ones that succeed at once; without `-F success=1` also those of programs that don't wait (EINPROGRESS) and refused ones, and the same with `a2=28` has IPv6 |
| the program of N connections: not found yet | the search took longer than the 8 seconds a list waits for it, as very many files are open here: the panel goes on searching, and names them later |
| the program of N connections: its process can't be looked into from here (that takes CAP_SYS_PTRACE) | root in a sandboxed service, or in a container with the host's processes, may list a process's open files, but not see what they are (proc_pid_fd(5)) |
| the program of N connections: its process can't be looked into from here, not even with CAP_SYS_PTRACE | something else forbids it: AppArmor or SELinux, mostly (Docker's own AppArmor profile does: `--security-opt apparmor=unconfined`). Or ctrlpanel is root only in a user namespace (`unshare -U`, rootless Podman with the host's processes): the machine's own root sees it |
| the program of N connections: its process may be outside this PID namespace (container) | ctrlpanel runs in a container. With the host's network it lists the host's connections, but sees their processes only with `--pid host` |
| the program of N connections: its process can't be looked into from here (that takes CAP_SYS_PTRACE), or is outside this PID namespace (container) | in a container with a network of its own it is mostly a program that runs there as another user: root names it with that right (`docker exec --privileged`), and that user can without (`docker exec -u`) |
| the program of N connections: its process can't be looked into from here, not even with CAP_SYS_PTRACE, or is outside this PID namespace (container) | the same, where AppArmor or SELinux forbids it too |
| N processes may not be looked into: connections of other network namespaces may be missing | the same right is needed to see which namespace a process is in |
| the connections of N network namespaces (containers) that couldn't be read | entering one takes CAP_SYS_ADMIN (setns(2)), and reading it netlink; 64 are read at once, those that ordinary users made last. An empty one that only `ip netns` keeps is looked into every ten seconds |
| what opens and closes between two looks in N network namespaces (containers) | the kernel reports closed sockets only from namespaces that have a number here (netlink(7); `ip netns list-id` shows them), and only to a program with CAP_NET_BROADCAST. Those of rootless containers, of `--network none` and of a service's PrivateNetwork= have no number |
| what opens and closes between two looks | the reason stands beside it: a kernel before 4.2, where these messages came in (RHEL and CentOS 7 have 3.10), or more than 5,000 closed sockets a second, too many to hear of each: for 30 seconds to 5 minutes the list then does without. A close shows at the next look, and a connection shorter than that isn't seen |
| connections soon over: the kernel dropped messages | more closed at once than there was room for |
| bytes, rates, round trips and connections soon over | the kernel can't be asked over netlink: a sandbox forbids it, or its inet_diag module isn't there. The list then comes from /proc/net |
| the rates | (a list only) no second look came in time: ask again |
| UDP inside containers | this kernel's udp_diag module isn't there |
| the names of containers | their engine hasn't answered yet: until then the start of the ID stands there, and `container:` finds that |
| protocols, names and the bytes of UDP | they were asked for, but no packets are read: the reason stands beside it. The rest of the list goes on without; ask again once the reason is gone |
| the programs of connections soon over | they were asked for, but the kernel doesn't note who makes a socket: the reason stands beside it. Mostly it is older than Linux 5.8 (RHEL: 8.10), or this runs in a container or a sandbox |
| the programs of some connections soon over | the kernel keeps the makers of at least the last 16,384 sockets, and more were opened at once than that: any user can do so, to stay unnamed. Those that connect are kept longest |
| which addresses are translated, so a connection to a container's published port can be told of twice | the kernel's connection tracking can't be asked: the reason stands beside it. Mostly its module nf_conntrack_netlink isn't loaded, and looking loads nothing: `modprobe nf_conntrack_netlink` does |
| some names, protocols and bytes of UDP: the kernel dropped N packets before they were read | more came than one process can read: the bytes of UDP are "at least" then. Fewer come with one interface (`packets eth0`) |
| N connections seen in packets, for which there was no room | the list holds 20,000, and of UDP that only packets show 5,000 that went out and 5,000 that came in: a flood, a scan, or a busy DNS server brought more. Those that were silent the longest go first, as closed |
| N open connections more than the 20000 kept | the list holds no more: half of the places are for those that went out, a quarter each for those that came in and those within this machine, and what one kind leaves goes to the others |
| places | there is no GeoIP database here, or none of countries or of networks: `net geoip update` |
| what changed after a certain time | (in the sum of a watch) no last look came in time, or whoever reads the output stopped reading |

To see a host from inside a container, it needs the host's network and processes, and the right to look
into them:

```bash
docker run --rm --network host --pid host --cap-add SYS_PTRACE \
  -v "$(command -v ctrlpanel)":/ctrlpanel:ro debian /ctrlpanel net connections
```

Where AppArmor is on (Debian, Ubuntu) add `--security-opt apparmor=unconfined`: Docker's own profile
lets a container look only into its own processes. The connections inside other containers take
`--cap-add SYS_ADMIN` as well, and those that open and close there between two looks
`--cap-add NET_BROADCAST`. Run on the host, `sudo ctrlpanel net connections` needs none of this.

## JSON of net connections

`net connections --json` prints one object: `at` (when the list was made), `status` and `connections`. These
names stay. What isn't known is null, never 0; times are UTC with milliseconds.

| In `status` | Holds |
|---|---|
| `root` | whether it ran as root |
| `open`, `closed` | connections there, and closed ones still known, before any filter |
| `local_left_out` | those between this machine's own programs that pass the filter and were left out (`all` lists them) |
| `over_the_limit` | open connections beyond the 20,000 kept |
| `namespaces`, `namespaces_missed` | other network namespaces read, and those that couldn't be |
| `no_netlink` | why the kernel couldn't be asked over netlink (then there are no bytes, rates and round trips); null when it could |
| `no_close_messages` | why the kernel's messages about closed sockets can't be read; null when they can |
| `messages_lost_at` | when the kernel last dropped such messages |
| `missing` | as sentences: [what may be missing](#what-a-list-of-connections-may-lack), and why |

| In each of `connections` | Holds |
|---|---|
| `protocol` | tcp or udp |
| `direction` | out (this machine started it), in; null when nobody can tell (`is:` above says how it is known) |
| `local`, `remote` | this end and the other: `ip` and `port`; null where a program reset the connection, or waited for one that was refused, and the kernel had forgotten them |
| `local_only` | both ends are this machine |
| `where` | the other end's country and network, from the GeoIP databases here |
| `community_id` | the [Community ID](https://github.com/corelight/community-id-spec), the same in Zeek, Suricata and Wireshark |
| `state`, `kernel_state` | new, open, ending, closed or failed; and the kernel's own word |
| `opened`, `closed` | when a look first saw it, and when it closed; `opened` is null where its start wasn't seen: it was there before, closed just as the watch began, or was in a namespace that couldn't be read, or beyond the 20,000 kept |
| `seconds` | how long it has lasted since |
| `end` | how the end is known: told (by the kernel, with the final bytes), reset (by its program: the bytes are those of the last look), missed (gone at the next look: the same), silent (UDP whose socket isn't connected, so only packets tell of it: none came for a minute, or none are read any more; the socket can still be open) |
| `bytes_in`, `bytes_out` | payload received and sent, as TCP counts it: once the other end is done, one too many received (its FIN); null for UDP, which the kernel doesn't count |
| `bytes_in_per_second`, `bytes_out_per_second` | between the last two looks |
| `rtt_ms`, `segments_resent` | the round trip as TCP measures it, and segments sent again |
| `process` | `pid`, `name`, `executable`, `deleted` (its file was removed or replaced since it started), `script` (what an interpreter runs; `-c`, `-e`, `-r` for a program given as text, `-m NAME` for a module), `unit`, `uid`, and `known_by`: holder (it has the socket open), listener (no look saw which process has it: the program listening on that port), gone (over before it could be looked up), needs-root (another user's, or no process of this user that can be looked into has it: root may see which one does), not-yet, no-process (every process was looked into and none has it open: the kernel holds it itself, as for NFS, and then `uid` is 0; or it is on its way between two programs (SCM_RIGHTS in unix(7)), or its process is hidden), unseen (no process that can be looked into from here has it, and not every one can: `missing` has the reason) |
| `container` | `engine`, `id` and `name`; null where no engine made one |
| `network_namespace` | `inode`, as in /proc/PID/ns/net, and `name` for one that is neither this machine's own nor a container's (`ip netns`, or a program in it). Of one that isn't read only the kernel's message about a closed connection tells: `inode` is then null and `name` its number here, `nsid 1` (`ip netns list-id`). Null is it too with the `name` `a container on the card`: [one of several](#looking-closer) |

`net connections watch --json` prints one object a line, as it happens, with the names of the
[Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) 9.6; what isn't known is left out.
A line comes up to a second after what it tells, three while the program or its container's name is
looked up. The sum at the end and what may be missing go to standard error.

| Field | Holds |
|---|---|
| `@timestamp`, `ecs.version`, `host.name` | when it happened; 9.6.0; this machine's name |
| `event.action` | connection-open (there already when the watch began), connection-opened, connection-closed, events-lost (the kernel dropped messages, or this reader was too slow) |
| `event.kind`, `event.category`, `event.type`, `event.module`, `event.dataset` | event; network; connection with info, start or end (events-lost: info alone); ctrlpanel; ctrlpanel.connections |
| `event.start`, `event.end`, `event.duration` | first seen, closed, and the nanoseconds between: up to a look (a second or so) less than it was, and left out for one that was over before a look saw it. With `packets` its first packet counts, not the look |
| `event.outcome` | failure for one that never opened |
| `message` | (events-lost only) what may be missing |
| `network.transport`, `network.type`, `network.direction`, `network.community_id` | tcp or udp; ipv4 or ipv6; egress, ingress or unknown; the Community ID |
| `source`, `destination` | `ip`, `port` and, once closed, `bytes` sent from there. The source started the connection (this machine, where the direction is unknown). With `packets`: `domain`, the name whose address this end was, as looked up here before; and of UDP, once closed, `packets` sent from there |
| `network.protocol` | (with `packets`) the protocol its bytes showed, one of [these words](#protocols); what only its port says is in `ctrlpanel.protocol.by_port` |
| `tls.client.server_name`, `url.domain`, `dns.question.name` | (with `packets`) the site a TLS or QUIC client asked for; the Host of an HTTP request; the name a DNS connection asked for |
| `network.vlan.id`, `observer.ingress.interface.name` | (with `packets`) the VLAN (of one in another the outer one) and the interface it was seen on |
| `destination.geo.country_iso_code`, `destination.as.number`, `destination.as.organization.name` | where the other end is, from the GeoIP databases here (`source.` for a connection that came in); without a database there are none |
| `process.pid`, `process.name`, `process.executable`, `user.id`, `user.name`, `container.id`, `container.name`, `container.runtime` | the program, its user and its container. `user.name` is the name in this machine's /etc/passwd, so not for a program in a container, where the number can be another user's |
| `ctrlpanel.connection` | `id` (the same in every line about this connection), `state`, `kernel_state`, `end`, `local_only`, `rtt_ms`, `segments_resent`, and until it closes `bytes_in_so_far`, `bytes_out_so_far`; `bytes_at_least` (true) where more UDP can have gone over it than was counted |
| `ctrlpanel.protocol` | (with `packets`) `note`, more about the protocol, such as "offers TLS 1.3, h2" or "login in the clear"; `by_port`, the protocol its port is used for, when nothing in its packets said that it is |
| `ctrlpanel.process`, `ctrlpanel.network_namespace` | `known_by`, `script`, `deleted`, `unit`; `inode`, `name` (as above). With `hook`, `known_by` can be maker: the kernel noted the process as it made the socket. Without `process.executable` that had ended before it could be looked into, and `process.name` is only what it called itself |

## Environment

| Variable | Effect |
|---|---|
| `TERM` | `dumb` stops the panel from starting (the commands still work) |
| `CTRLPANEL_THEME` | the panel's colour theme: Night, Day, High contrast, Amber, Forest, Ocean, Rose, Slate, Neon, Starship, Dusk, Fjord, Ember, Mocha, Lagoon, Phosphor, Graphite, Solar, Paper, Sakura, Colour-safe, Colour-safe light, Midnight, High contrast light, Desert, Arctic, Copper, Royal, Aurora or Terminal (any case); otherwise the one saved in Settings (or with `T`) |
| `CTRLPANEL_MOTION` | `off` (or 0, no, false) stops the small animations: the tab underline's slide, the easing gauges, the flash of a new status message, the backdrop fading in behind a dialog (it is dimmed at once instead) |
| `CTRLPANEL_SYMBOLS` | the symbols the panel draws: `unicode`, `console` (what the Linux text console's fonts hold: square corners, whole-cell bars, `>` `v` for the triangles) or `ascii`; otherwise the Symbols setting, else `auto`: `console` for `TERM=linux`, `ascii` for a locale that isn't UTF-8 (`LC_ALL`, else `LC_CTYPE`, else `LANG`) or a VT100-class `TERM`, Unicode otherwise |
| `CTRLPANEL_LINKS` | `off` (or 0, no, false) stops the panel from marking the addresses of documentation as terminal hyperlinks; the Linux console and a VT100 or VT220 never get them |
| `NO_COLOR` | no color in command output. `sudo` drops it unless `env_keep` lists it |
| `SUDO_USER` | recorded as the actor of a change (`name (via sudo)`); without it the actor is the uid |
| `SUDO_EDITOR`, `VISUAL`, `EDITOR` | the external editor (F2 in the panel's editor, and the command line's `edit` commands), the first one set (split on spaces, no quoting); else `editor`, `nano`, `vim` or `vi` |
| `SUDO_UID`, `SUDO_GID` | the editor runs as this user on a private copy, like `sudoedit`; without them (a root login) it runs as root |
| `TMPDIR` | where the private copy is made (default /tmp), and where netplan changes are staged |
| `SSH_CONNECTION` | which interface carries the session, so a change to it says so in the preview |
| `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `HOME` | where a user's own settings (`ctrlpanel/config`) and kept WHOIS answers go; as root, root's own home and `/var/lib/ctrlpanel-net` |
| `PATH` | where the tools are found; the sbin directories are searched too. As root it is not used: ctrlpanel sets its own (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`) and drops the variables that make programs load code from elsewhere (`LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV` and the like) |
| `container` | read, with /run/systemd/container and PID 1's environment, to tell a container where systemd-detect-virt is missing |

The commands ctrlpanel runs get `LC_ALL=C.UTF-8`, `SYSTEMD_COLORS=0`, `PAGER=cat` and
`NO_COLOR` so their output parses the same everywhere.

## Files and the audit trail

| Path | What |
|---|---|
| `/var/lib/ctrlpanel/` | state, mode 0700, root only |
| `/var/lib/ctrlpanel/changes/ID/manifest.json` | the undo manifest of one change, saved before each step |
| `/var/lib/ctrlpanel/changes/ID/N.orig` | the original of each file the change replaced (can hold secrets) |
| `/var/lib/ctrlpanel/changes/ID/N.after` | the file as the change left it, so that a rollback can tell later edits from this change's; not of private keys and passwords |
| `/var/lib/ctrlpanel/changes/ID/N.later` | a file with later edits, or with what may be some, as it was when a rollback replaced or removed it |
| `/var/lib/ctrlpanel/changes.log` | one JSON line per applied, kept, failed or rolled back change |
| `/var/lib/ctrlpanel/lock` | held while a change is applied or rolled back; a second ctrlpanel waits 15 seconds, then refuses |
| `ctrlpanel-fw-revert-*`, `ctrlpanel-startup-revert-*`, `ctrlpanel-keep-*` | transient systemd timers that undo a firewall change, a stopped SSH server or network service, or a change to an interface, to NAT or to sshd's or PAM's configuration, unless it is kept |
| `/var/lib/ctrlpanel-net/` | the network monitor's samples (a file per day), its alert log and egress profile; `geoip/` the GeoIP databases `net geoip update` downloads; `rdap/` WHOIS answers kept for a while; `captures/` what the Capture tab saves (0700) |
| `/etc/ctrlpanel/net-alerts.conf` | the network monitor's alert rules and settings (days kept, the textfile directory) |
| `/etc/systemd/system/ctrlpanel-netmon.timer`, `.service` | `net monitor on`: one sample a minute (`/etc/cron.d/ctrlpanel-netmon` where there is no systemd) |
| `/etc/systemd/system/ctrlpanel-metrics.socket`, `ctrlpanel-metrics@.service` | `net monitor prometheus on`: a socket that answers each scrape |
| `/var/lib/ctrlpanel/reports/` | the reports the panel saved (without root in `~/ctrlpanel-reports`), mode 0600 |
| `/var/lib/ctrlpanel/evidence/` | the archives of `investigate collect` |
| `/etc/ctrlpanel/cifs/` | the credentials of the SMB shares mounted here, a file per mount, mode 0600 |
| `/etc/sysctl.d/99-zzz-ctrlpanel-custom.conf`, `/etc/tmpfiles.d/ctrlpanel-tuning.conf`, `/etc/udev/rules.d/60-ctrlpanel-block.rules` | the kernel and disk settings that Tuning and Kernel › sysctl keep after a reboot |
| `~/.config/ctrlpanel/config` | the panel's own settings (theme, animations, wide columns, symbols, the section to open at), written by Settings |
| `~/.config/ctrlpanel/netdiag-history.jsonl` | the results of the network tests (`net history`), the newest 500, mode 0600 |
| `/etc/ctrlpanel/autostart.conf` | `autostart on`: who gets the panel on an SSH login. The hooks that read it: `/etc/profile.d/zz-ctrlpanel-autostart.sh`, `/etc/fish/conf.d/zz-ctrlpanel-autostart.fish` and a marked block in `/etc/zsh/zprofile` on Debian and Ubuntu |
| `~/.config/ctrlpanel/no-autostart` | `autostart me off`: the panel doesn't open for this person |
| `/etc/ctrlpanel/profiles/`, `/etc/ctrlpanel/system-profiles/` | saved tuning and system profiles |

Removing ctrlpanel stops and disables the monitor's timer and the metrics socket, and deletes the
cron line. `install.sh --purge` and `apt purge` also delete their unit files, `/var/lib/ctrlpanel` and
`/var/lib/ctrlpanel-net`. What is in `/etc/ctrlpanel` stays, as do the login hooks, which do nothing
while ctrlpanel isn't installed (`ctrlpanel autostart off` removes them), and every setting a change
made elsewhere in the system.

Every applied, kept (confirmed), failed or rolled back change is also a journal entry with
`SYSLOG_IDENTIFIER=ctrlpanel`, facility authpriv (10), priority notice (5) or warning (4) for a
failure, and these fields:

| Field | Value |
|---|---|
| `CTRLPANEL_EVENT` | `applied`, `kept` (a guarded change confirmed in time), `failed` or `rolled_back` |
| `CTRLPANEL_CHANGE_ID` | the change id, as `history` and `rollback` use it |
| `CTRLPANEL_ACTOR` | who: `name (via sudo)` or `uid N` |
| `CTRLPANEL_JSON` | the whole event as one JSON object |

```bash
journalctl -t ctrlpanel                                   # readable
journalctl -t ctrlpanel CTRLPANEL_EVENT=failed -o json    # structured
```

Shipping these to a SIEM, and watching the state directory with auditd, is in
[DEPLOY.md](DEPLOY.md#audit-trail-and-siem).

## Exit status and signals

| Status | Meaning |
|---|---|
| 0 | done |
| 1 | refused, failed, cancelled, rolled back, a usage error, or a question the system can't answer |
| 2 | the command worked and found something: `audit` a failing check; `preload`, `scan` or `modules` an alert; `troubleshoot` or `apps stats` a critical finding; `smart` a failing drive; `net diagnose` a layer that fails; `shares` a risk, or a mounted share that doesn't answer; `controls aide check` a file added, removed or changed; `investigate` an alert among the commands, files or indicators found, or an archive that was changed |
| 3 | `investigate sweep`, `investigate files`: no alert, but not everything was looked at (a directory with more files than its share, files that can't be read, an account with more files than are listed): the last line says what |

While a change is applied or rolled back, a hang-up (SSH dropping) or SIGTERM lets it finish and
be recorded, then ends the program; Ctrl-C stops it before the next step and undoes what was
done. kill -9 or a power cut leaves it listed as interrupted, and rolling it back undoes the
finished steps. The panel ends with status 129 when its terminal is gone. Output into a pipe that
closes early ends with SIGPIPE (exit 141 in a shell), as with other tools.
