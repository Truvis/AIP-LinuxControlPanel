# End-to-end tests in a real systemd

These scripts run ctrlpanel inside containers booted with systemd-nspawn, so changes meet a real
systemd, sshd, journald, cron, atd, Docker, Podman, LXC and libvirt. Each test applies a change
with the CLI (or, in `tui_test.py`, with the keys of the full-screen panel), checks the effect
with the system's own tools, rolls it back, and checks the original state. Run them on a
disposable host or VM: the containers are isolated (private network namespace), but you are
booting full operating systems as root.

`ui_click_test.py` needs no container: it drives the panel with `--dry-run` in a pseudo-terminal
on any machine, clicks every toolbar toggle and key-bar key of every tab and presses the same
keys, and reports each action that shows no reaction. Run it with a section list to split it
across several terminals: `python3 tests/e2e/ui_click_test.py target/release/ctrlpanel 123`.
`status_links_ui.py` (no container either) writes a report from the header's Report button, opens it from the path in the status line (formatted: no `#`, tables drawn with │), and copies the message with a click (OSC 52), its path still a link afterwards: 10 checks.

`popup_test.py` (no container either) checks the popups: the same frame for each, the key bar
naming the selected row, a double click on a row in every section, a popup's action button, and the inline editor
(typing, Esc twice, Ctrl-S, F3, the Save button, a click placing the cursor).

| Container | Suites | Checks |
|---|---|---|
| Ubuntu 24.04, systemd 255 | `e2e.sh` (hardening), `e2e-fw.sh` (firewall), `e2e-startup.sh`, `e2e-hooks.sh`, `e2e-interrupt.py`, `e2e-preload.sh` (loader hijacks), `e2e-apps.sh` (apps, with nginx and haproxy installed), `e2e-manage.sh` (accounts, fstab, packages, firewall rules) | 97, 19, 119, 70, 28, 24, 31, 47 |
| Ubuntu 26.10, systemd 261 | `e2e-guests.sh` (after `setup-guests.sh`), `tui_test.py`, `e2e-startup.sh`, `e2e-interrupt.py` | 100, 83, 113, 28 |
| Ubuntu 24.04 + netplan.io, network-manager (`netnoble`) | `e2e-net.sh` (netplan → systemd-networkd, systemd-networkd, NetworkManager) | 47 |
| Ubuntu 24.04 + ifupdown (`ifnoble`) | `e2e-net.sh` (classic ifupdown, Proxmox VE's interfaces.new) | 14 |
| Debian 12; Ubuntu 22.04; Fedora 41; AlmaLinux 9.9; Arch (booted Docker containers with nginx, haproxy and the OpenSSH server) | `e2e-apps.sh` (discovery, checks, edits with nginx -t, sshd's guard) | 31; 31; 30; 30; 31 |
| Debian 12; Ubuntu 22.04 (booted Docker containers, python3-pyte) | `ui_click_test.py` (every section; the first run found the Dashboard's time sync popup freezing the panel for 15 to 25 s where systemd-timesyncd is stopped) | 653 each |
| Fedora 41; AlmaLinux 9.9 (booted Docker containers, pyte from pip) | `ui_click_test.py` (every section; on Fedora the sections it first missed re-run with the fix for the sidebar's app marks: 323 actions) | 662 (re-run: 323), 653 |
| AlmaLinux 9.9 (dnf 4); Fedora 41 (dnf5) (booted Docker containers, with their mirrors) | `e2e-rpm.sh` (search, previews, install and remove with rollbacks, versionlock, updates and advisories, the pending-security and automatic-updates fixes) | 20; 22 |
| Arch Linux, systemd 262 (a booted Docker container with its own cgroup2 hierarchy, below; the mirrors, archive.archlinux.org, security.archlinux.org) | `e2e-arch.sh` (Startup, hardening fixes, SSH logins for the umask and root-login fixes, the SSH checks without host keys, pacman installs, holds and updates with arch-audit; root logins turned off only once sudoers grants wheel), `ui_click_test.py` (every section) | 81, 653 |
| Debian 12, 13; Ubuntu 22.04, 24.04, 26.04; Fedora 41, 44; AlmaLinux 8, 9, 10; Rocky 8; CentOS Stream 9; Arch (containers, with the mirrors and the vendors' sites) | `e2e-repos.sh` (the repository catalog: the distribution's repositories on and off, read back by apt, dnf and pacman-conf, rollbacks byte for byte; every third-party repository offered on the release added with its pinned key, read by apt (its signed Release, then listed by apt-cache policy) or dnf (every section, and a package verified with `rpmkeys -K` against only that key), its key refreshed, removed, the removal and the addition rolled back, byte for byte; a shared key kept, MariaDB and MySQL refused together, a stale key rewritten by a refresh, the 8 releases' module streams) | 205, 212; 207, 207, 190; 86, 118; 215, 211, 200; 215; 176; 11 |
| Debian 12, 13; Ubuntu 22.04, 24.04, 26.04 (containers, with the vendors' sites) | `e2e-repos.sh` again, with the `upd-repo-keys` fix (2026-12-10): Docker's key put in trusted.gpg.d by hand and Tailscale's in the legacy /etc/apt/trusted.gpg, entries naming no key; the fix refusing before apt has a signed index, then moving each key to /etc/apt/keyrings with Signed-By, apt verifying with that keyring alone, the check passing, the rollback byte for byte. On apt 3 (Debian 13, Ubuntu 26.04), which no longer reads /etc/apt/trusted.gpg, the repository failed, the check failed, and the fix found the signer in the index apt refused and repaired it | 219, 226; 221, 221, 204 |
| Fedora 44 (rpm 6.0), 41 (rpm 4.20); AlmaLinux 8 (rpm 4.14), 9 (4.16), 10 (4.19); Rocky 8; CentOS Stream 9 (containers, with the mirrors and the vendors' sites) | `e2e-repos.sh` again, with the keys rpm trusts (2026-12-10): passing as shipped; Grafana's repository added through the catalog and its key imported as dnf does; removing it took the key out of rpm's trust, the rollback imported it again; its repository file deleted by hand, the check warned, the fix took the key out (`rpmkeys --delete` on rpm 6, `rpm -e` before) and its rollback imported it again; rpm's keys and the files as they were at the end | 127, 95; 224, 220, 209; 224; 185 |
| CentOS Stream 9, 10 (quay.io/centos/centos:stream9, stream10; containers, with the mirrors and the vendors' sites) | `e2e-repos.sh` (2026-12-12): CentOS Stream's own repositories (baseos, appstream, extras-common on; crb, highavailability, nfv, rt, resilientstorage turned on, read by dnf, rolled back byte for byte; EPEL with crb first and epel-release from extras-common; EPEL Next on 9 only), then every third-party entry offered there added with its pinned key, read by dnf, refreshed, removed and rolled back; ELRepo over https (the proxy here refuses plain http, which ELRepo's own file uses); removing EPEL takes its key out of rpm's trust, and rolling a removal back reinstalls the exact build removed, so rpm's trusted keys are the same after every cycle | 295 on Stream 9, 280 on Stream 10, none failed (CentOS's own alone: 21, 20) |
| CentOS 7 (quay.io/centos/centos:centos7), CentOS Stream 8 (stream8) | `e2e-centos-vault.sh` (the end-of-life releases: yum or dnf fails on the dead mirrors; the catalog's vault entry points every CentOS .repo file at vault.centos.org, checked with makecache, every vault path it wrote answering with repomd.xml, after which a package installs; turned off, and rolled back, the files are byte for byte as shipped) | 13 on CentOS 7 (8 vault paths), 13 on Stream 8 (9) |
| Debian 13 (container, python3-pyte) | `repos_ui.py` (Packages › Catalog: Kubernetes' stored key replaced by one that expired in 2020, shown in the row and in `i`, `K` previewing and applying the vendor's key, `t` removing the entry) | 9 |
| the Docker host, with curl and gpg | `repo_urls.py` (fed by `cargo test vendor_urls -- --ignored --nocapture`: every key, Release, repomd, metalink and mirror list the catalog would use on Debian 12 and 13, Ubuntu 22.04 to 26.10, Fedora 43 to 45, RHEL, AlmaLinux, Rocky and CentOS 8 to 10, on x86-64 and arm64, fetched from the vendors: every key pinned, every Release listing its components and CPU with a non-empty package index) | 1959 |
| Debian 12; Ubuntu 22.04; Arch (ufw); Fedora 41; AlmaLinux 9.9 (firewalld) (booted Docker containers with the OpenSSH server) | `e2e-fw.sh` (the firewall fix: unconfirmed, kept, the session killed so the timer undoes it; an SSH port besides 22; firewalld's default zone set to drop; a ufw deny rule on the SSH port refused and left alone; no firewalld rules left loaded after an early stop) | 29; 29; 29; 31; 31 |
| the same five, from the Docker host | `fw_reach.sh CONTAINER...` (the fix judged from outside: with the firewall on, SSH still connects from another machine and a test listener on 8080 is refused; after the rollback 8080 connects again) | 7 each |
| Debian 12; Ubuntu 22.04; Fedora 41; AlmaLinux 9.9; Arch (booted Docker containers with the OpenSSH server and client, and sudo) | `e2e.sh` (the hardening fixes: SSH with a real reload or, behind Debian 12's listening ssh.socket, a restart; the root-login guard with sudoers granting the admin group; login.defs, sudo, journald, TMOUT, core dumps, accounts, permissions put back to each distribution's own modes, /dev/shm, bulk previews that leave out what can't be fixed) | 97; 97; 93; 93; 94 |
| Debian 12; Ubuntu 22.04; Fedora 41; AlmaLinux 9.9; Arch (booted Docker containers with the OpenSSH server and client; chkconfig on Fedora and AlmaLinux) | `e2e-hooks.sh` (SysV scripts through update-rc.d or chkconfig, or listed as not run on systemd 262; motd scripts on Debian only; ld.so.preload with ldd on bash; network hooks without the program that runs them; the test removes only the files and folders it made) | 74; 74; 68; 68; 63 |
| Debian 12; Ubuntu 22.04; Fedora 41; AlmaLinux 9.9; Arch (booted Docker containers with a cron daemon and the OpenSSH server) | `e2e-startup.sh` (Debian's ssh.socket handoff; Ubuntu 22.04's ssh.socket that conflicts with ssh.service; rc.local at `/etc/rc.d/rc.local` on Fedora and RHEL, and a lone `/etc/rc.local` there refused; lingering with systemd-logind masked, as the AlmaLinux image has it; crontabs in `/var/spool/cron` on Fedora, RHEL and Arch) | 120; 120; 84; 88; 76 |
| Fedora 44 Cloud (kernel 6.19.10) and Debian 12 nocloud (kernel 6.1.0-58) in QEMU (TCG) with three ACPI thermal zones from `thermal-zones.asl` (`iasl thermal-zones.asl`, then `CTRLPANEL_VM_ACPI=thermal-zones.aml`): 45, 78 and 90 °C, passive 85 (with `_PSL`), hot 85 or 95, critical 100 or 105 | `e2e-temps.sh` (the kernel's acpitz zones and hwmon device, with tempN_crit on 6.1 and without on 6.19; `temps`: good, warm and hot, each limit with its source (the zone's passive, hot and critical trip points, ~ for ctrlpanel's 10 °C margin), no defaults used, `--json` with each level and zone; Troubleshoot: the hot zone a warning with its trip point and Dashboard › c, warm and good no finding; `report hardware`: each row with state and limits, the SMART part; `report summary`: the hot sensor named), `temps_ui.py` (the Dashboard's panel: readings and the next limit inside the box, c and a click opening the detail with every limit and its source, Esc closing it) | 23 and 13 on each |
| Ubuntu 24.04 cloud image (kernel 6.8.0-147) in QEMU (TCG) with three blank disks on QEMU's SATA (AHCI), NVMe and virtio-SCSI controllers (`CTRLPANEL_VM_DISKS=3x1G CTRLPANEL_VM_DISK_BUS=sata,nvme,scsi`, serial numbers ctrlpanel-1 to -3), smartmontools 7.4 and linux-modules-extra (drivetemp); the `smart` group of `sweep_vm.py` | `e2e-smart.sh` (`smart`: the SATA disk passed with its temperature and last self-test, the NVMe controller once, not by its namespace, with its wear, the SCSI disk "no SMART", virtio disks left out, `--json` with protocol, level, self-test support and temperature; one drive with every attribute, its self-test estimate and log, the NVMe health log; a virtio disk refused; a short self-test previewed and logged by the drive; refused on the NVMe drive (QEMU's has none), the SCSI disk, a wrong kind, and abort with none running; SMART turned off underneath (QEMU keeps saying on): the failed reads named, `smart on` brings them back, refused once on, refused for NVMe; `temps`: the SATA disk from SMART with the disk-drive rule of thumb, the NVMe drive from hwmon only, no motherboard hint in a VM, drivetemp offered, loaded now and at boot, no longer offered, rolled back; `report hardware`: the drive table and columns; Troubleshoot: nothing about healthy drives), `diskhealth_ui.py` (the Dashboard's SMART line, a click opening Storage › Disk health, each drive as what it is, Enter with every attribute and the self-test log, s previewing and running a self-test the drive logs, e and s refused where they don't apply) | 56 and 11 |
| Fedora 44 Cloud (kernel 6.19, lvm2 2.03, btrfs-progs 6.19) and Debian 12 nocloud (kernel 6.1, lvm2 2.03.16, fdisk installed) in QEMU with four blank 1 GiB disks (`CTRLPANEL_VM_DISKS=4x1G`, TCG) | `e2e-disks.sh` (every disk operation in every combination, through `disk`, `pv`, `vg`, `lv`, `swap` and `fstab`, read back with sfdisk, blkid, findmnt, swapon and the LVM tools: gpt and dos tables on a blank disk and over each other with their rollbacks (wiped, or the old table written back), the typed name (a wrong one cancels), the system's disk refused; linux, swap and efi partitions on gpt and dos with their type codes, a size and the rest, no room, a fifth on dos refused; ext4, xfs, btrfs, vfat and swap on a gpt and a dos partition with labels, each over the one before (old signatures wiped); each file system mounted for this boot and at every boot by UUID, unmounted by place and by partition, the rollbacks, format, delete and a new table refused while mounted, / refused; a swap partition on through fstab, its delete and format refused while on; the middle partition deleted with the others untouched and brought back by the rollback with its data; physical volumes on a disk and a partition (a partition on a partitioned disk accepted, one holding a file system or table refused), a group, extend and its rollback, volumes of a size (rounded to whole extents) and of all the space, every refusal; ext4, xfs and btrfs on volumes named /dev/VG/LV, each grown by 100M while mounted (btrfs through its own resize), a swap file on each with its rollback; volumes, the group and the physical volumes removed in order with the rollbacks that exist), `disks_ui.py` (Storage › Disks: t on the system's disk refused, t with a wrong name and then the right one, n in the free space, f with a label, m at boot, u, d refused while fstab names it) | 130 on Fedora, 130 on Debian; the panel 18 on each |
| Debian 12 nocloud (kernel 6.1.0-58, mdadm 4.2) and Fedora 44 Cloud (SELinux enforcing, mdadm 4.3) in QEMU with four blank 256 MiB disks (`CTRLPANEL_VM_DISKS=4x256M`, TCG) | `e2e-raid.sh` (software RAID on a raid1 made with mdadm: the list and the stor-md-* checks before and after each change; `raid conf` with the initrd rebuilt and carrying the ARRAY line on Debian, a new /etc/mdadm.conf labelled mdadm_conf_t on Fedora, each rolled back; a check started, stopped, both rolled back; a member out, the last copy refused, a check refused while degraded, the rollback re-adding it; ext4 and a member refused as new disks, a blank disk rebuilt in, a spare, a former member back; the monitor stopped and started by `raid monitor` (Fedora: writing the /etc/mdadm.conf its unit waits for; Debian: MAILADDR root when missing); the scheduled check, checkarray's AUTOCHECK on Debian, raid-check.timer on Fedora), `raid_ui.py` (Storage › RAID: c and s, x on a member, a with the blank disk offered and its name typed, i) | Debian 46, 14; Fedora 44 |
| Fedora 44 Cloud (kernel 6.19.10, btrfs-progs 6.19.1) in QEMU with four blank 512 MiB disks (`CTRLPANEL_VM_DISKS=4x512M`, TCG) | `e2e-btrfs.sh` (btrfs on the system's root and a raid1 of the test disks: the list and the stor-btrfs-* checks before and after each change; a snapshot of / listed and rolled back; a scrub started, refused while running, cancelled, both rolled back; one copy damaged, repaired by a scrub, the counters found by stor-btrfs-errors and Troubleshooting, then reset; snapshots made, rolled back and deleted, a subvolume's deletion refused; a small file system filled until stor-btrfs-space fails, a balance with nothing unallocated failing and saying why, the space back once btrfs reclaims the emptied chunks; a device gone, mounted degraded), `btrfs_ui.py` (Storage › Btrfs: c and s with the row following the scrub by itself, n, x with a wrong name refused, b, i) | 41, 17 |
| Debian 13 (systemd 257, restic 0.18.0, borgmatic 1.9.14, rsnapshot 1.5.1, cron 3.0pl1); Fedora 44 (systemd 259, restic 0.19.1, borgmatic 2.2.1, rsnapshot 1.5.1, cronie 1.7.2); AlmaLinux 8 (systemd 239, restic 0.18.1's upstream static build, cronie 1.5.2) (booted Docker containers, below) | `e2e-backups.sh` (a restic unit and timer: found with the timer off, turned on and rolled back, run (listed running, a second run refused), failing with a wrong password, still failing from the journal once systemd forgets the unit, passing again, stor-backup-health and Troubleshooting following; borgmatic's own units with a configuration: run, failing with a wrong passphrase, unconfigured; cron: a restic line run now through systemd-run, a line cron ran found in cron's log, a file cron skips (Debian: a dot in the name; cronie: executable), rsnapshot's newest snapshot as the last success, a remote repository making stor-backup-jobs pass; as a user, results needing root), `backups_ui.py` (Storage › Backups: t, r with the row going running then ok by itself, l, i, a failing run, t off) | Debian 40, 11; Fedora 40, 11; AlmaLinux 8 34 |
| Debian 12 in QEMU (the nocloud image, kernel 6.1.0-58, TCG without KVM, driven by `qemu_vm.py`) | `e2e-modules.sh` (kernel modules on a real kernel: dependency trees, unloading with the modules that hold one, a wireguard interface and a program holding /dev/net/tun refusing it, several at once, blocking with what needs it, adding dummy with numdummies=3 now and at every boot, checked across a reboot), `modules_ui.py` (the same in the panel: the popup tree, Space marks, the add form) | 44 + 5 after the reboot, 9 |
| Debian 12; Ubuntu 22.04; Fedora 41; AlmaLinux 9.9; Arch (booted Docker containers; pyte from the distribution or pip) | `e2e-preload.sh` (loader hijacks; Docker's /dev/shm is noexec, so the library is planted in /var/tmp and a /dev/shm attempt must read as tried but not loaded), `e2e-interrupt.py` (kill -9, Ctrl-C and a second change during a slow step) | 26, 28 each |
| AlmaLinux 9.9; Fedora 41 (booted Docker containers, with their mirrors) | `e2e-rhel-checks.sh` (crypto policy fix, also without update-crypto-policies; auditd not applicable in a container; grubby on synthetic boot entries: kernel parameters with exact and out-of-order rollbacks, repeated `console=`, the default entry, a menu timeout failing cleanly) | 26; 30 |
| seven Docker containers with NET_ADMIN: Debian 12 (nothing; nftables default; hand-written nftables), Arch, Ubuntu 22.04 (iptables; ufw), Fedora 41 (firewalld, no systemd) | `firewall_matrix.py BINARY` (from ctrlpanel-rs/; `EXTRA_CA=` for a TLS proxy in front of the mirrors), rule sets included | 63 |
| Debian 12 + autofs 5.1.8; Fedora 41 + autofs 5.1.9; AlmaLinux 9.9 + autofs 5.1.7; Ubuntu 22.04 + autofs 5.1.8 (booted Docker containers; Arch has autofs only in the AUR) | `e2e-autofs.sh` (master map, indirect and direct maps, rollbacks, warnings; on a kernel without autofs the two mount-on-use checks are skipped) | 27 each |
| Fedora 41 + flatpak 1.16.1, ostree (booted Docker container) | `e2e-flatpak.sh` (remotes, apps, runtimes, rollbacks, against a local repository it builds) | 24 |
| Debian 12; Ubuntu 22.04; Fedora 41; AlmaLinux 9.9; Arch (booted Docker containers); Debian 13, Ubuntu 24.04 (plain containers); Debian 12 and Fedora 44 in QEMU | `e2e-checks.sh` (the gap-analysis checks, each made to fail and put back: a [trusted=yes] source, a gpgcheck=0 repository or SigLevel = Never; a repository whose only key expired (a test key made with GnuPG's clock in 2020), one whose key only certifies and whose one signing subkey expired, an apt entry without Signed-By, a key in trusted.gpg.d no package installed, a dnf key over plain HTTP; a plain SSH key on a nologin account, then restrict,command=; a world-writable directory in root's PATH; an MD5 hash; /root/.rhosts; a second UID 0; a Docker socket with mode 666; SYSTEMD_SULOGIN_FORCE=1; on the VMs, a core_pattern pipe into /tmp) | 20, 20, 19, 19, 15 in the booted containers; 18 each in plain Debian 13 and Ubuntu 24.04 containers, with Kubernetes' repository added through the catalog to see its finding name `pkg repo refresh` (2026-12-10); Debian 13 (no sshd in the image), Fedora 15 in QEMU (before the repository key checks) |
| Debian 12 nocloud and Fedora 44 Cloud in QEMU (kernels 6.1.0-58 and 6.19.10, TCG, `qemu_vm.py`) | `e2e-troubleshoot.sh` (each problem made on purpose and cleaned up: nearly full and inode-exhausted ext4 loop images, one remounted read-only that fstab mounts read-write, a failed unit and one OOM-killed at MemoryMax=20M, listen-queue overflows, a process near its open-files limit, 25 zombies, three busy loops per CPU, a unit throttled by CPUQuota=10%), `troubleshoot_ui.py` (the section's key, a planted failed unit as a finding, i, Enter to Services, the USE grid) | Debian 19, 6; Fedora 19, 6 |
| Debian 12 nocloud and Fedora 44 Cloud in QEMU (kernels 6.1.0-58 and 6.19.10, `qemu_vm.py`); Arch (booted Docker container, the deep scan's pacman part) | `e2e-rootscan.sh` with `rk/pktfilter.py` (inert reproductions, no malware: a bind mount over /proc/PID, refused by Fedora's SELinux policy; packet filters with BPFDoor's three constants and one other; a kprobe on vfs_read, a review not an alert; a file at Symbiote's path; an immutable startup file; a changed `who`; an unowned PAM module; the rk-* checks (16 since the second set of views); the deep scan with no alert on the clean system), `rootscan_ui.py` (the tab, a planted finding, `c`, `S` to the end) | Debian 22, 7; Fedora 20 (the bind mount refused by SELinux), 7; Arch: the changed `who` an alert, the unowned PAM module a review, clean after restoring |
| Debian 12 nocloud and Fedora 44 Cloud in QEMU (kernels 6.1.0-58 and 6.19.10); 13 plain containers (Ubuntu 22.04, 24.04, 26.04, Debian 11, 13, AlmaLinux 8, 9, 10, CentOS 7, Stream 10, Fedora 44, Arch, Amazon Linux 2023) for the loader and process checks | `e2e-rootkit-views.sh` with `rk/bpfprogs.py` (inert, no malware: a line forged in /dev/kmsg isn't taken for the kernel's; `dmesg -C` seen while /dev/kmsg still holds the records; three unattached eBPF programs, bpf_probe_write_user an alert, bpf_send_signal a review, bpf_ktime_get_ns no helper named; a kprobe event on getdents64; a file bind-mounted over ps (ls where procps is missing) in the host namespace, over ss and a tmpfs over /proc/1 in a private one; a blank record between two real ones in wtmp; perl renaming itself `/sbin/udevd -d`, `exec -a` naming a missing program, the loader run directly, a program in `/usr/local/lib/...`; each gone once removed; the 16 rk-* checks). On kernels to 6.13 the bpf_probe_write_user warning cp_write causes stays in the log for the boot, so `rk-ebpf` fails afterwards, as it should; run `e2e-rootscan.sh` in a fresh boot | 27 and 27 (Fedora has no perl: BPFDoor's name not reproduced there); `e2e-rootscan.sh` 22 on Debian, 20 on Fedora; the containers: one loader each, containing /etc/ld.so.preload, no loader, login, mount or process hit |
| Debian 12 nocloud and Fedora 44 Cloud in QEMU; containers (Ubuntu 22.04, 24.04, Debian 13, AlmaLinux 9, 10, CentOS Stream 10, Fedora 44, Arch, Amazon Linux 2023) for the audit's eight new checks | `e2e-rootkit-footholds.sh` with `rk/iouring.py` (inert: a socket in a private network namespace, compared and not hidden; an io_uring instance held by python3, listed, and by an unpackaged hard link of it with PYTHONHOME=/usr, a review; a copy of a packaged libnss module under another name, a review, then named on nsswitch.conf's passwd line, an alert; a polkit rule granting one made-up action to anyone; a D-Bus service starting /dev/shm/cptest; a NetworkManager dispatcher script; init= in /etc/default/grub (update-grub not run), an unpackaged grub.d script and initramfs-tools hook or dracut module; a copy of true in /usr/bin, one backdated with touch -d, one set-user-ID; each gone when removed; the 24 rk-* checks). Run in the order rootscan, footholds, views in one boot (views leaves cp_write's warning on kernels to 6.13) | Debian 22, 24, 27 (clean: one review, the cloud image's /etc/grub.d/enable_cloud); Fedora 20, 24, 27 (clean: no review from the new checks: 821 programs and 288 boot files all packaged, six SELinux netfilter hooks built in); the containers: no failure, the Debian and Ubuntu images' build stubs (policy-rc.d, man, initctl) reviews |
| Fedora 44 Cloud in QEMU (SELinux enforcing, kernel 6.19.10; TCG, `qemu_vm.py` with a cloud-init seed); Debian 12 nocloud in QEMU (AppArmor 3.0.8, kernel 6.1.0-58) | `e2e-selinux.sh` (file-context rules added, changed and removed with the files relabelled, each rolled back in order; a directory-only rule; permissive domains; disabling a policy module; installing a CIL module, removing it and the rollback that installs the saved copy; port labels; an LSM order without selinux refused; sshd's lockout guard timer putting sshd_config back with the label it had (sshd_key_t, not the etc_t a new file there would get), its mode, nothing left beside it, sshd running and no denials), `e2e-apparmor.sh` (disable and enable a packaged profile, the rollback restoring complain mode; a new complain-mode profile confining a program; a broken edit undone by apparmor_parser -Q, a good one loaded; local/ overrides; lsm= without tomoyo across a reboot, then removed across another), `mac_ui.py` (every page in the panel, the Overview first) | Fedora 61, 18; Debian 41 + 6 + 2 after the reboots, 12 |
| Fedora 44 Cloud in QEMU (SELinux enforcing, samba and sshd); Debian 12 nocloud in QEMU (AppArmor 3.0.8, no apparmor-utils) | `e2e-mac-overview.sh` (`mac summary`, what Access control's Overview shows: SELinux denials from an unlabelled Samba share and sshd on an unlabelled port, grouped, with audit2why's booleans and the narrower label first; the port labelled, sshd binding it, rolled back. AppArmor: a profile's refusal, a program running without its profile, complain mode installing apparmor-utils first where aa-complain is missing, logged-only accesses apart from refusals, rolled back) | 11 on Fedora 44, 9 on Debian 12 (twice: with and without apparmor-utils) |
| Fedora 41 + firewalld 2.2.3; Ubuntu 22.04 + ufw 0.36.1; Debian 12 + nftables 1.0.6 (Debian's ruleset); Debian 12 + iptables 1.8.9 with FORWARD policy DROP (booted Docker containers) | `e2e-nat.sh TOOL` (port forwarding and masquerading, checked by connecting: a client and a web server in network namespaces either side of the container; a forward to a port here, a change not kept rolled back, a forward to the server, its way back cut and masquerading restoring it, everything still there after the tool reloads (ufw: one jump to each chain after two reloads), all taken away with ufw's route rule and iptables' FORWARD accept, IPv4 forwarding off and on), `nat_ui.py` (Network › Forwarding with firewalld: n with a same-port forward refused, x, f, i) | 24; 26; 24; 25; 10 |
| Fedora 41 + NetworkManager 1.50; Ubuntu 22.04 + NetworkManager 1.36, netplan.io 0.107, systemd-networkd 249; Debian 12 + ifupdown 0.8.41; Debian 12 + ifupdown2 3.0.0 (booted Docker containers) | `e2e-routes.sh` (static routes through each tool: two set and kept, in the tool's own configuration and the kernel's table; a change not kept rolled back with the routes still there; replaced, the old ones gone from the kernel too, which on ifupdown2 ifreload alone doesn't do; an IPv4 change leaving them; a route in another table left alone, a change of routes refused; IPv6 routes from dry runs on a kernel without IPv6), `routes_ui.py` (Network › Interfaces' form on a systemd-networkd interface: the route shown, an MTU change leaving it, typed routes replacing it in the file and the kernel, host bits refused, the details); `e2e-net6.sh` again, after the change | 13; 39; 14; 14; 8 (`e2e-net6.sh`: 14, 41, 16, 16) |
| Fedora 41 + NetworkManager 1.50; Ubuntu 22.04 + NetworkManager 1.36, netplan.io 0.107, systemd-networkd 249; Debian 12 + ifupdown 0.8.41 with bridge-utils and ifenslave; Debian 12 + ifupdown2 3.0.0 (booted Docker containers, no bonding driver: bonds from dry runs) | `e2e-bridges.sh TOOL` (a bridge of two veths, one with an address of its own: kept, the ports, the address moved to the bridge, STP off, `net show` and `net`, a port's addresses and a second bridge refused; a bridge not kept, rolled back and gone; its removal not kept, back with its ports, then kept, gone and the ports free, with NetworkManager's and networkd's own configuration of the port applying again; a bridge with no ports and no address, which ifupdown2 makes with `bridge-vlan-aware no` and this sandbox kernel, without bridge VLAN filtering, refuses (rolled back); refusals), `bridges_ui.py` (Network › Interfaces on systemd-networkd: `b` with the selected interface and its address filled in, a name in use refused in the form, the preview, kept, the table's `bridge static` and `in bru7`, Enter on a port, `i`, a missing member refused, `x`) | 31; 31, 30, 31; 30; 29; 12 |
| Debian 12 nocloud in QEMU (kernel 6.1.0-58, the bonding driver; NetworkManager 1.42, ifupdown2 3.0.0, ifupdown 0.8.41 with ifenslave 2.13 and bridge-utils 1.7.1 installed from .debs, then netplan.io with systemd-networkd 252, then systemd-networkd alone) | `e2e-bridges.sh TOOL` as above, plus a bond of two veths (active-backup: its members, mode and 100 ms MII monitoring in sysfs, the address, `net show`; its removal not kept, then kept; an 802.3ad bond not kept, rolled back and gone) | 37; 36; 36; 36; 37 |
| Fedora 41 + NetworkManager 1.50; Ubuntu 22.04 + netplan.io, network-manager 1.36; Debian 12 + ifupdown; Debian 12 + ifupdown2 (booted Docker containers) | `e2e-net6.sh` (IPv6: auto, static, off, through each tool) | 14; 14, 15, 12; 16; 16 (on a kernel without IPv6: 10 address checks skipped) |
| Debian 12 (SSSD 2.8.2), Ubuntu 22.04 (SSSD 2.6.3), Fedora 41 (SSSD 2.11.1, authselect 1.5) clients and an OpenLDAP 2.5.13 server (Debian 12) with TLS from a test CA, on their own Docker network (booted containers) | `e2e-ldap.sh` (join not kept: rolled back, packages too; join kept: sssd.conf root's only, sssd active, getent and id, `ldap lookup`, `ldap`, acct-ldap-tls passing, a password login through PAM (su from an unprivileged account, the password typed at its prompt) with the home directory made at that login, a wrong password refused, the same domain refused; leave not kept, then kept; a domain without TLS: lookups, logins refused, the check failing; ldaps: lookups and a login; refusals), `ldap_ui.py` (Users › Directory on Debian: a base that isn't a DN refused in the form, the preview, kept, the tab's domain, `l`, `c`, `x`) | 32; 32; 32; 11 |
| Debian 12 nocloud (kernel 6.1, systemd 252; nbd-client and nbd-server 3.24, open-iscsi 2.1.8, tgt 1.0.85 from .debs) and Fedora 44 Cloud (kernel 6.19, systemd 259, SELinux enforcing; nbd 3.27.1, iscsi-initiator-utils 6.2.1.11, scsi-target-utils 1.0.98 from a local repository) in QEMU, each with `netdisk-servers.sh`'s NBD server and iSCSI target on loopback | `e2e-netdisk.sh before` (an unknown export refused and rolled back; connected: /dev/nbd0's size, nbdtab, wanted at boot with its drop-in, the module at boot; a file system on it; disconnecting while mounted refused; boot off and on; boot on with an older ctrlpanel's drop-in updates it (ExecCondition, checked with `systemctl show`); discovery that saves nothing; the login with the boot unit turned off first, which it turns back on: the disk, node.startup; a file system; logging out while mounted refused; nbd@nbd0 not failed after the login started remote-fs-pre.target; up and down: down refused while mounted, down keeping nbdtab and boot, up with the data there, a device disconnected behind the panel's back staying disconnected (no restart loop) until up, the same for the iSCSI target; refusals), a reboot, `e2e-netdisk.sh after` (both back with their data, on Debian after nbd-client's first tries at boot were refused: the drop-in's retries; then disconnected and logged out, nothing left), `netdisk_ui.py` (Storage › Network disks: a port of 0 refused in the form, the previews, connect, boot off, d disconnect for now, c connect again, x disconnect, the portal's targets, log in, log out) | 42 + 7, 20; 42 + 7, 20 (no SELinux denials) |
| Ubuntu 22.04, 24.04, 26.04; Debian 12, 13; AlmaLinux 8.10, 9.9, 10.3; Fedora 44; Arch (Docker containers with python3, sshd, setcap, cron and systemd's units installed), and a Fedora 44 VM (kernel 6.19, SELinux enforcing, auditd) | `e2e-persist.sh` (the 18 checks of the second pass as found on a stock system, then an inert stand-in for each: a PAM module no package installed and pam_permit as sufficient in a login stack, a udev rule running from a hidden /tmp directory, a unit running a /usr/bin program no package installed and a drop-in from /dev/shm, a cron line piping a download to a shell, history linked to /dev/null and unset in profile.d, cap_setuid on a copy of python, a group-writable command (fixed, mode restored), a 0755 home and a 0666 .bashrc (fixed), the shadow group with a member, opasswd 0644 (fixed), /etc/shells 0666, no inactivity lock (fixed: INACTIVE=35), an SSH key on a no-login account with a forced command from /tmp; on the VM, io_uring fixed and rolled back, a pending reboot, the audit lock fixed, then after a reboot locked and rolled back, then after another reboot unlocked); Postfix as an Internet Site in the booted Ubuntu 24.04 container (svc-mta-local failing, fixed to loopback-only, rolled back); the audit in 13 stock images (the Ubuntus, Debians, AlmaLinux 8 to 10, Rocky 8, Fedora 44, CentOS Stream 9, Arch, Red Hat's UBI 9) for false positives | 45 each (Debian family), 42 each (RHEL family, Arch: no shadow group); VM 52, then 5 and 2 after the reboots, no SELinux denials; Postfix 3 of 3; in the stock images nothing but the expected: acct-inactive everywhere (no distribution sets INACTIVE), Debian 12 on LTS, Fedora 44 and Ubuntu 22.04 within 180 days of their end, CentOS Stream with no end date |
| Ubuntu 22.04, 24.04; Debian 12, 13; AlmaLinux 8.10, 9, 10; Fedora 41 (Docker containers booted with systemd 249 to 257, sysstat 11.7.3 to 12.7.6 installed while systemd ran); a Fedora 44 VM (systemd 259, sysstat 12.7.9, SELinux enforcing); Ubuntu 26.04 (sysstat 12.7.7) and Arch (12.8.0) in plain containers | `e2e-perfhist.sh` (on: ENABLED where Debian's switch is, sysstat.service enabled but not started, the timers; on again refused; every 1 minute with systemd's calendar, and the timer taking a sample by itself; a boot record; the text view; keep 45 days, with saYYYYMMDD files from then and one day listed; a day compressed with xz read back through a private temporary directory, removed after; every 10 removing the drop-in; off keeping the days; refusals; every change rolled back: the units, the configuration and ENABLED as they were), `perfhist_ui.py` (Troubleshoot › History: the chart, the samples, the restart row and its mark; a sample's details; [ and ] between two days; n every 5 minutes, then 10; d keep 14 days; e off, then on), `e2e-perfhist-read.sh` where systemd doesn't run (the samples and the restart read back; on refused) | 32 on Debian and Ubuntu, 29 on the RHEL family; 22 each (not AlmaLinux 8: pyte needs Python 3.8); Fedora 44 VM: 29 + 22, no SELinux denials, /etc/sysconfig/sysstat still etc_t; 5 and 5 |
| Ubuntu 24.04, Debian 12 and AlmaLinux 9 (booted containers with the OpenSSH server); Fedora 44 and Arch (plain containers, sshd started by hand) | `e2e-autostart.py` (over real SSH: bash, zsh and fish users get the panel at login and their shell after quitting it; a 40x10 terminal and one with no size get the shell; `ssh host command`, `ssh -t host command` and sftp untouched; a user's own opt-out and back in, without root; a user and a group named, someone else not; off removes every hook and leaves /etc/zsh/zprofile as it was; a rollback of on), `autostart_ui.py` (Settings: the choice, the users field shown only for "these users and groups", the preview for everyone, a bad name refused, nothing previewed when nothing changed) | 31 on Ubuntu, Debian 12 and Arch, 29 on Fedora 44, 27 on AlmaLinux 9 (no fish in its repositories); `autostart_ui.py` 8 on Ubuntu |
| Ubuntu 24.04 booted (nginx, OpenSSH, PostgreSQL, ufw), as bob (no sudo) and alice (group sudo) | `cli_matrix.py u2404-bob BIN 1002` (every command form as a normal user), `nonroot_ui.py` (every section and tab opened as a normal user: no screen may show an OS error number, a raw permission error or a panic, and the panel may not exit; a fix opens Root needed with the restart offer; n leaves it read-only), `sudo_restart.py` (alice: y, her password at sudo's prompt, the panel back as root, quitting ends the session; a wrong password and bob, whom sudo refuses, come back to the read-only panel with the reason; under `su -c`, with no terminal of its own, the box and the notice say sudo can't ask for a password) | 299; 7; 9 |
| Ubuntu 24.04 (nginx with TLS, OpenSSH, PostgreSQL, ufw) and AlmaLinux 9 (httpd with mod_ssl, OpenSSH, PostgreSQL, firewalld) in booted Docker containers; a Fedora 44 VM; Debian 12 and Arch in plain containers | `e2e-report.sh` (the access review: a person with a password and a key, a system account with a key and NOPASSWD sudo listed, a password unused since 2025 marked dormant, a nologin account with nothing left out, root left out of the root table; storage: each mount point once, no bind-mounted files; the summary's fix-first list and a time with its offset; an installed version for every pending update; the process report: bash with a byte appended, bind-mounted over the packaged one, found not to match its package by rpm -V, dpkg --verify (Debian 12 lists /bin/bash for /usr/bin/bash) and pacman -Qkk, unchanged bash matching, sshd's environment overwritten by its title) | 17 on Ubuntu, AlmaLinux and Fedora; 16 on Debian 12 and Arch (no sshd) |
| Ubuntu 24.04 and AlmaLinux 9 (booted containers, from e2e-report.sh), Debian 12 booted with OpenSSH and no rsyslog; a Fedora 44 VM | `e2e-controls.sh` (the five controls; fail2ban installed with the sshd jail reading the journal where there is no auth log, a ban lifted and put back by the rollback, a jail turned on, off and back, a jail the configuration lacks refused, one with no filter failing fail2ban's own test and rolled back; AIDE installed with its database, a new file found, accepted as the baseline, the old baseline back after a rollback; auditd refused in a container, the samples brought back where dpkg leaves /usr/share/doc out; on the VM a sample rule set added, loaded, removed and rolled back, Fedora's task,never rule pointed out, and the STIG set with `--stig`: the summary's groups, the empty 31-privileged.rules pointed out and its rules generated and loaded, task,never turned off so a chmod of /etc/passwd is recorded, every step rolled back), `controls_ui.py` (the overview; auditd, fail2ban and AIDE nested under Controls in the sidebar, reached with its arrows and by Enter on their rows, each with its own views on its Show row; the previews of the page keys) | 26 on Ubuntu, 23 on Debian 12, 11 on AlmaLinux (fail2ban is in EPEL there), 46 on the Fedora 44 VM with `--stig` (1 loaded rule to 53, 46 privileged-program rules; fail2ban and AIDE ran there too, one jail skipped for want of an nginx log); `controls_ui.py` 14 on Ubuntu and on the Fedora 44 VM; with the controls as sub-sections, 31 on Ubuntu 24.04 (booted container, auditd, fail2ban and AIDE installed) |
| Ubuntu 24.04, 26.04; Debian 12, 13; AlmaLinux 8, 9, 10; Fedora 44; Arch (Docker containers) | `e2e-get.sh live 0.6.4 0.6.5` (`packaging/get.sh`, the one line that installs a release, against the published files of both): run once without installing, install the older one as the .deb, the .rpm or under /usr/local, a change recorded, upgrade, back and forward, a package and /usr/local not side by side, remove with the history kept; under /usr/local; as an ordinary user with `--user` and through sudo; with /tmp mounted noexec; a held package, a lock another apt holds, no dnf, a program deleted by hand, no network for the removal, a umask of 077; the command it names next is run, not only printed; no temporary folder left. Without `live` it needs no network and no root (a made-up release: wrong and missing checksums, versions, exit status and output of `--run`, the script cut off at every line); the test workflow runs that | Debian and Ubuntu 47, AlmaLinux and Fedora 46, Arch 39; offline 42 |
| Ubuntu 22.04, 24.04, 26.04; Debian 12, 13; AlmaLinux 8, 9, 10; Fedora 44; Arch (bare Docker images, nothing installed) | `packaging/bootstrap.sh` (the Quick start line): install what's missing, rustup, clone, `cargo build --release --locked`, `install.sh`; then `ctrlpanel --version` and `ctrlpanel audit --json`. As root, except Ubuntu 24.04 as a user with sudo (rustup and the build in the user's home, nothing in /root) and AlmaLinux 9 with `--user`; Debian 12 run a second time (an upgrade); the line itself through curl on the host and through wget on a Debian 12 without curl | 11 of 11 |
| AlmaLinux 9.9, systemd 252 | `e2e-alma.sh`, `e2e-interrupt.py`, `e2e-preload.sh`, `e2e-apps-rpm.sh` (the RPM database) | 55, 28, 22, 6 |
| AlmaLinux 10.3, systemd 257 | `e2e-alma.sh` (no su in the image: the PAM checks are skipped), `e2e-interrupt.py`, `e2e-preload.sh`, `e2e-apps-rpm.sh` | 50, 28, 22, 6 |
| Debian 12, Debian 13, Fedora 45, no systemd | not booted: `cli_matrix.py` and `tui_fuzz.py --wrap` from the host, `e2e-deploy.sh` with `--as-pid2` | 105 each |
| all seven | `cli_matrix.py` as root and as an unprivileged user, `tui_fuzz.py` (root with `--dry-run`, and nobody) | 105 cases plus the check that none recorded a change (skipped as a user where a change history exists: it is root-only), every session clean |
| all seven | `e2e-deploy.sh deb` (Ubuntu, Debian) or `rpm` (AlmaLinux, Fedora): install.sh, the package, the completions | Ubuntu 24.04 65 (zsh and fish installed), 26.10 60; AlmaLinux 9 and 10 64; Debian 12 and 13 58; Fedora 45 63 |
| Debian 12 and Fedora 44 in QEMU (real kernels: NFS and CIFS need one), server and client on loopback | `e2e-shares-vm.sh BIN tty_answer.py`: NFS exports read-write and read-only, root squashed; the space-before-"(" mistake flagged and confirmed by exportfs; a broken line elsewhere rolls the change back; an NFS mount through fstab with automount; a Samba share for a user whose Samba password the panel set (smbclient: right password writes, wrong one refused); a guest share read-only; an SMB mount with a root-only credentials file and the files owned by a local user; guest-writable flagged; smb.conf that doesn't load blocks new shares; removals and a rollback | 52 each |
| Ubuntu 24.04, Fedora 44, AlmaLinux 9 and Arch (booted Docker containers) | `e2e-dryrun.sh`: every command that changes something, and those that keep a file of their own (the network tests' history, a capture, `autostart me`), with `--dry-run`: files, accounts, packages, units, firewall rules, addresses, mounts and the journal are the same after each group as before; /proc/sys and /sys are read-only for it, and `power` and `system timezone` are left out, as a mistake in those would reach the host | 48 each |
| any machine, as root (no server needed) | `shares_ui.py`: Storage › Shares, its keys, the NFS, Samba and mount forms with the fields that show only for some choices, a preview answered n | 10 |
| Ubuntu 24.04 (ufw), AlmaLinux 9 (firewalld), Debian 12 (nftables, its stock ruleset), Arch (iptables) | `e2e-fw-edit.sh CTRLPANEL`: `fw edit N` with new fields, kept and not kept, a no-op refused; ufw and firewalld: `fw edit N as RULE` on an interface rule with a quoted comment and on a rich rule with logging, a rule the tool refuses rolled back, a commented ufw rule deleted; nftables and iptables: `as` refused (their rules are the panel's). `fw_edit_ui.py` (ufw): `r` from Firewall opens Rules, `e` on an interface rule opens the as-written form | 14, 14, 9, 9; 3 |
| Debian 12, Ubuntu 24.04 and AlmaLinux 9 booted, sending to a Debian 13 collector container (rsyslog 8.2504 with UDP and TCP 514 and TLS 6514, systemd-journal-remote on 19532 and 19533) | `e2e-logfwd.sh SENDER COLLECTOR BIN`: TCP, UDP and TLS deliver; TLS with the wrong CA or the wrong name delivers nothing; with the collector down, messages logged meanwhile arrive once it is back, and those queued across a restart of rsyslog (the one being retried at the restart is lost: reported as known); remove and rollback stop delivery; the journal uploaded over http and https arrives | 39 each |
| AlmaLinux 8 (rsyslog 8.2102) booted | `e2e-logfwd-old-rsyslog.sh`: the CA in global() and delivery over TLS; a second TLS forward shares it, one with another CA is refused, and the one holding it can't be removed first | 9 |
| AlmaLinux 10, plain container | `logfwd_ui.py`: Logs › Forwarding, the add form (CA field only for TLS), preview, the row marked as the panel's, x, t | 13 |
| Debian 12 (audit 3.0.9, kernel 6.1) and Fedora 44 (audit 4.1.4, kernel 6.19, SELinux enforcing) in QEMU | `e2e-auditd-rules.sh CTRLPANEL audit-triggers.sh`: the default file (`watch` on a file and a folder, `rule add`, a refused rule rolled back, `rule remove`, `pick`, a set added over picked rules), each of the 18 sample sets loaded alone with every key in the kernel and each key with a harmless trigger found by `ausearch -k` (the rest named as untried), the lockdown set previewed only, all sets at once with every trigger run and no record lost | 127 of 128 and 124 of 125 in the full runs; the one left (a trigger caught by a more specific rule first) fixed and passing on both |
| the same two VMs (Fedora with semanage installed from the release's packages) | `controls_ui.py`: Security's tree (Controls, then auditd, AppArmor, SELinux, fail2ban, AIDE; no Access control), auditd's pages on the "Show" bar, My rules, ctrlpanel's sets first in Samples, a set previewed as its own file, rules picked (space) and previewed into the default file, the rule form; `mac_ui.py`: AppArmor's or SELinux's pages under Controls, and the other one saying what this kernel enforces | 39 and 39; 12 (AppArmor, Debian) and 18 (SELinux, Fedora) |
| Ubuntu 22.04 (iptables-nft, ufw off), Ubuntu 24.04 (ufw), AlmaLinux 9 (firewalld), Debian 13 (nftables), booted Docker containers | `e2e-fwrules.sh CTRLPANEL MODE`: a field server's rules rebuilt by `fw-interfaces-lab.sh` (WireGuard's port and forwarding from wg-quick's PostUp lines, a bond, Docker's chains) shown by interface with each rule's source, the policies once for both families, a rule added on one interface and kept; ufw's full form and its housekeeping rules left out; firewalld refusing an interface outside the default zone; nftables iifname rules on their tabs. `fwrules_ui.py` (Ubuntu 22.04): Network › Rules tabs, n on wg0, x | 10, 5, 4, 7; 20 |
| Ubuntu 22.04 and 24.04, Debian 12 and 13, AlmaLinux 9 and 10, Fedora 44, Arch (OpenSSH 8.9 to 10.6), plain containers | `e2e-sshkeys.sh CTRLPANEL`: keys of every format ssh-keygen writes (OpenSSH, PEM, PKCS#8; ed25519, RSA, ECDSA P-256 and P-384; with and without a passphrase; RSA 1024; on Arch the ML-DSA-44 + Ed25519 hybrid) imported from stdin, their .pub, fingerprints, sizes, comments and passphrase state checked against `ssh-keygen -l` and `-y`; no line of a key in a preview, the change history or the journal; an encrypted PEM key refused without its .pub and taken with it; public, PuTTY and cut-short keys refused; a key others can read flagged and fixed; export to stdout and to a 0600 file, rolled back; `new` and `passphrase` with ssh-keygen reading the passphrase itself, as the account; delete; host key fingerprints and SSHFP records against `ssh-keygen -l` and `-r`. `sshkeys_ui.py` (Ubuntu 22.04, Arch): Users › Key pairs, a key imported by bracketed paste (counted, never drawn), c through OSC 52, n with ssh-keygen in the panel's terminal, E refused until ticked, x after the name is typed | 55 each, 59 on Arch; 25 |
| Ubuntu 24.04, Debian 12, AlmaLinux 9 and 10 (plain containers); the Debian 12 VM | `settings_ui.py`: the meters on the header's bottom row (no Report, Settings or About label left there), live values after a second, a click on each meter opening where it is broken down; `,` opening Settings, Enter on a row opening the form at that setting (Animations flipped, saved and put back), the profile forms and the settings file; the Report tab writing the Kernel tuning report (0600), listing it newest first and opening it formatted; `A` and a click on the mark opening About. `meters_load.py` (the VM: a container shares the host's counters): every CPU spun, `dd` writing directly, UDP at 2 MiB/s to the QEMU gateway; the header shows CPU 100%, writes of 127 to 158 MiB/s and 2.0 to 2.1 MiB/s out. `nonroot_ui.py` now sweeps Settings too and clicks the read-only label | 28 each; 3; 8 |
| Ubuntu 24.04 booted (nginx with Debian's `sites-enabled/default` link), 180x46 | `settings_ui.py` now: the meters found on whichever header row holds them, in order; Settings' groups; Enter on Colour theme opening a form with it alone (no other setting's field), Animations flipped at once and saved, Symbols set to ascii and every glyph on the screen then ASCII, back to auto; y copying the selected row. `apps_edit_ui.py`: e on nginx's Overview editing nginx.conf (not /etc/default/nginx), the Keys bar offering it; e on `sites-enabled/default` editing `sites-available/default`; a link out of /etc/nginx and one to nothing refused, saying so; y copying the Config table. `popup_test.py`, `ui_click_test.py`, `tui_fuzz.py` (3 sessions of 400 keys at each of UTF-8, `LANG=C` and `TERM=linux`) | 35; 10; 54, 17 actions, 9 sessions |
| Debian 12 and 13; Ubuntu 24.04 and 26.04; Fedora 44; AlmaLinux 8, 9 and 10; Arch (booted Docker containers with iproute2, python3 and util-linux; pyte for the second); Fedora 44 in QEMU (TCG, kernel 6.19, SELinux enforcing, with IPv6) | `e2e-conns.sh` (`net connections` and `watch` against connections whose bytes are known, `conns-lab.py` being both ends: a unit's download against ss and the client; 200 short ones here and 50 back, refused, reset, closed here first with a look for ghosts a minute later, UDP; four other network namespaces, one without a number and two that no process is in; who began a connection, whatever its ports look like; 48 filters and 32 wrong ones, and what a filter can't tell; as nobody; root without CAP_SYS_PTRACE, with its own PIDs alone, and on a kernel that says it is older than 4.2; 2,000 held at once and what watching them costs; asked for and answered late or never; Ctrl-C, `head`, a reader that stands still and a full disk; every JSON line and Community ID), `conns_ui.py` (Network › Connections and Traffic beside the same traffic, in 80x24 and 150x45, as root and as nobody) | 133 (132 without strace) on each distribution, 143 in the Fedora guest with IPv6; 171 everywhere |
| Debian 12 and 13; Ubuntu 24.04 and 26.04; Fedora 44; AlmaLinux 8, 9 and 10; Arch (booted Docker containers, the suites with the machine's own process numbers; iproute2, python3 and util-linux; pyte for the second) | `e2e-closer.sh` (`net connections watch packets hook`: 200 clients each of connected UDP, sendto, TCP and refused TCP, each a process of its own that is gone at once, with its process, user, name, bytes and datagrams; names from TLS, QUIC versions 1 and 2, HTTP and DNS; 14 protocols by their bytes and two by their port alone; an address that nft translates; containers that send in another's name, over a cable of their own and by a part of this machine's card; 300 closed ports tried from outside; filters; wrong orders and missing rights; what the process that reads packets still has and may; the rootkit scan beside it; the system log; and nothing left behind after its time, Ctrl-C, SIGTERM, SIGKILL, and SIGKILL to the process that reads packets), `closer_ui.py` (Network › Connections with `s`, its form, the NAME column, boxes, `t`, Traffic with the bytes of UDP, the end by `s` and after two minutes without anybody, and Capture's box with the bytes it holds back) | 137 checks and 49 |

## Every distribution at once

Three runners cover the supported distributions in one go (from `ctrlpanel-rs/`, as root, with
Docker; the release build, `cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17`,
runs on all of them):

```bash
bash tests/e2e/compat.sh --fuzz        # 19 images: the CLI matrix as root and as nobody, the fuzzer
```

```bash
EXTRA_CA=/path/to/proxy-ca.crt JOBS=3 python3 tests/e2e/sweep.py BINARY OUTDIR      # 15 booted containers
```

```bash
PROXY=http://10.0.2.2:PORT EXTRA_CA=/path/to/proxy-ca.crt CTRLPANEL_VM_SEED=seed.iso CTRLPANEL_VM_PASSWORD=ctrlpanel \
  python3 tests/e2e/sweep_vm.py u2404:deb noble-server-cloudimg-amd64.img BINARY OUTDIR
```

```bash
PROXY=http://10.0.2.2:PORT EXTRA_CA=/path/to/proxy-ca.crt CTRLPANEL_VM_SEED=seed.iso CTRLPANEL_VM_PASSWORD=ctrlpanel \
  CTRLPANEL_WORK_ISO=1 python3 tests/e2e/sweep_vm.py alma9:rpm AlmaLinux-9-GenericCloud.qcow2 BINARY OUTDIR \
  kernel controls disks raid mac smart temps netdisk shares
```

- `compat.sh` starts each image with `sleep infinity` (no systemd, most tools missing), so every
  fallback path runs; `IMAGES="..."` picks other images.
- `sweep.py` boots each distribution in a privileged Docker container whose PID 1 is
  `sweep-boot.sh`: it installs the packages the suites need (OpenSSH, cron, nginx, haproxy, ufw
  or firewalld, sysstat, autofs, D-Bus...), then the ones only some suites use, one at a time
  where the distribution packages them (restic, borgmatic, rsnapshot, flatpak, ostree, zsh, fish;
  rpm-build and createrepo_c), moves itself into a cgroup2 directory of its own and a cgroup
  namespace rooted there, then starts systemd. On a cgroup v1 host every container that mounts
  cgroup2 sees the same root, and two systemds sharing it stop each other's units. Each suite
  then runs as a transient service of that systemd (`systemd-run --wait --pipe`), as an
  administrator's shell would: a process `docker exec` starts sits outside the container's
  cgroups, where systemd 257's logind refuses it ("Protocol driver not attached"). The two suites in
  `OUTSIDE` run in the container's files and network, but with the process numbers of the machine
  (nsenter, unshare and /proc mounted anew), one at a time. The suites run
  in `COMMON`'s order, then the family's own (`EXTRA`), then `e2e-upgrades.sh` last (`LAST`: it
  installs every pending update, which `upgrades_ui.py` and `e2e-rpm.sh` read). A suite whose tool
  the distribution doesn't package is skipped with the reason (`NEEDS`: restic, flatpak), so is a
  pyte suite on Python before 3.8 (AlmaLinux and Rocky 8 get AppStream's python3.12 beside their
  3.6, which runs those suites there), and one that exits 0 saying there is nothing to test here.
  `ARGS` gives a suite its arguments by family (`e2e-fwrules.sh` ufw or firewalld) and `PRE`/`POST`
  what it needs set up (a firewall in charge for `e2e-fw-edit.sh`). The command line matrix runs
  as root and as nobody too. Results go to `OUTDIR/results.json` and `results.md`, each suite's
  output to `OUTDIR/NAME/SUITE.log`; run it again on the same OUTDIR to resume (`FORCE=1` reruns
  finished distributions, `SUITES="a b"` only those).
- `sweep_vm.py` runs the suites that need a kernel of their own (disks and LVM, RAID, btrfs,
  AppArmor or SELinux, kernel modules, troubleshooting, the rootkit scan and its views and
  footholds, temperatures, SMART, NBD and iSCSI, shares, network interfaces, the console keyboard and
  packages from a mirror, the controls and auditd's rule sets) in a
  QEMU guest through `qemu_vm.py`: it prepares a guest from a cloud image once (the packages,
  through the proxy, with apt pointed at https), then boots a fresh overlay per group with the
  blank disks or ACPI tables the group needs. A guest whose kernel has no 9p (the RHEL family)
  gets the work folder as a read-only CD (`CTRLPANEL_WORK_ISO=1`), and no btrfs group (RHEL's
  kernels have no btrfs). The kernel group reboots between the rootkit views and the footholds:
  the kernel keeps the eBPF stand-in's `bpf_probe_write_user` warning, which the footholds'
  clean-system scan rightly flags.

Not in the sweep, by design: the suites that test a tool rather than a distribution, which ran
on each tool's own systems when written (the five network tools' `e2e-net.sh`, `e2e-net6.sh`,
`e2e-routes.sh`, `e2e-bridges.sh`, `e2e-nat.sh`; `sweep_vm.py` has them in its group `net`), and those
that need a second machine or real servers (`e2e-logfwd.sh` and its collector, `e2e-ldap.sh` and its
directory, the apps labs, `e2e-repos.sh`'s third-party mirrors).

### Results (2026-12-26, 0.6.6: installing, updating, guides and pictures)

| What | Result |
|---|---|
| `e2e-get.sh live 0.6.4 0.6.5` on nine distributions, with the published files | 411 passed, none failed; without a network 42 |
| `e2e-deploy.sh` on Ubuntu 24.04, AlmaLinux 9 and Arch | 189 passed, none failed |
| `bootstrap.sh`, the line that builds from source, on a bare Ubuntu 24.04, and once more as an update | installed and updated, the panel opens |
| The Arch package with `makepkg` as an ordinary user, installed with `pacman -U`, removed with `pacman -R` | 1,145 unit tests passed, the history stays |
| Ansible (install, again, update, a changed binary, no binary, removal), the cloud-init script, the SSH loop with an update | as written in DEPLOY.md |
| `e2e.sh`, `e2e-manage`, `-sshkeys`, `-settings`, `-investigate`, `-checks`, `-persist`, `-hooks`, `-keep`, `settings_ui`, `investigate_ui` on nine distributions | 5,292 passed, none failed |

Installing was tried by hand and by two independent readers, who found 22 things in the first version of
`get.sh`; each has a test. Not tried: Proxmox VE itself (`pct`), doas, cloud-init as a whole, and a machine
where `/usr` can't be written (rpm-ostree).

What only a real run showed: makepkg runs the unit tests as user 1000, whom one of them took for somebody else;
sudo on RHEL and its rebuilds doesn't look in `/usr/local/bin`; and a profile that turned the firewall on lost
it again after 195 seconds, because the question whether to keep it was never asked.

### Results (2026-12-25, after 0.6.4: what was left open)

Eleven small findings were open when 0.6.4 went out. Each has a test now that fails on the code of 0.6.4. The fixes
were checked independently, round after round, each time on real systems and by harnesses that compare with 0.6.4
and with what sudo, sshd, Samba and pacman really do. That was worth it: the first versions of the fixes made things
worse than they had been in several places (a silent last-administrator check, private keys in the archive), and none
of that went into a release.

| What | Result |
|---|---|
| `e2e.sh`, `e2e-manage`, `-sshkeys`, `-settings`, `-investigate`, `-checks`, `-persist`, `-hooks`, `-keep`, `settings_ui`, `investigate_ui` on nine distributions | 5,292 passed, none failed; the first five again with the final build: 3,362 passed, none failed |
| The last administrator: 301 sudoers files, about 1,600 answers each on Ubuntu 24.04, AlmaLinux 9 and Ubuntu 26.04 with sudo-rs, against what `sudo` lets the accounts do | no change that locks everybody out goes without a word; in odd cases a warning where 0.6.4 had none |
| The same in everyday setups on Ubuntu 24.04, AlmaLinux 9 and Ubuntu 26.04 with sudo-rs, 873 answers | the same as 0.6.4's |
| sudo's log lines, random ones in the forms of sudo and sudo-rs, whole and split, 11,000 | none shows more than with 0.6.4; in 1,500 whole lines of sudo-rs 4 passwords are shown, where 0.6.4 showed 571 |
| 7,985 files with private keys in several dozen notations, `investigate collect` | none is copied that 0.6.4 left out |
| Rollbacks: random sequences of changes and edits by hand, one change rolled back, on Ubuntu, Fedora and Arch | nothing lost or back without a word; later settings stay in more cases than with 0.6.4 |
| 119 ordinary changes in a row on the same three, rolled back from the newest to the oldest | every file as before, to the byte, and no false warning |

What only real systems showed: sudo-rs passes over a whole line for one setting it doesn't know, and says so with file
and line, which is what the panel goes by now; `sudo -l -U` names the wrong target user where `runas_default` is set for
some; and sudo-rs logs a command without any quotes, so that only `sh -c` tells which of them were some.

Left as it is, on purpose: where nobody can tell which lines of a file are a change's, a rollback puts the old file back
with a yellow warning and keeps the edited one; and passwords that a program gets in a way of its own (`printf '%s'`,
a variable set before) are not recognised in a command line. No such list is complete.

### Results (2026-12-25, fourth pass)

`sweep.py`'s suites on nine distributions, among them the new ones for System settings and Investigate:

| Distribution | systemd | Suites | Checks passed | Failed |
|---|---|---|---|---|
| Debian 12 | 252 | 30 | 1,192 | 0 |
| Debian 13 | 257 | 30 | 1,194 | 0 |
| Ubuntu 24.04 | 255 | 31 | 1,201 | 1 |
| Ubuntu 26.04 | 259 | 31 | 1,203 | 0 |
| AlmaLinux 8 | 239 | 32 | 1,135 | 0 |
| AlmaLinux 9 | 252 | 32 | 1,133 | 0 |
| AlmaLinux 10 | 257 | 32 | 1,134 | 0 |
| Fedora 44 | 259 | 33 | 1,180 | 0 |
| Arch | 263 | 30 | 1,150 | 0 |

The command-line matrix passed on all nine, 428 cases as root and 427 as an ordinary user. AlmaLinux 9 and 10
and Ubuntu 24.04 ran every suite with the final build. The other six ran them with the build before the last
fixes, and again with the final one what those touched: `e2e.sh`, the suites for accounts and packages, reports,
the performance history, persistence, SSH keys, settings, Investigate and dry runs, and three of the panel's.

The one that failed is `upgrades_ui.py`, which expects no update beside the one it holds: Ubuntu had three newer
packages than the test image, and the panel offered them.

| Elsewhere | Result |
|---|---|
| Fedora 44 in QEMU, SELinux enforcing: `e2e-settings.sh`, `e2e-investigate.sh`, `investigate_ui.py` | 81, 93 and 37 passed, none failed |
| `popup_audit.py`, every section: 1 to 0 on Ubuntu 24.04, the others on AlmaLinux 9 | 1,065 passed; one title flagged, that of a file that is named `installed` |
| `ui_click_test.py`, every section | 1,325 actions, each with a reaction but one: a page read again that was the same |
| `ref_urls.py` | 455 addresses on 27 sites: 453 open, 2 refuse scripts, none is gone |
| Unit tests, clippy, the oldest compiler | 1,140 passed, no finding |

What only real systems showed: several quick changes in ten seconds left SSH, or journald and with it every
login, waiting, as systemd refuses to start a unit that often (every restart clears that count first now);
journald's hardening had no effect beside Ubuntu's `syslog.conf`; sudo writes the quotes of `sh -c '...'` in
its own way, so passwords in such commands stood in the time line; and a sweep of a full `/usr/local` on a cold,
slow disk takes three minutes on GitHub's machines, where a warm one takes twenty seconds.

Each round of changes was then reviewed independently, five times in all, until what the reviews found was
small: 72, 57, 35, 30 and 10 findings, most of them reproduced on a real system before they were fixed. Eleven
small ones were open when 0.6.4 went out; the section above says what became of them.

Not run in this pass: the disks, RAID, btrfs, SMART, iSCSI and share suites in guests of their own (their code
didn't change since the third review; the rollback they share with everything else did, and is covered above),
`e2e-controls.sh`, and a real EFI partition.

### Results (2026-12-24, third review)

`sweep.py`'s suites on nine distributions, for the first time in containers that reach the package mirrors:
what failed in every run before (installing, removing, upgrading, holding a package) passes.

| Distribution | systemd | Suites | Checks passed | Failed |
|---|---|---|---|---|
| Debian 12 | 252 | 27 | 969 | 0 |
| Debian 13 | 257 | 27 | 970 | 0 |
| Ubuntu 24.04 | 255 | 28 | 979 | 0 |
| Ubuntu 26.04 | 259 | 28 | 980 | 0 |
| AlmaLinux 8 | 239 | 29 | 914 | 0 |
| AlmaLinux 9 | 252 | 29 | 913 | 0 |
| AlmaLinux 10 | 257 | 29 | 914 | 0 |
| Fedora 44 | 259 | 30 | 959 | 0 |
| Arch | 262 | 27 | 931 | 0 |

The command-line matrix passed on all nine, 378 cases as root and 377 as an ordinary user, with names that
aren't there on every command that takes one. Suites that failed because the test itself was behind (a wait
of 185 s for a timer that now takes 195, a package database's cache file, too short a wait in an emulated
guest) were corrected and run again.

`sweep_vm.py`, in QEMU guests with kernels of their own (checks passed; none failed):

| Group | Debian 12 (6.1, AppArmor) | Ubuntu 24.04 (6.8, AppArmor) | Fedora 44 (6.19, SELinux enforcing) |
|---|---|---|---|
| Disks, LVM (`disks`) | 157 |  | 157 |
| RAID (`raid`) | 61 |  | 58 |
| btrfs (`btrfs`) | 55 |  | 61 |
| SMART (`smart`) | 68 |  | 68 |
| Temperatures (`temps`) | 36 |  | 36 |
| iSCSI, NBD (`netdisk`) | 69 |  | 69 |
| NFS, Samba (`shares`) | 98 |  | 98 |
| AppArmor or SELinux (`mac`) | 70 | 84 | 87 |
| Network (`net`) |  | 186 | 91 |
| Keyboard, packages (`system`) | 56 | 55 | 54 |
| Kernel, rootkit scan, checks (`kernel`) | 203 |  | 197 |

New there: network interfaces with IPv6, bonds and bridges (`net`), the console keyboard and accounts
with a real package mirror (`system`), and AppArmor modes rolled back after a rule was learned, with
Ubuntu 24.04's unconfined profiles. What only the guests found: IPv6 switched back on never came up on
Ubuntu 24.04 with netplan beside NetworkManager; the safety timer undid a slow change under an open
question, and "keep" then said kept; dnf's first query of the day was stopped after 30 seconds and the
search said nothing was found; marked kernel modules couldn't be acted on while the scan still ran.

`e2e-repos.sh` against the vendors' own servers, on all nine: every key and repository the catalog offers,
but for two. Redis had replaced its key eight days before (both new ones are pinned now), and Plex's can't be
imported by the rpm of the RHEL 8 releases (no longer offered there).

The disk suite has two new cases: a file system, swap or LVM straight on a disk gets no new table, and what is
unmounted comes back with its options and its btrfs subvolume.

Screens: `popup_audit.py` on Ubuntu 24.04 (every section) and AlmaLinux 9 (four), `popup_audit_user.py`
on Debian 12: 2,312 checks. `ui_click_test.py`: 1,271 actions, each with a reaction, the focus now moved into
the section first (it had taken that move for one). The PAM walk agrees with the machine's own libpam on
200,000 random stacks, and the script reader took 180,000 random scripts.

Not run: `e2e-controls.sh` (AIDE builds and checks its database, well over an hour under emulation), and a
real EFI partition.

### Results (2026-12-24, second review)

`sweep.py`'s suites with the new binary and with 0.6.1, on nine distributions, in containers without a
network, so what needs a mirror or an installed kernel fails with either. No suite does worse than
with 0.6.1, and none has fewer checks.

| Distribution | systemd | Suites | Checks passed | Failed, with 0.6.1 too | Failed with 0.6.1 only |
|---|---|---|---|---|---|
| Debian 12 | systemd 252 | 27 | 900 | 1 | |
| Debian 13 | systemd 257 | 27 | 901 | 1 | 11: `e2e-upgrades.sh` 8 (apt 3's output misread), `e2e-interrupt.py` 3 (a busy machine) |
| Ubuntu 24.04 | systemd 255 | 27 | 907 | 3 | |
| Ubuntu 26.04 | systemd 259 | 27 | 908 | 3 | 6: `e2e-upgrades.sh` |
| AlmaLinux 8 | systemd 239 | 29 | 817 | 30 | |
| AlmaLinux 9 | systemd 252 | 29 | 823 | 23 | |
| AlmaLinux 10 | systemd 257 | 29 | 824 | 23 | |
| Fedora 44 | systemd 259 | 29 | 856 | 30 | |
| Arch | | 27 | 853 | 11 | |

`e2e.sh` had turned root logins off while the only other admin had no password for sudo: it now
checks that this is refused. The command-line matrix passed on all nine (300 cases as root, 299 or 300 as
nobody). `popup_audit.py` on Ubuntu 24.04, every section, and on
AlmaLinux 9 (four sections), and `popup_audit_user.py` on Debian 12, every section: 2,224 checks,
none failed. On one machine: `ui_click_test.py` 1,389 actions, each with a reaction; `popup_test.py` 51;
`status_links_ui.py` 10; `tab_latency.py` 127, the slowest 0.17 s; `tui_fuzz.py` 6 sessions as root
and 6 as nobody; the fuzz tests at ten times their usual number of cases.

Not run: the QEMU suites (AppArmor and SELinux in force, LVM, RAID, real network cards).

### Results (2026-12-23, security and performance review)

`sweep.py` with the release binary (`release.sh`) and with the one from before the review, in the
same containers without a network, so what needs a mirror fails in both. No suite's count differs.

| Distribution | systemd | Suites | Checks passed | Failed, with either binary |
|---|---|---|---|---|
| Ubuntu 24.04 | systemd 255 | 25 | 983 | 1: installing a package (no mirror) |
| Debian 12 | systemd 252 | 25 (11 with the old binary) | 983 | 1: the same |
| AlmaLinux 9 | systemd 252 | 26 | 908 | 13: the same, and 12 of `e2e-rhel-checks.sh` that need installed kernels |

The command-line matrix (300 cases as root, 299 as nobody) passed on all three. Not run: the popup
audits, the other distributions, the QEMU suites.

On one machine, without a container: `ui_click_test.py` 1,389 actions, each with a reaction (it had
been trying 18 since the key bar got its box); `popup_test.py` 51; `status_links_ui.py` 10;
`tui_fuzz.py` 6 sessions as root and 6 as nobody; the fuzz tests at twenty times their usual number of
cases. The terminal panel (F12) with `yes` running for 8 seconds: 47 MiB, Ctrl-C answered in 0.09 s;
before, 528 MiB and growing, Ctrl-C and q never answered.

### Results (2026-12-23)

`sweep.py` on main as of #137, every suite: both popup audits (as root and as nobody) and the
latency check included. 460 suites and 57,583 checks, none failed once the fixes below were in.
The command-line matrix counts as two suites. Debian, Ubuntu and Fedora 41 ran first on main
before #137. On #137's build they then ran `e2e-apps.sh`, `e2e-manage.sh`, `e2e-startup.sh` and
`popup_audit_user.py` again, and the other nine ran `e2e-startup.sh` and `popup_audit_user.py`
again.

| Distribution | systemd | Suites | Checks passed | Skipped |
|---|---|---|---|---|
| Debian 12 | systemd 252 | 30 | 3,846 |  |
| Debian 13 | systemd 257 | 30 | 3,860 |  |
| Ubuntu 22.04 | systemd 249 | 30 | 3,875 |  |
| Ubuntu 24.04 | systemd 255 | 30 | 3,872 |  |
| Ubuntu 26.04 | systemd 259 | 30 | 3,875 |  |
| Fedora 41 | systemd 256 | 32 | 3,868 |  |
| Fedora 44 | systemd 259 | 32 | 3,899 |  |
| AlmaLinux 8 | systemd 239 | 31 | 3,829 | e2e-backups.sh (restic isn't packaged here) |
| AlmaLinux 9 | systemd 252 | 31 | 3,829 | e2e-backups.sh (restic isn't packaged here) |
| AlmaLinux 10 | systemd 257 | 31 | 3,843 | e2e-backups.sh (restic isn't packaged here) |
| Rocky 8 | systemd 239 | 31 | 3,822 | e2e-backups.sh (restic isn't packaged here) |
| CentOS Stream 9 | systemd 252 | 31 | 3,805 | e2e-backups.sh (restic isn't packaged here) |
| CentOS Stream 10 | systemd 257 | 31 | 3,804 | e2e-backups.sh (restic isn't packaged here) |
| Amazon Linux 2023 | systemd 252 | 31 | 3,752 | e2e-backups.sh (restic isn't packaged here) |
| Arch | systemd 262 | 29 | 3,804 | e2e-autofs.sh (autofs is only in the AUR) |

Fixed on the way:
- **A keep timer put a file back in place, not whole (#137).** `e2e-apps.sh` on Fedora 44 passed
  29 of 30: its check read sshd_config just as the lockout guard's timer put it back.
  `cp -p ORIG FILE` truncates the file and writes it again, so a reader (sshd starting, the
  check) could find it empty or half written, and a crash between the two left it that way. The
  restore now copies to a temporary file beside the original, with its mode, owner, timestamps
  and SELinux label (`chcon --reference`). It syncs the copy and renames it over the original, so
  a reader sees the old file or the new one. In a race test of 1,500 restores with a reader
  looping, the old restore gave 77,689 torn or missing reads out of 1,105,926; the new one gave 0
  out of 2,241,414. `e2e-apps.sh` and `e2e-net.sh` now check that the file comes back whole, with
  its mode and nothing left beside it. `e2e-selinux.sh` checks that it keeps its label (below).
- **The speed test's loaded latency missed deep queues (#138).** `e2e-netdiag.sh` passed 42 of
  44. On the lab's 50 Mb/s link with a 400 ms queue, the speed test reported 13 ms of loaded
  latency while the router's queue held about 240 ms. Three causes:
  - A batch of four probes counted only if it fit whole in a round's steady part, and the
    fallback took every probe.
  - A round's tail ran on after its first transfer finished, while the others waited out a loss
    and the queue drained.
  - Back-to-back probes come back many times a second from an empty queue and few from a full
    one.
  
  A probe now counts on its own: from 0.75 s into a round, until the round's first transfer
  finishes, and while the interface moves at least half its best rate. The median is weighted by
  the time each probe stands for, up to 250 ms. In 13 lab runs the 400 ms queue read 209 to
  283 ms and the 5 ms queue 13.2 to 22.5 ms. `e2e-netdiag.sh` passed 44 of 44, three times.
- **cron jobs on Arch write to a /tmp of their own.** `e2e-startup.sh` on Arch passed 73 of 76:
  cron never seemed to run alice's jobs, although the journal showed them run each minute.
  cronie 1.8.0's unit, which Arch ships, runs crond with `PrivateTmp=yes`; 1.7.2's had none of
  that hardening ([1.8.0](https://github.com/cronie-crond/cronie/blob/cronie-1.8.0/contrib/cronie.systemd)).
  The jobs' marker files therefore went to crond's private /tmp. The markers now go in alice's
  home (the unit has `ProtectHome=no`). With that, Arch passed 76 of 76, and the cron section
  passes on all 15. The panel's own cron handling was right all along: the turn-off, the
  rewrite (cron reloaded it each time) and the rollback.

The rest:
- **Unit tests:** 668 passed, 3 ignored. The fuzzer at 200 times its scale passed 5 of 5 in 45
  minutes with no panic: 800,000 parser texts, 400,000 container JSON documents, 24,000 random
  file trees, 80,000 packets, 60,000 capture files, 60,000 MaxMind DB files and 60,000 RDAP
  answers.
- **Network labs** (privileged Debian 12 containers):
  - `e2e-netmon.sh` 32 of 32;
  - `e2e-netegress.sh` 43 of 43, `egress_ui.py` 21 of 21;
  - `e2e-netcap.sh` 55 of 55, `capture_ui.py` 23 of 23;
  - `e2e-netdiag.sh` 44 of 44 on #138's build, three times.
- **`e2e-netdiag-cli.sh`** on all 15 sweep distributions, #138's build: 99 of 99 each, as root
  and as nobody.
- **`geo_ui.py`:** 32 of 32.
- **`whois-live.sh`:** 49 of 50, twice. registro.br answered 403 once to the panel and once to
  the script's own reference fetch. Plain curl to the same URL got 403 on 4 of 12 requests, with
  curl's User-Agent and a browser's alike, so the registry was throttling this address; the
  client wasn't at fault.
- **`e2e-net.sh`** in booted Ubuntu 24.04 Docker containers, on main before #137 and on #137's
  build:
  - netplan with NetworkManager: 48 of 48;
  - ifupdown: 14 of 14, once Docker's default route was removed. ifupdown's
    `ip route add default` fails with "File exists" where a default route is set already;
    the systemd-nspawn `--private-network` lab above has none.

VM groups (`sweep_vm.py`) on #138's build, which is main as of #138: every group, with Debian 12
and Fedora 44 run side by side. Each guest was prepared afresh from its cloud image, and each
group ran in a fresh overlay. A cell lists the checks passed per step, as in the 2026-12-14 table;
the kernel group's tuning steps are new since then. 2,052 checks, none failed in the end.

| Guest | kernel | btrfs | controls | disks | raid | MAC | smart | temps | netdisk | shares |
|---|---|---|---|---|---|---|---|---|---|---|
| Debian 12 (6.1, systemd 252, AppArmor) | modules 44, 5, 9; troubleshoot 19, 6; tuning 16, 2; rootscan 22, 7; checks 22; rootkit views 27, footholds 24 | 35, 17 | 31, 47, 131 | 130, 18 | 47, 14 | 41, 6, 2, 12, 9 | 57, 11 | 23, 13 | 42, 7, 20 | 52, 11, 26, 9 |
| Fedora 44 (6.19, systemd 259, SELinux enforcing) | modules 42, 5, 9; troubleshoot 19, 6; tuning 16, 2; rootscan 20, 7; checks 20; rootkit views 27, footholds 24 | 41, 17 | 46 with `--stig`, 47, 126 | 130, 18 | 44, 14 | 61, 18, 8 | 57, 11 | 23, 13 | 42, 7, 20 | 52, 11, 26, 9 |

- **A keep timer keeps the file's SELinux label.** `e2e-selinux.sh` has a new section for #137:
  - sshd_config is labelled sshd_key_t, which a new file in /etc/ssh would not get (etc_t);
  - `apps edit sshd` changes it, and the session is killed while the lockout guard waits;
  - the guard's timer is then fired.

  The first run passed 60 of 61: "the timer put the file back" failed, and the test was at
  fault. systemd-run makes a `Type=simple` service
  ([systemd-run(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html)),
  so `systemctl start` returned as soon as the timer's shell started, and the check compared the
  file before the restore had run. The section now waits for the service to finish, as
  `e2e-net.sh` waits for its file. Rerun in a fresh guest, it passed 61 of 61:
  - the file came back whole, still sshd_key_t, with its mode;
  - nothing was left beside it;
  - `sshd -t` and the service were fine;
  - there were no AVC denials.
- Fedora's MAC suite counts 61 against 52 before: the nine checks of that section.
- Fedora's controls panel test counts 47, as Debian's does. fail2ban installs there now (see the
  #117 rerun under 2026-12-14), and `controls_ui.py` walks fail2ban's pages only where it is
  installed.

### Results (2026-12-19)

`sweep.py` on main as of #124, every suite but the two popup audits (they ran on all 15 just
before, under "What every screen says"), the latency check included: 415 suites, 24646 checks,
none failed once the fix below was in. The command-line matrix counts as two suites (root and
nobody); AlmaLinux and Rocky 8 now run the pyte suites through python3.12.

| Distribution | Suites | Checks passed | Skipped |
|---|---|---|---|
| Debian 12 | 27 | 1679 | |
| Debian 13 | 27 | 1680 | |
| Ubuntu 22.04 | 27 | 1679 | |
| Ubuntu 24.04 | 27 | 1680 | |
| Ubuntu 26.04 | 27 | 1681 | |
| Fedora 41 | 29 | 1660 | |
| Fedora 44 | 29 | 1660 | |
| AlmaLinux 8 | 28 | 1617 | e2e-backups.sh (restic isn't packaged here) |
| AlmaLinux 9 | 28 | 1616 | e2e-backups.sh (restic isn't packaged here) |
| AlmaLinux 10 | 28 | 1617 | e2e-backups.sh (restic isn't packaged here) |
| Rocky 8 | 28 | 1617 | e2e-backups.sh (restic isn't packaged here) |
| CentOS Stream 9 | 28 | 1606 | e2e-backups.sh (restic isn't packaged here) |
| CentOS Stream 10 | 28 | 1607 | e2e-backups.sh (restic isn't packaged here) |
| Amazon Linux 2023 | 28 | 1615 | e2e-backups.sh (restic isn't packaged here) |
| Arch | 26 | 1632 | e2e-autofs.sh (autofs is only in the AUR) |

Fixed on the way:
- **`upd-pending-security` on AlmaLinux 8, 9 and 10** (`e2e-rpm.sh`): after its fix installed the
  security update, the check still didn't pass, though nothing security-related was left. With
  updates waiting and no advisory for any of them, it said no repository here publishes
  advisories ("CentOS Stream ships none") and warned: it asked dnf only for the advisories of the
  waiting updates, and a bugfix the distribution issued none for (AlmaLinux's tzdata) was enough,
  while the metadata held 817. It now asks for every advisory (`updateinfo list --all`). Reproduced
  on AlmaLinux 8 by downgrading tzdata: warn before, pass now; CentOS Stream 9, whose metadata has
  none, still warns. `e2e-rpm.sh` again on the three, in fresh containers: 21 of 21 each.

### Results (2026-12-14)

`compat.sh --fuzz`: the 19 images in its list, each 300 of 300 command-line cases as root and as
nobody, the fuzzer 6 of 6.

`sweep.py`: 20929 checks, none failed, the suites the fixes below touch run again on the final
build. Each distribution ran `COMMON`, its family's suites and `e2e-upgrades.sh`, and the
command-line matrix as root (300 cases) and as nobody (299), counted as two suites:

| Distribution | systemd | Suites | Checks passed | Skipped |
|---|---|---|---|---|
| Debian 12 (bookworm) | systemd 252 | 25 | 1442 |  |
| Debian 13 (trixie) | systemd 257 | 25 | 1443 |  |
| Ubuntu 22.04.5 LTS | systemd 249 | 25 | 1442 |  |
| Ubuntu 24.04.5 LTS | systemd 255 | 25 | 1443 |  |
| Ubuntu 26.04.1 LTS | systemd 259 | 25 | 1444 |  |
| AlmaLinux 8.10 (Cerulean Leopard) | systemd 239 | 23 | 1299 | e2e-backups.sh (restic isn't packaged here); e2e-interrupt.py (pyte needs Python 3.8); settings_ui.py (pyte needs Python 3.8); sshkeys_ui.py (pyte needs Python 3.8) |
| AlmaLinux 9.9 (Chartreuse Bobcat) | systemd 252 | 26 | 1379 | e2e-backups.sh (restic isn't packaged here) |
| AlmaLinux 10.3 (Mauve Lion) | systemd 257 | 26 | 1380 | e2e-backups.sh (restic isn't packaged here) |
| Rocky Linux 8.10 (Green Obsidian) | systemd 239 | 23 | 1299 | e2e-backups.sh (restic isn't packaged here); e2e-interrupt.py (pyte needs Python 3.8); settings_ui.py (pyte needs Python 3.8); sshkeys_ui.py (pyte needs Python 3.8) |
| CentOS Stream 9 | systemd 252 | 26 | 1369 | e2e-backups.sh (restic isn't packaged here) |
| CentOS Stream 10 (Coughlan) | systemd 257 | 26 | 1370 | e2e-backups.sh (restic isn't packaged here) |
| Fedora Linux 41 | systemd 256 | 27 | 1423 |  |
| Fedora Linux 44 | systemd 259 | 27 | 1423 |  |
| Amazon Linux 2023.12.20261204 | systemd 252 | 26 | 1378 | e2e-backups.sh (restic isn't packaged here) |
| Arch Linux | systemd 262 | 24 | 1395 | e2e-autofs.sh (autofs is only in the AUR) |

restic is in EPEL on the RHEL family, which the sweep leaves off (`e2e-backups.sh` ran on
AlmaLinux 8 with EPEL when it was written); `upgrades_ui.py` runs on Debian and Ubuntu.

AlmaLinux and Rocky 8 again, on main as of #116 with python3.12 from AppStream running the pyte
suites: 27 suites each, none failed, only `e2e-backups.sh` skipped (restic). AlmaLinux 8 passed
2039 checks and Rocky 8 2038. That is the table's 1299 plus the four suites that skipped before:
`popup_audit.py` (652 and 651 screens), `e2e-interrupt.py` (28), `settings_ui.py` (35) and
`sshkeys_ui.py` (25).

What the sweep found, fixed with it:

- **Ubuntu 26.04 keeps a package back even in a full upgrade.** Its apt 3.2.1 runs the 3.0 solver
  by default (`APT::Solver "3.0"`), which won't remove a package installed by hand to upgrade
  another, where the classic solver (`--solver internal`, still Debian 13's) does. The full
  upgrade's preview said "(a hold or a conflict)"; it now dry-runs installing the kept-back
  packages by name and names what that removes, which of those were installed by hand, and
  `ctrlpanel pkg install NAME`.
- **`pkg install` didn't say what apt removes.** `apt-get install -y` removes a package the new
  one Breaks or Conflicts with without asking; the preview listed only what it installs. It now
  says first what goes, and that a rollback doesn't bring it back.
- **The RHEL family's security-update fix said "applied" while an update was left.** `dnf upgrade
  --security` skips an update it can't install for a dependency problem and exits 0 (Amazon
  Linux 2023 with ostree: ostree requires `/usr/bin/gpgv2`, which held gnupg2-minimal back). The
  fix now checks afterwards and fails naming what dnf skipped; what it installed stays.
- **The rootkit scan's kernel log reader** stopped at a record it couldn't parse; it now skips it.
  (The kernel writes each record's header itself, so no program can make one unparsable; the
  reader just doesn't depend on that.)
- Test fixes: Arch's flatpak ships Flathub (adding it again is refused, as it should be); Debian
  12's borgmatic package enables `borgmatic.timer` with no configuration (stor-backup-health
  rightly flags it) and 1.7.7 reads only the sectioned configuration; `e2e-rootkit-views.sh`
  compared `/dev/kmsg` records with dmesg's lines; `e2e-arch.sh` expected `pacman -Syu` where the
  plan is the keyring, then `pacman -Su`; `e2e-autostart.py` used Python 3.7's `capture_output`
  (the RHEL 8 family has 3.6); Amazon Linux 2023's image no longer ships vi; `e2e-rpm.sh` makes
  its own pending security update when none is pending.

`sweep_vm.py`, on one build of main as of #106 (#107 to #109 were merged after): each group runs in
a fresh overlay of the prepared guest. A cell lists checks
passed per step: the suite, then its panel test, then any further steps (the suite after a
reboot, auditd's rule sets, the share-health suite and its panel test). None failed.

| Guest | kernel | btrfs | controls | disks | raid | MAC | smart | temps | netdisk | shares |
|---|---|---|---|---|---|---|---|---|---|---|
| Debian 12 (6.1, systemd 252, AppArmor) | modules 44, 5, 9; troubleshoot 19, 6; rootscan 22, 7; checks 22; rootkit views 27, footholds 24 | 35, 17 | 31, 47, 131 | 130, 18 | 47, 14 | 41, 6, 2, 12, 9 | 57, 11 | 23, 13 | 42, 7, 20 | 52, 11, 26, 9 |
| Fedora 44 (6.19, systemd 259, SELinux enforcing) | modules 42, 5, 9; troubleshoot 19, 6; rootscan 20, 7; checks 20; rootkit views 27, footholds 24 | 41, 17 | 33 with `--stig`, 42, 126 | 130, 18 | 44, 14 | 52, 18, 8 | 57, 11 | 23, 13 | 42, 7, 20 | 52, 11, 26, 9 |
| Ubuntu 24.04 (6.8, systemd 255, AppArmor) | modules 43, 5, 9; troubleshoot 19, 6; rootscan 22, 7; checks 22; rootkit views 27, footholds 24 | 35, 17 | 35, 47, 136 | 130, 18 | 42, 14 | 41, 6, 2, 11, 9 | 52, 11 | 23, 13 | 42, 7, 20 | 52, 11, 26, 9 |
| AlmaLinux 9.9 (5.14, systemd 252, SELinux enforcing) | modules 44, 5, 9; troubleshoot 19, 6; rootscan 22, 7; checks 20; rootkit views 27, footholds 21 | no btrfs in the kernel | 37 with `--stig`, 47, 127 | 114, 18 | 44, 14 | 52, 18, 8 | 52, 11 | 23, 13 | 42, 7, 20 | 52, 11, 26, 9 |

Where the counts differ, the guest has less to stage; each was read from the suite's log:
- AlmaLinux 9's kernel has no btrfs. Its disks suite checks that btrfs is refused ("which this
  kernel can't mount") instead of formatting, growing and mounting it.
- AlmaLinux 9 turns io_uring off (`kernel.io_uring_disabled=2`), so the io_uring foothold is
  skipped.
- Ubuntu 24.04's cloud kernel (drivetemp is in linux-modules-extra) and AlmaLinux 9's have no
  drivetemp module, so loading it is neither offered nor tested.
- The checks suite has two apt-only repository-key cases: an entry without Signed-By, and a key in
  trusted.gpg.d that no package installed.
- Fedora 44's SELinux policy refuses the mount over `/proc/PID` that the rootscan suite stages to
  hide a process. The suite checks that refusal instead.

Fixed on the way, in the panel:
- **SMART with smartctl 7.2.** Its JSON has no `smart_support`, so support is now read from
  `smartctl -i`.
- **Formatting a file system the running kernel can't mount.** AlmaLinux 9 has no btrfs in its
  kernel, while EPEL ships mkfs.btrfs.
- **Troubleshoot's Pressure row where PSI is off.** EL 9's kernel is built with
  `CONFIG_PSI_DEFAULT_DISABLED=y`, so there is no `/proc/pressure` without `psi=1`.

Fixed on the way, in the tests:
- the overlay is never smaller than its image;
- dnf's mirrors are reached over https;
- the work CD is copied into each group's guest, not only the prepared one, and stamped so a new CD
  replaces the old;
- the LIO target is set up through targetcli where tgt isn't packaged (EL 9);
- `netdisk-servers.sh` no longer stops when targetcli has nothing to delete;
- the NVMe temperature comes from SMART where the kernel has no nvme hwmon sensor;
- the module is marked in modules_ui.py by name;
- AlmaLinux 9's ss path and io_uring setting are handled in the rootkit suites.

Two failures were the host's load, not the panel, and passed when rerun on a quieter host: Fedora
44's modules_ui.py (the wrong rows marked) and Troubleshoot's "no critical finding" (CPU pressure at
88% with four guests on four cores).

Debian 12's first share-health run, before #106, failed on two bugs that #106 fixed:
- A reconnect with the NFS server down ran `umount -f`, which took the mount off and then outlasted
  its time limit. That was counted as a failure.
- The Shares table cut "NOT ANSWERING, server down".

On that build all four guests pass both share-health suites, 26 and 9; the shares groups of Debian
12, Fedora 44 and AlmaLinux 9 were run again for this.

`settings_ui.py` waited for "Changed from the default", which the Kernel tuning report has only on a
real kernel. In a container the report says the settings are the host's. It now passes in both, 35
of 35 in an Ubuntu 24.04 container.

Again after #116, every group: Debian 12 on main as of #116, and AlmaLinux 9 on this branch. None
failed, and every count matched the table above. AlmaLinux 9's controls group needed two fixes
first. Its first runs skipped fail2ban ("the package repositories can't be reached here"), giving 25
and 42 checks instead of 37 and 47:
- **The proxy step lost its result.** It got two minutes right after boot under TCG, and its result
  was dropped, so dnf.conf kept no proxy. `sweep_vm.py` now retries it, checks the proxy is set, and
  records "proxy: not set" in the group's results when it isn't.
- **The panel gave dnf 30 seconds.** With the proxy set, the panel still refused: "the package
  repositories couldn't be read, so fail2ban can't be installed now: dnf: timed out after 30s".
  With expired metadata, `dnf list --available` first downloads each repository's, EPEL's
  included. In the guest that took 154 s. dnf queries that may refresh metadata now get the update
  check's 180 s: this one and the security check's `updateinfo` and `check-update`.

With both fixed, the group gave 37, 47 and 127 (fail2ban installed; the one skip is the
nginx-http-auth jail, with no nginx in the guest, as on Debian).

Fedora 44 and Ubuntu 24.04 again, on main as of #117, every group, both guests side by side: none
failed, and every count matched the table above, but three:
- **Fedora 44's controls suite gave 46, not 33.** fail2ban installs now. In the #106 run it was
  skipped ("the package repositories can't be reached here") through the same 30-second dnf limit
  as AlmaLinux 9's.
- **Ubuntu 24.04's `mac_ui.py` gave 12, not 11**, as Debian 12's did: one more check passes.
- **Fedora 44's auditd rule sets ran past their 40 minutes once.** The guest's kernel printed a
  register dump at emergency level, past `dmesg -n 1`: a soft lockup, most likely, with two TCG
  guests sharing the host. Only the dump's last 600 bytes were kept. The suite then passed in a
  fresh guest (126), and the whole controls group passed run alone (46, 47 and 126).
  `qemu_vm.py` now keeps everything a step printed when it runs out of time.

Debian 12 and AlmaLinux 9 again on main as of #125, after #117 to #125 (the latency fixes, the
references, the Change history and Flatpak screens without root, the systemd and advisory fixes):
every group on Debian 12 and the eight AlmaLinux 9's kernel has, both guests side by side, each
prepared afresh from its cloud image. None failed, and every count matched the table above. The
kernel group also runs Tuning now: 16 and 2 on both.

Fedora 44 and Ubuntu 24.04 on main as of #127 (Storage's tabs read in the background), every
group, side by side: none failed, every count as in the table above (Fedora 44's controls 46, 47
and 126, as after #117; Ubuntu 24.04's `mac_ui.py` 12), and Tuning 16 and 2 on both. Ubuntu
24.04's raid group didn't boot the first time: getty's "login:" came before cloud-init's last
lines, and `qemu_vm.py` matched it only at the end of the console output, so it waited out its
900 seconds. That guest was also left running, slowing every group after it. `qemu_vm.py` now
sends a newline after a quiet minute, so getty prints the prompt again, and `sweep_vm.py` stops a
guest it gave up on. The raid group again, with that: 42 and 14.

The Tuning screen on a real kernel (`e2e-tuning.sh` and `tuning_ui.py`) is in its own section below:
Debian 12 (perf_event_paranoid 3) and Ubuntu 24.04 (4).

## What every screen says

`popup_audit.py` reads every screen and popup as the panel shows it, in `--dry-run`, as root with
pyte. It visits each section and each sub-tab, and on each one presses Enter and `i` on the first
two rows, on a row a page down and on the last row. It reads each row once, so on a short table
the page-down and last rows are skipped where they are rows already read. A sub-tab it can't
reach with `v` fails: walking the one the panel stayed on instead would read that one again.

It then does the same on one row of each kind. It steps down the table (at most `AUDIT_SCAN`
rows, 400) and cuts each row at the header's column starts. Of the first four columns, it takes
the one with the fewest values (at least two, at most `AUDIT_KINDS`, 12), and opens the first row
of each value. At boot's masked unit, a login script off or on for every user, a cron job and a
periodic script, a third-party catalog entry: each opens other popups than the rows above it.
Where no column has so few values (names, PIDs), it opens 8 rows spread through the table
instead. `AUDIT_KINDS=0` walks as before.

A form or a plan is closed with Esc, never confirmed. Settings' rows are left alone, because Enter
there saves a preference at once.

Then it presses each of the view's own keys on its first row, and again on its last row where a
table has another row there (a stopped service, a disabled source, a package not installed: a
form starts from what the row is). The shell's keys, and Settings' section, are left alone. It judges what each key opens. A form is sent as it starts, and the
walker judges the plan preview it leads to, or the reason the form gives for refusing (listed
for review). A preview is closed and never applied: `y` is never pressed. If the panel exits
after a key, the walk stops there and fails.

Each screen fails on text no one should see:
- Rust debug output (`Some(`, `Ok(`, `Err(`, `{:?}`);
- a panic;
- a raw I/O error "(os error N)";
- an escape or replacement character;
- NaN.

Lines that name another package family's tools and not this one's (apt on Fedora, dnf on Debian)
are listed for review rather than failed: generic advice names both, and a file shown may say
anything. The report, every screen's text included, goes to `popup_audit.json` beside the binary.
`sweep.py` runs it on every distribution, with 90 minutes allowed.

```bash
python3 tests/e2e/popup_audit.py ./ctrlpanel 2 report.json
AUDIT_SECTIONS="34" python3 tests/e2e/popup_audit.py ./ctrlpanel    # Services and Startup only
```

`sweep.py` passes `AUDIT_SECTIONS`, `AUDIT_KINDS`, `AUDIT_SCAN` and `TAB_LIMIT` on to the suites
it runs, so one section can be walked on several distributions:

```bash
EXTRA_CA=/path/to/proxy-ca.crt AUDIT_SECTIONS=6 SUITES="popup_audit.py popup_audit_user.py" python3 tests/e2e/sweep.py BINARY OUTDIR deb12 fed44
```

A popup is noticed by the key bar changing. The selected row's name, at the key bar's right end,
is left out of that comparison: a move to another row changes it. Before that was left out, a
move to row 2 read as a popup opened, so row 2's `i` was judged on the plain screen.

First run (booted sweep containers, main as of #111): Debian 12 286 screens, Ubuntu 24.04 289,
Fedora 44 291, AlmaLinux 9 290 and Arch 284. None failed, and the review list held one row.
Reading the screens for softer trouble ("unknown", errors, "can't") found these, all fixed:
- **Security › auditd** said "the state needs root to read" when the panel ran as root. The cause
  was auditctl missing (Debian and Fedora images), or a container: the kernel answers audit
  requests only from the initial PID namespace. It now says which.
- **Clean-up's "Settings of removed packages"** said "Debian and Ubuntu only (dpkg)" on Fedora and
  Arch. It now says where those settings go instead: FILE.rpmsave (rpm) and FILE.pacsave
  (pacman).
- **Storage › Backups** said "to: unknown" for a borgmatic job with no configuration. It now says
  "nowhere yet: it has no configuration".
- **Startup › Boot** said "Boot loader unknown" in a container, which has none.
- **Storage › Disks** said "unknown (no sfdisk)". It now names the fdisk package.
- **The lsm= form** said "built in: unknown" where the kernel's config and securityfs can't be
  read. It now says so.
- **A masked service's detail** printed systemd-analyze's "is masked, cannot analyze".
- **On Arch**, pacman's "target not found" now adds that the package may be in the AUR.

With the action phase (main as of #112, then this branch's fixes), each walk comes to about 650 screens:

| Distribution | First run | With the fixes |
|---|---|---|
| Debian 12 | 649 | 649 |
| Ubuntu 24.04 | 652 | (not rerun) |
| Fedora 44 | 658 | 658 |
| AlmaLinux 9 | 656 | (not rerun) |
| Arch | 643 | 643 |

None failed, and the panel never exited. Reading the screens found these, all fixed:
- **`e` on a file that isn't there yet** (`/etc/auto.master` without autofs, `/etc/mdadm/mdadm.conf`
  without mdadm) showed "No such file or directory (os error 2)". It now opens the file empty,
  and saving creates it. Every status message also loses Rust's "(os error N)".
- **A form's reason for refusing** was cut to one line ("no network configuration tool found
  (netplan, NetworkManager,…"). It now wraps, up to 8 lines.
- **A removal apt or pacman refuses** ("pkgProblemResolver::Resolve generated breaks", "could not
  satisfy dependencies") now lists the installed packages that need the package (apt-cache
  rdepends, pacman's Required By). dnf already listed what it would take with it.
- **Three forms sent empty** read " isn't a block device here", " isn't a module name" and ": the
  server's host name…". They now name the field.
- **The iSCSI form** names this family's package (iscsi-initiator-utils on the RHEL family,
  open-iscsi elsewhere).
- **Packages' search and install-a-file prompts** name this system's tool and file type, not all
  three families'.

The forms refused as they start (about 40 a distribution) each name the field they need, or say
that nothing was changed.

Then on the sweep's other distributions (main as of #113; AlmaLinux 8 and Rocky 8 are left out
because pyte needs Python 3.8):

| Distribution | Screens |
|---|---|
| Debian 13 | 649 |
| Ubuntu 22.04 | 649 |
| Ubuntu 26.04 | 649 |
| Fedora 41 | 655 |
| AlmaLinux 10 | 659 |
| CentOS Stream 9 | 655 |
| CentOS Stream 10 | 653 |
| Amazon Linux 2023 | 656 |

None failed, and the review list stayed empty. Where a form refuses its defaults on some
distributions and not others, the reason is the system: only Arch has a network configuration
tool, autofs isn't installed on Arch, and Arch's Flatpak ships Flathub already. Two things read
wrong, both fixed:
- **AlmaLinux 10: a removal dnf refuses** read "the dry run fails: Error:". dnf puts the reason on
  the line after ("Problem: The operation would result in broken dependencies for the following
  protected packages: systemd"). A one-word heading is now joined to the line after it.
- **Amazon Linux 2023: the time zone** read "unknown". Its image copies /etc/localtime instead of
  linking it, so timedatectl names no zone. The panel now reads the zone from the file's TZif
  footer (UTC0 is UTC).

### How fast each view shows

`tab_latency.py` times what a key asks for: every section opened the first time and again, and
every sub-tab switch (`v`), from the key to the sidebar selecting it. It fails one over
`TAB_LIMIT` seconds (0.5). A command the panel runs on its UI thread when a view opens shows up
here, and in use as keys that land late: the popup audit's `v` went past Packages › Installed on
Ubuntu 22.04, because opening it ran `apt-mark showhold` there (a second, where apt keeps no
cache). The holds now load in the background. `tab_latency_user.py` runs it with the panel as
nobody, from root's state directory as `popup_audit_user.py` does. The sweep runs both, after
`popup_audit.py`.

```bash
python3 tests/e2e/tab_latency.py /work/ctrlpanel     # in a sweep container, with pyte on PYTHONPATH
```

On Ubuntu 22.04, main as of #121 took 1.07 to 1.29 s for Installed. The first run on all 15
sweep distributions (main as of #122) found one more over the limit: Services › Sockets, 0.54 s
on Fedora 41. Every Services tab ran `systemctl is-system-running` on the UI thread (a D-Bus
round trip, 30 ms on a quiet system); it now runs on the loader's thread before the unit list.
Tracing the panel's threads over a whole walk (`strace -f`, which thread starts each process)
found one more command there: Logs › Crashes ran `coredumpctl`, which searches the journal, and
now loads in the background. That left 9 processes on the UI thread in a walk, all small:
Storage's `systemctl` and `journalctl -n 1` queries for Automount, RAID, Backups and Shares,
and `uname -m` for the catalog. Storage now reads each tab's state (Volumes, Automount, RAID,
Btrfs, Backups, Network disks, Shares) on a loader's thread too, and says it is reading until it
arrives: traced on Debian 13, one process is left on the UI thread in a whole walk
(`dpkg --print-architecture`, for the catalog), 283 on loaders' threads. The panel tests that
drive those tabs pass as before (`backups_ui.py` 11 in a Debian 13 container; in the Debian 12
guest RAID 47 and 14, Btrfs 35 and 17, network disks 42, 7 and 20, shares 52, 11, 26 and 9,
disks 130 and 18), and the Storage walk 120 screens.

Then on all 15, as root and as nobody: 115 views each, none over 0.5 s. The slowest anywhere was
0.42 s (Security › Checks as nobody on AlmaLinux 10), then Storage › Backups (0.39 s, Ubuntu
24.04) and Packages on its first visit (0.36 s, AlmaLinux 9), with four containers running.

### Without systemd

The walk also runs where no systemd is PID 1 (a container started without it, a chroot): here,
in the development container, as root with `--dry-run`, main as of #123: 805 screens, none
failed. Three screens showed systemctl's own refusal: Services said only "offline", and the
popup of a unit (Startup › At boot, Scheduled) showed "System has not been booted with systemd
as init system (PID 1). Can't operate." under the unit file, with its state empty. Services now
says systemd isn't running here; the popup reads the unit file and its drop-ins from systemd's
unit directories, in its order, and says the state has none to show. Booted, nothing changes
(Debian 12, Services and Startup, 113 screens). Walked again without systemd: 92 screens, none
failed, no systemctl refusal left.

### As a person without sudo

`popup_audit_user.py` runs the same walk with the panel as uid 65534 (`popup_audit.py
--as-nobody`): read-only, the way someone without sudo uses it. The walker stays root and starts
the panel through setpriv, with a HOME of its own. It never accepts the offer to restart as root:
Esc keeps the panel read-only. `sweep.py` runs it only when `SUITES` names it. Where
`/var/lib/ctrlpanel` is missing (a fresh container), it first makes it root's alone (0700), as
it is once root has applied any change: without it the change history reads as empty to anyone,
and the walk never meets the refusal a person without sudo gets there.

```bash
EXTRA_CA=/path/to/proxy-ca.crt SUITES=popup_audit_user.py python3 tests/e2e/sweep.py BINARY OUTDIR deb12 fed44
```

Run on the five main distributions (main as of #114), then again with this branch's fixes:

| Distribution | First run | With the fixes |
|---|---|---|
| Debian 12 | 649 | 649 |
| Ubuntu 24.04 | 648 | (not rerun) |
| Fedora 44 | 655 | 657 |
| AlmaLinux 9 | 653 | (not rerun) |
| Arch | 641 | 641 |

None failed, and the panel never exited. Read-only, every change offers to restart as root
("Making changes needs root"), and most limits are worded the panel's way ("needs root", "run
ctrlpanel with sudo"). Fixed:
- **Fedora: firewalld read as not running.** As a normal user, `firewall-cmd --state` gets
  polkit's "Authorization failed" (exit 253). That read as "firewalld: installed, not running"
  and "no firewall manager is in charge", beside "firewalld.service: enabled, active", and
  `ctrlpanel fw` said to set a firewall up. The service's state answers now: "running (its
  state and rules need root to read)", and `ctrlpanel fw` says firewalld's rules need root.
- **The journal** showed journalctl's "No journal files were opened due to insufficient
  permissions" in the Journal, Sources and a unit's log. It now says the system journal needs
  root or the systemd-journal, adm or wheel group (journalctl(1)).
- **The firewall pane** added the tools' raw refusals ("Operation not permitted (you must be
  root)", "netlink: Error: cache initialization failed") under the line that already says the
  rules need root. Those are gone. With nothing read and no manager found, the summary no longer
  says none is in charge: ufw's own state needs root too.
- **The Rules tab's title** nested "(run ctrlpanel with sudo)" inside its own parentheses.

Then on the sweep's other distributions (main as of #115):

| Distribution | Screens |
|---|---|
| Debian 13 | 649 |
| Ubuntu 22.04 | 648 |
| Ubuntu 26.04 | 650 |
| Fedora 41 | 654 |
| AlmaLinux 10 | 656 |
| CentOS Stream 9 | 654 |
| CentOS Stream 10 | 652 |
| Amazon Linux 2023 | 655 |

None failed, the review list stayed empty, and no form refused on one distribution but not
another apart from the firewall's. Two messages were the tools' own, both now worded:
- **AlmaLinux 10: an upgrade's preview.** dnf 4.20 runs even its dry run only as root ("Error:
  This command has to be run with superuser privileges"). It now says dnf works out an upgrade
  only as root here. Fedora's dnf 5 answered a normal user.
- **Fedora 41: what a Flatpak remote offers.** Refreshing a system remote's summary goes through
  flatpak's system helper, which a normal user may not start ("Authorization error: The name is
  not activatable"). It now says listing it needs root here, with flatpak's reason after.

### A row a page down, the last row, and the RHEL 8 family

With the page-down and last rows (each read once), each view's keys on its last row, and
AlmaLinux and Rocky 8 running the walk through python3.12. This used main as of #116 plus this
branch's first two commits. Every walk is 170 to 210 screens longer than with the first two rows
alone (Debian 12 as root: 649 before, 824 now):

| Distribution | As root | As nobody |
|---|---|---|
| Debian 12 | 824 | 853 |
| Ubuntu 24.04 | 826 | 860 |
| Fedora 44 | 845 | 865 |
| AlmaLinux 8 | 834 | 852 |
| Rocky 8 | 833 | 852 |
| AlmaLinux 9 | 831 | 858 |
| Arch | 814 | 853 |

None failed. Fixed on the way:
- **Logs › Crashes on AlmaLinux and Rocky 8** showed coredumpctl's "invalid option -- 'n'".
  systemd 239 has no `-n`, so the list is now read without it where it is refused, and the newest
  200 are kept.
- **The repository catalog on Debian and Ubuntu** (a page-down row) said "the dnf repository's
  metadata isn't signed" for Falco, and the same for MySQL, Redis and Trivy. Zabbix and Netdata
  explained EPEL there. Those clauses now show on the RHEL family only.
- **Packages › Flatpak as nobody** (Fedora 44): what a system remote offers was refused (it needs
  root), and the reason sat in a table row, cut at 34 columns, with install still offered. The
  reason now fills the pane, and only Back is offered.
- **The key bar** (found reading the audit's key lists, not failed by it): in an 80x24 terminal it
  showed 6 of Startup's 13 keys and never help or quit. Only its first row keeps room for the
  selected row's name now. It takes three rows where the terminal has 30, and ends with "?  more
  keys" where the keys still don't fit.

### One row of each kind

With the row-of-each-kind walk on main as of #119. The walks as root used main's binary (this
branch changes the panel only where a person without sudo looks, and in the catalog's notes);
the walks as nobody used this branch's. Ubuntu 24.04, AlmaLinux 8 and 9 and Rocky 8 ran after,
on main as of #120, both walks on the same binary. Root's counts in brackets are the walk before
this one:

| Distribution | As root | As nobody |
|---|---|---|
| Debian 12 | 945 (824) | 907 |
| Ubuntu 24.04 | 950 (826) | 913 |
| Fedora 44 | 976 (845) | 933 |
| AlmaLinux 8 | 951 (834) | 917 |
| Rocky 8 | 948 (833) | 916 |
| AlmaLinux 9 | 954 (831) | 919 |
| Arch | 939 (814) | 888 |

None failed. The earlier counts as nobody aren't compared: where the panel's state directory was
root's alone, those walks never got past Security › Change history (the first item below).
Fixed on the way:
- **Security › Change history as nobody**: the panel refused the tab ("readable by root only")
  and stayed on Checks, so `v` never reached Certificates, Controls or the tool sub-sections after
  it, and the walk read Checks again in their place. The tab now opens with the reason where the
  table would be. The walk now fails a sub-tab `v` can't reach, and starts from root's state
  directory; with main's binary it fails 8 (Change history and every tab after it).
- **The repository catalog on Fedora** (rows of a kind not opened before): the notes for Node.js,
  nginx and Kubernetes spoke of apt pinning and `apt-mark hold`. Those clauses are now marked
  `apt:` and show on Debian and Ubuntu only, as `rpm:` ones show on the RHEL family only.
- **Packages › Flatpak as nobody** (Fedora 44): Enter on a remote's refusal opened a popup for a
  hidden "error" row behind the reason. The table is empty there now.
- **sweep.py**: the two audit suites get 3 hours. A suite that runs out of time is now stopped
  in the container too: it went on running, and the next run's copy of it failed with "Text file
  busy".

The rest of the review list was benign: a test script's name in Disk usage, ComplianceAsCode rule
IDs (`dnf-automatic_apply_updates`) in a check's references on Debian and Arch, and sysctl rows
picked by their value column. The four later distributions added nothing to fix: every walk as
nobody reached all nine Security tabs, with Change history's reason in place of its table, and
dnf's upgrade preview said it needs root on the RHEL 8 and 9 family, as worded for AlmaLinux 10.

### The other eight

The same two walks on the sweep's other eight distributions, main as of #121, both on the same
binary. Root's counts in brackets are the last walk these had, with the first two rows only
(main as of #115):

| Distribution | As root | As nobody |
|---|---|---|
| Debian 13 | 947 (649) | 903 |
| Ubuntu 22.04 | 942 (648) | 896 |
| Ubuntu 26.04 | 947 (650) | 917 |
| Fedora 41 | 969 (654) | 920 |
| AlmaLinux 10 | 964 (656) | 925 |
| CentOS Stream 9 | 956 (654) | 921 |
| CentOS Stream 10 | 954 (652) | 919 |
| Amazon Linux 2023 | 923 (655) | 889 |

One screen failed, on Ubuntu 22.04, in both walks: the check for a sub-tab `v` can't reach found
that Packages › Installed was passed by. Opening Installed ran `apt-mark showhold` on the panel's
UI thread, a second there (apt keeps no cache in the container), so the walker's next `v` landed
late and went on to Recommended. The holds now load in the background (`tab_latency.py`, above).
The Packages walk on Ubuntu 22.04 then reached Installed as root and as nobody (97 screens each,
0 failed). On CentOS Stream 9 with dnf's versionlock plugin, `dnf versionlock list` takes 0.44 s
and Installed took 0.56 s to show; no sub-tab takes over 0.12 s there now.

The review list held the known items only (a test script's name, ComplianceAsCode rule IDs in a
check's references). The forms refused as they start each name the field they need, or that
nothing changed; the ones that differ between distributions differ with the system (no network
configuration tool in the Debian and Ubuntu containers, autofs paths, a disk to confirm by name).

## Apps › Activity against real servers

`apps-lab.sh deb|rpm` sets up the servers Activity reads in a sweep container (started the way
`sweep.py` starts one: `sweep-boot.sh` as PID 1, then systemd), each with a little data and
steady traffic from `lab-traffic.service`: nginx on 80 with PHP-FPM behind it and no status page,
Apache on 8080 (Debian's mod_status as shipped, none on RHEL), HAProxy on 8000 in front of both with
its stats socket at level admin, Squid on 3128, MariaDB (root by unix socket), PostgreSQL (peer
login, pgbench's tables), Redis with `requirepass` (the panel must find it), Memcached, Postfix
relaying to a closed port so mail stays deferred, Dovecot, Unbound on 5353 with its control socket,
BIND on 53 and fail2ban. Dovecot and Memcached listen on 127.0.0.1 (a container may have no IPv6).

    docker run -d --name lab-deb --hostname lab-deb --privileged --cgroupns=host --tmpfs /run \
        --tmpfs /run/lock -v $WORK:/work IMAGE sh /work/sweep-boot.sh deb lab-deb
    docker exec lab-deb sh /work/apps-lab.sh deb
    docker exec lab-deb sh /work/e2e-appstats.sh /work/ctrlpanel
    docker exec lab-deb sh -c 'PYTHONPATH=/work/pylib python3 /work/appstats_ui.py /work/ctrlpanel'

`e2e-appstats.sh` reads every app and compares the panel's figures with the app's own (mysql,
psql, redis-cli DBSIZE, postqueue, the HAProxy socket, stub_status, mod_status, memcached,
unbound-control); runs each action (a statement killed and a query cancelled while their client
waits, a session ended, HAProxy servers drained, taken out and back, a message held, rolled back
and deleted, `delete ALL` refused, a ban lifted, caches flushed) and each set-up (nginx's status page,
Apache's on RHEL), with their rollbacks; and checks that Redis's password shows on no command line
(`ps`, sampled while the panel reads), in the JSON or in the change history. `appstats_ui.py`
opens MariaDB's Activity tab from the sidebar, stops a running statement with x after its preview,
checks the login form shows the password as dots, and adds nginx's status page with s.

| Lab | Servers | e2e-appstats.sh | appstats_ui.py |
|---|---|---|---|
| Ubuntu 24.04 (systemd 255) | nginx 1.24, Apache 2.4.58, HAProxy 2.8, Squid 6.14, MariaDB 10.11, PostgreSQL 16, Redis 7.0, Memcached 1.6.24, Postfix 3.8, Dovecot 2.3, Unbound 1.19, BIND 9.18, fail2ban 1.0 | 93 passed | 12 passed |
| AlmaLinux 9 (systemd 252) | the same from AlmaLinux 9 and EPEL; Apache's status page set up by the panel | 96 passed | |

The second lab, `apps-lab2.sh` (Debian or Ubuntu), runs the servers the second round reads, with
`lab-traffic2.service`: Exim (smarthost on this host, so Exim freezes the mail and it stays
queued), Samba (share `lab`, user `labuser`, an smbclient kept connected), Varnish on 6081 in front
of nginx, RabbitMQ (queue `lab.jobs` with messages and no consumer), CUPS (printer `lab` at an
address that answers nothing, so jobs wait) and PHP-FPM behind nginx with no status page.

    docker exec lab2 sh /work/apps-lab2.sh
    docker exec lab2 sh /work/e2e-appstats2.sh /work/ctrlpanel
    docker exec lab2 sh -c 'PYTHONPATH=/work/pylib python3 /work/appstats2_ui.py /work/ctrlpanel'

`e2e-appstats2.sh` reads the six without a password and compares the panel's figures with the
servers' own (exim -bpc and -bp, smbstatus -b and -S, varnishstat, varnishadm backend.list,
rabbitmqctl list_queues, lpstat -o); runs each action and checks it on the server (a message
thawed, frozen and removed; a client kicked and a share closed, each against a live connection; a
backend marked sick and back; the cache banned; lab.jobs purged; a job held, released and
cancelled; the printer stopped and started), refuses ids that aren't ids, and sets up, reads and
rolls back PHP-FPM's status page (active + idle against the pool's processes). `appstats2_ui.py`
purges lab.jobs with X, previews freezing an Exim message (cancelled), holds a CUPS job with h
(checked with lpstat) and adds PHP-FPM's status page with s.

| Lab | Servers | e2e-appstats2.sh | appstats2_ui.py |
|---|---|---|---|
| Ubuntu 24.04 | Exim 4.97, Samba 4.19, Varnish 7.1, RabbitMQ 3.12, CUPS 2.4.7, PHP-FPM 8.3 | 69 passed | 17 passed |
| Debian 12 | Exim 4.96, Samba 4.17, Varnish 7.1, RabbitMQ 3.10, CUPS 2.4.2, PHP-FPM 8.2 | 69 passed | 17 passed |

The second lab turned up: the lab's traffic sent mail with `mail`, which isn't installed (now
`sendmail -t`); a kicked smbclient waits out its sleep before reconnecting, so each Samba action
now waits for a live connection first. On Debian, cupsd stops a printer whose backend fails and
was slow to answer while doing it, so the test's own `lpstat` hung without a deadline; the script
now runs the servers' tools under `timeout` (the panel's own calls already have one).

What the labs turned up, now handled: the containers' cgroups have no memory or io controller
(memory and I/O come from the processes then); Postfix bounces mail to an `.invalid` domain at
once (the lab relays to a closed port instead); RHEL's unbound.conf already includes conf.d; RHEL's
named reads /etc/rndc.key only when it is root:named 0640 (rndc-confgen -a as root makes it 0600,
and the panel now says so when rndc is refused); `postsuper -d ALL` would delete every message, so
ALL is refused as a queue id; and a server HAProxy takes out of maintenance is UP only once its
health check passes.

## 1. Root filesystems

Ubuntu 24.04 (on a Debian/Ubuntu host with debootstrap):

```bash
sudo debootstrap --include=systemd,systemd-sysv,systemd-timesyncd,dbus,openssh-server,ufw,auditd,iproute2,procps,util-linux,sudo,python3,cron,kmod,apparmor,nftables,iptables,passwd,login \
  noble /var/lib/machines/noble http://archive.ubuntu.com/ubuntu
```

Ubuntu 26.10 (universe is needed for dbus-broker, at and the container tools; crun is what
Podman runs here, because runc can't create containers without cgroup controllers):

```bash
sudo debootstrap --components=main,universe \
  --include=systemd,systemd-sysv,dbus-broker,openssh-server,ufw,iproute2,procps,util-linux,sudo,python3,cron,anacron,at,kmod,iptables,passwd,login \
  stonking /var/lib/machines/stonking http://archive.ubuntu.com/ubuntu
sudo chroot /var/lib/machines/stonking apt-get install -y --no-install-recommends \
  podman crun lxc docker.io grub-common grub2-common networkd-dispatcher ifupdown \
  libvirt-clients libvirt-daemon-system libvirt-daemon-driver-lxc
```

AlmaLinux 9 and 10: unpack `default/amd64/almalinux-9-default-amd64.tar.xz` and
`default/amd64/almalinux-10-default-amd64.tar.xz` from
https://github.com/AlmaLinux/container-images into `/var/lib/machines/alma9` and `alma10`.

Systems without systemd (for robustness only): the official Debian 12 and 13 and Fedora 45
container images, unpacked into `/var/lib/machines/deb-bookworm`, `deb-trixie` and `fedora45`
(for example the `rootfs.tar.xz` files of https://github.com/debuerreotype/docker-debian-artifacts,
and Fedora's container base image). They have no Python, so their tests run from the host.

## 2. The agent

Each container runs `/work/agent.sh`, which runs scripts dropped into `/work/queue` and leaves
the output in `/work/done`:

```bash
for R in /var/lib/machines/noble /var/lib/machines/stonking /var/lib/machines/alma9; do
sudo tee $R/etc/systemd/system/ctrlpanel-agent.service >/dev/null <<'UNIT'
[Unit]
Description=ctrlpanel test agent
After=basic.target
[Service]
ExecStart=/work/agent.sh
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
sudo mkdir -p $R/etc/systemd/system/multi-user.target.wants
sudo ln -sf /etc/systemd/system/ctrlpanel-agent.service $R/etc/systemd/system/multi-user.target.wants/
done
```

## 3. Boot

Give each container its own work directory with the binary and the scripts (it's bind-mounted
at /work):

```bash
for d in noble stonking alma9; do
  mkdir -p work-$d/queue work-$d/done work-$d/out work-$d/shots
  cp target/release/ctrlpanel tests/e2e/agent.sh work-$d/
done
cp tests/e2e/e2e.sh tests/e2e/e2e-fw.sh tests/e2e/e2e-startup.sh tests/e2e/e2e-hooks.sh work-noble/
cp tests/e2e/e2e-guests.sh tests/e2e/setup-guests.sh tests/e2e/tui_test.py tests/e2e/e2e-startup.sh tests/e2e/capture.py work-stonking/
cp tests/e2e/e2e-alma.sh work-alma9/

sudo systemd-nspawn -D /var/lib/machines/noble -b --private-network --bind="$PWD/work-noble:/work"
# systemd 261 refuses the legacy cgroup hierarchy; Docker's runc needs the keyring syscalls
sudo SYSTEMD_NSPAWN_UNIFIED_HIERARCHY=1 systemd-nspawn -D /var/lib/machines/stonking -b --private-network \
  --bind="$PWD/work-stonking:/work" --system-call-filter='@keyring bpf'
sudo systemd-nspawn -D /var/lib/machines/alma9 -b --private-network --bind="$PWD/work-alma9:/work"
sudo systemd-nspawn -D /var/lib/machines/alma10 -b --private-network --bind="$PWD/work-alma10:/work"
```

The roots without systemd aren't booted: commands run in them with `--as-pid2`, and one work
directory (`work-nosys`, holding only the binary) serves all three.

On a host whose PID 1 isn't systemd (some CI containers), add `--register=no --keep-unit`.
`tui_test.py` and `e2e-interrupt.py` need pyte: copy the `pyte` and `wcwidth` packages into
`pylib` in each work directory that runs them. `tui_fuzz.py` needs nothing beyond Python.

## 4. Run

```bash
echo 'bash /work/e2e.sh'         > work-noble/queue/a.sh     # about a minute
echo 'bash /work/e2e-fw.sh'      > work-noble/queue/b.sh     # about 5 minutes (revert timer)
echo 'bash /work/e2e-startup.sh' > work-noble/queue/c.sh     # about 9 minutes (cron ticks, revert timer)
echo 'bash /work/e2e-hooks.sh'   > work-noble/queue/d.sh     # about a minute
echo 'bash /work/setup-guests.sh && bash /work/e2e-guests.sh' > work-stonking/queue/a.sh   # about 3 minutes
echo 'python3 /work/tui_test.py' > work-stonking/queue/b.sh  # about 2 minutes
echo 'bash /work/e2e-startup.sh' > work-stonking/queue/c.sh
echo 'bash /work/e2e-alma.sh'    > work-alma9/queue/a.sh
echo 'bash /work/e2e-alma.sh'    > work-alma10/queue/a.sh
for d in noble stonking alma9 alma10; do                   # about 2 minutes each
  echo 'python3 /work/e2e-interrupt.py' > work-$d/queue/i.sh
  echo 'python3 /work/tui_fuzz.py --sessions 14 --keys 600 --seed 1; python3 /work/tui_fuzz.py --sessions 8 --keys 600 --seed 2 --user nobody' > work-$d/queue/z.sh
done
cat work-*/done/*.out
```

The command-line matrix runs from the host, inside a target. For a booted container, find its
init (the child of its systemd-nspawn process) and enter it; the optional third argument is a
user id to run every case as:

```bash
pid=$(pgrep -P "$(pgrep -f 'systemd-nspawn -D /var/lib/machines/noble' | head -1)" | head -1)
sudo python3 tests/e2e/cli_matrix.py noble /work/ctrlpanel -- nsenter -t "$pid" -a
sudo python3 tests/e2e/cli_matrix.py noble /work/ctrlpanel 65534 -- nsenter -t "$pid" -a
```

For a root without systemd, `--console=pipe` matters: without it nspawn gives the command a
terminal, and the prompts the matrix expects to read end-of-file wait instead:

```bash
for r in deb-bookworm deb-trixie fedora45; do
  sudo python3 tests/e2e/cli_matrix.py $r /work/ctrlpanel -- systemd-nspawn -q -D /var/lib/machines/$r \
    --register=no --keep-unit --private-network --as-pid2 --console=pipe --bind="$PWD/work-nosys:/work"
  sudo python3 tests/e2e/tui_fuzz.py --sessions 8 --keys 500 --wrap "systemd-nspawn -q -D /var/lib/machines/$r \
    --register=no --keep-unit --private-network --as-pid2 --console=interactive --bind=$PWD/work-nosys:/work"
done
```

`tui_fuzz.py --seed S --only N` replays one session; `--gdb` prints every thread's stack when a
session fails with the panel still running (use a debug build for symbols).

### Loader hijacks and apps

`e2e-preload.sh` plants inert artifacts (a copy of libz preloaded into a sleeping process from
/dev/shm, an executable memfd mapping, a unit drop-in, a profile.d line, a sudoers `env_keep` and a
`systemctl set-environment` that name libraries that don't exist, then libz itself in
/etc/ld.so.preload), checks what `ctrlpanel preload` and the audit report, turns ld.so.preload off
and back on, and removes everything. Nothing runs code that wasn't already on the system.

`e2e-apps.sh` runs on any family booted with systemd, with nginx, haproxy and the OpenSSH server
installed and running (also run in booted Docker containers of Debian 12, Ubuntu 22.04, Fedora
41, AlmaLinux 9.9 and Arch; on a kernel without IPv6, nginx's default `listen [::]:80` lines have
to go, and Arch's sample haproxy.cfg asks for more file descriptors than a container allows:
lower its maxconn). In the Ubuntu 24.04 container it needs nginx and haproxy (the container has no network:
`apt-get download nginx nginx-common haproxy liblua5.4-0` on an Ubuntu 24.04 host, then `dpkg -i`;
the sandbox had no IPv6, so the default site's `listen [::]:80` line was removed). It edits through
a scripted editor (`EDITOR` set to a sed script): an edit nginx -t accepts, one it refuses, a new
file, rollbacks, a local oneshot service whose restart fails on a bad value, and sshd's guard:
kept once, and once with ctrlpanel killed before confirming, after which the timer put the file
back (it takes about four minutes).

`e2e-apps-rpm.sh` covers the RPM side where no server software can be installed: a unit runs the
installed dnf, so the app is the dnf package, its /etc/dnf files come from `rpm -qc`, and the one
changed on purpose shows as changed through `rpm -V`.

The screens in `screenshots/apps/` come from `capture_apps.py` in a container of their own: see
[Screenshots](#screenshots).

### Accounts, fstab, packages and firewall rules

`e2e-manage.sh` runs on any supported family, booted with systemd (it was also run in booted
Docker containers of Debian 12, Ubuntu 22.04 with ufw, Fedora 41, AlmaLinux 9.9 and Arch, with
their mirrors: 38 checks each, 47 with ufw). In the Ubuntu 24.04 container without network, its
package test installs bc from apt's cache: `apt-get download bc` on an Ubuntu 24.04 host and
copy the .deb into the container's `/var/cache/apt/archives`. apt refuses to install anything
while the package database has broken dependencies (a package forced in with `dpkg -i` earlier,
say); `apt-get check` in the container shows that.

The screens in `screenshots/manage/` come from `capture_manage.py` (it turns ufw on with five rules
and adds two demo fstab lines for the screens, and puts both back): see [Screenshots](#screenshots).

### Firewall rules by interface

`fw-interfaces-lab.sh` rebuilds the rules of a server in the field (iptables-nft with ufw installed
and off): WireGuard's port and forwarding from wg-quick's PostUp lines in a stand-in
`/etc/wireguard/wg0.conf`, a bond forwarding into the tunnel, and Docker's chains for docker0 and
a compose bridge. Dummy links stand in for the interfaces (bridges where the container can't load
the dummy module); nothing is routed. `sh fw-interfaces-lab.sh undo` takes it all away.
`e2e-fwrules.sh CTRLPANEL MODE` uses it for `iptables` and sets up the others itself (`ufw`,
`firewalld`, `nftables`); each adds a rule on an interface and answers the keep prompt with
`echo keep |`. `fwrules_ui.py` drives the TUI over the same rules and answers it with k.

### SSH key pairs

`e2e-sshkeys.sh` makes its own test keys with ssh-keygen, imports them for a throwaway account
(keylab, removed at the end) and compares what ctrlpanel reports with what ssh-keygen says about
the same files. The passphrases in it are test values typed into ssh-keygen's own prompts on
stdin (there is no terminal under `docker exec`), the way a person types them at the terminal;
ctrlpanel never reads them. `sshkeys_ui.py` needs pyte and runs the panel in a pseudo-terminal, so
ssh-keygen prompts on that terminal and the test answers there.

### Network interfaces

`e2e-net.sh` needs a booted container with its own network namespace
(`systemd-nspawn -b --private-network`, which also gives it CAP_NET_ADMIN): veth pairs stand in
for network cards (`tnp0` and its peer `xnp0`; no name is part of another, so the filters find
one). It runs the sections for the tools it finds. The two containers are copies of the Ubuntu
24.04 one with packages from the Ubuntu archive, installed from the host with `chroot` and
`apt-get` (a `policy-rc.d` that exits 101 keeps services from starting): `netplan.io
network-manager` in `netnoble`, `ifupdown` in `ifnoble`. Boot each with its own work directory:

```sh
for m in netnoble ifnoble; do mkdir -p work-$m/queue work-$m/done; cp work/agent.sh tests/e2e/e2e-net.sh target/debug/ctrlpanel work-$m/
  systemd-nspawn -q -D /var/lib/machines/$m -b --private-network --register=no --keep-unit --bind=$PWD/work-$m:/work & done
echo 'sh /work/e2e-net.sh' > work-netnoble/queue/net.sh   # about 2 minutes
```

`netplan apply` runs `udevadm control --reload` and `udevadm trigger`, which fail without udev
(containers don't run it); the test puts a shim in /usr/local/sbin that answers those two and
passes anything else to the real udevadm. The NetworkManager part makes it manage Ethernet (an
empty `10-globally-managed-devices.conf`, as on Ubuntu Desktop) and leaves the netplan and
systemd-networkd test interfaces to them. ifupdown2 isn't covered: Debian's mirror wasn't
reachable from the sandbox and Ubuntu doesn't ship it; on a Proxmox VE host, `sh e2e-net.sh`
runs nothing (it skips ifupdown2), so for now check `ctrlpanel net` and a `net set ... --dry-run`
there by hand.

`e2e-bridges.sh` tests the tool ctrlpanel picks for new configurations, and takes that tool's
name as its second argument so a box with several tools tests the one meant (on Ubuntu 22.04:
netplan with networkd running; systemd-networkd with /etc/netplan's files set aside and
NetworkManager stopped; NetworkManager with networkd stopped). Bridges work in any booted
container with its own network namespace; bonds need the bonding driver, which a container
can't load where the host kernel lacks it, so the bonds ran in a Debian 12 VM (`qemu_vm.py`,
the packages for ifupdown, ifenslave, ifupdown2 and NetworkManager installed from .debs fetched
in a Debian 12 container); without the driver the script checks a bond's configuration from a
dry run. `bridges_ui.py` needs pyte and systemd-networkd taking new configurations.

`e2e-ldap.sh` and `ldap_ui.py` need a test LDAP server the client reaches: the runs above used
slapd on Debian 12 (debconf's slapd/domain, slapd/password1 and slapd/password2 preseeded, TLS
added through cn=config with `ldapmodify -Y EXTERNAL -H ldapi:///`, a certificate for the
server's address signed by a test CA mounted at /ldap/ca.crt on the clients), one posixAccount
(alice, uid 20001) and one posixGroup (ldapstaff); the Fedora client needs util-linux for su
and runuser.

`e2e-netdisk.sh` and `netdisk_ui.py` need the nbd and iscsi_tcp modules, which a container
can't load, so they ran in VMs (`qemu_vm.py`), with `netdisk-servers.sh` setting up an NBD
server and an iSCSI target (tgt) on the same VM over loopback. The VMs have no package mirror,
so the packages came in through the work folder: .debs fetched in a Debian 12 container, and on
Fedora a local repository (`dnf download --resolve`, then `createrepo_c`) installed from with
`dnf --repofrompath`. Run `before`, reboot (`qemu_vm.py reboot`), then `after`.

`e2e-perfhist.sh` and `perfhist_ui.py` need a machine running systemd with sysstat installed while
it ran (Debian's postinst only matches the units to ENABLED then). systemd 258 and later can't
boot in a container on a host with cgroup v1, so Fedora 44 ran in a VM (sysstat and its
dependencies installed from local files: pcp-libs needs pcp-selinux-import where the targeted
SELinux policy is), and Ubuntu 26.04 and Arch got `e2e-perfhist-read.sh` in plain containers.
`perfhist-demo.sh` (with faketime) records a full day for the README's History screenshot
(`capture.py --only history`); it is demo data, not a test.

`e2e-net6.sh` (IPv6) and `e2e-routes.sh` (static routes) run in any booted container with its
own network namespace; privileged Docker containers running systemd do (packages installed
first, then systemd as PID 1). On Debian 12 and Ubuntu 22.04, ctrlpanel is the glibc 2.17 build
(`cargo zigbuild --target x86_64-unknown-linux-gnu.2.17`); `routes_ui.py` needs pyte and
systemd-networkd. `e2e-nat.sh` takes the tool to test (firewalld, ufw, nftables or iptables) and
sets it up itself; it needs python3 and iproute2 (it makes two network namespaces), and waits
for its web servers to listen: http.server looks its address up in DNS first, which in a
namespace with no resolver takes a while:

```sh
docker run -d --name net6 --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock -v $PWD/work:/work debian:12 sh -c \
  'apt-get update && apt-get install -y systemd systemd-sysv ifupdown2 iproute2 procps python3; exec /sbin/init'
docker exec net6 sh /work/e2e-net6.sh
```

with `netplan.io network-manager udev` on Ubuntu 22.04, `ifupdown` on Debian 12, or `dnf -y
install systemd NetworkManager iproute procps-ng python3` on Fedora. It runs the sections for
the tools it finds. On a kernel booted with `ipv6.disable=1` (the test sandbox's) the address
checks are skipped, and the changes that add an IPv6 address run as dry runs on systemd-networkd,
netplan, ifupdown and ifupdown2, which fail a link they can't give one; NetworkManager applies
them (its IPv6 may fail without failing the profile).

The screens in `screenshots/net/` come from `capture_net.py`, which runs after `e2e-net.sh`: see
[Screenshots](#screenshots).

### Deployment

`e2e-deploy.sh` installs from a release unpacked at `/work/rel/ctrlpanel-rs` (its `dist/` and
`packaging/`), and upgrades from and downgrades to the previous release when its binary and SHA256SUMS are
in `/work/rel-old/dist`. It changes the container's `/usr/local`, `/usr` and `/var/lib/ctrlpanel`
and puts them back. Stage it into every work directory:

```bash
sh packaging/release.sh                   # dist/: binary, .deb, .rpm, tarball, SHA256SUMS
for w in work-noble work-stonking work-alma9 work-alma10 work-nosys; do
  rm -rf "$w/rel" && mkdir -p "$w/rel/ctrlpanel-rs" "$w/rel-old/dist"
  cp -r dist packaging "$w/rel/ctrlpanel-rs/"
  cp ../ctrlpanel-0.4.3/dist/ctrlpanel-x86_64-linux-gnu ../ctrlpanel-0.4.3/dist/SHA256SUMS "$w/rel-old/dist/"
  cp tests/e2e/e2e-deploy.sh "$w/"
done
```

To test the signed-package path too, sign a copy of the .rpm with a throwaway key and put it,
with the key, in `/work/signed` of the RPM systems; the test imports the key, installs the copy
with plain `rpm -i` and removes the key again:

```bash
export GNUPGHOME=$(mktemp -d)
gpg --batch --passphrase '' --quick-gen-key 'ctrlpanel test signing (throwaway) <test@ctrlpanel.invalid>' rsa3072 sign 1d
fpr=$(gpg --with-colons --list-keys | awk -F: '$1 == "fpr" { print $10; exit }')
mkdir -p signed && cp dist/ctrlpanel-*.x86_64.rpm signed/
gpg --armor --export "$fpr" > signed/RPM-GPG-KEY-ctrlpanel-test
rpmsign --addsign --define "_gpg_name $fpr" --define "_gpg_path $GNUPGHOME" signed/ctrlpanel-*.x86_64.rpm
for w in work-alma9 work-alma10 work-nosys; do cp -r signed "$w/"; done
```

Then:

```bash
echo 'sh /work/e2e-deploy.sh deb' > work-noble/queue/dep.sh
echo 'sh /work/e2e-deploy.sh deb' > work-stonking/queue/dep.sh
echo 'sh /work/e2e-deploy.sh rpm' > work-alma9/queue/dep.sh
echo 'sh /work/e2e-deploy.sh rpm' > work-alma10/queue/dep.sh
for spec in deb-bookworm:deb deb-trixie:deb fedora45:rpm; do
  sudo systemd-nspawn -q -D /var/lib/machines/${spec%%:*} --register=no --keep-unit --private-network \
    --as-pid2 --console=pipe --bind="$PWD/work-nosys:/work" sh /work/e2e-deploy.sh ${spec#*:}
done
```

The zsh and fish checks run where those shells are installed; the containers above have neither,
so on Ubuntu 24.04 they were added from the archive's packages (`apt-get download zsh zsh-common
fish fish-common libpcre2-32-0` on the host, then `dpkg -i` in the container; fish's man page
helpers were left out with `--force-depends`).

The PKGBUILD runs on a machine without pacman through `makepkg-sim.sh`, which checks the
tarball against the PKGBUILD's checksum and runs prepare, build, check and package in a scratch
srcdir and pkgdir, each in a subshell with errexit, the way makepkg does (Arch's `python` is
python3; elsewhere put a `python` link on PATH):

```bash
sh packaging/make-source-tarball.sh /tmp/src
bash tests/e2e/makepkg-sim.sh packaging/arch /tmp/src/ctrlpanel-rs-0.5.0.tar.gz
```

### Package repositories

`pkgrepo_sweep.py` tests the signed apt, dnf and pacman repositories (`packaging/repo`) and the
one-line installer on every distribution in `sweep.py`, in plain containers (no systemd needed).
It serves three sites built with a throwaway key: `site1` (release 1), `site2` (releases 1 and
2, the update) and `site-evil` (release 3, signed with another key). Each container gets a
folder of its own on the test web server and "publishes" a site by copying it there; the
packages are the same binary with package revisions 1, 2 and 3 (`PKG_RELEASE`).

```bash
mkdir -p /tmp/pr/key && cd /tmp/pr
export GNUPGHOME=$(mktemp -d)
gpg --batch --passphrase test --pinentry-mode loopback --quick-gen-key 'test <t@ctrlpanel.invalid>' rsa4096 sign 1d
gpg --batch --passphrase test --pinentry-mode loopback --armor --export-secret-keys > key/signing-key.asc
echo test > key/passphrase
mkdir evil && GNUPGHOME=$(mktemp -d) sh -c 'gpg --batch --passphrase "" --quick-gen-key evil rsa3072 sign 1d &&
  gpg --batch --armor --export-secret-keys > evil/signing-key.asc'
B=/path/to/ctrlpanel-x86_64-linux-gnu; P=/path/to/ctrlpanel-rs/packaging
for r in 1 2 3; do
  mkdir -p rel$r && PKG_RELEASE=$r sh $P/deb/build-deb.sh $B rel$r && PKG_RELEASE=$r sh $P/rpm/build-rpm.sh $B rel$r
  sh $P/make-binary-tarball.sh $B rel$r
done
U=http://172.17.0.1:8765
PKG_RELEASE=1 sh $P/repo/build-repos.sh -o sites/site1 -u $U key rel1
PKG_RELEASE=2 sh $P/repo/build-repos.sh -o sites/site2 -u $U key rel1 rel2
PKG_RELEASE=3 sh $P/repo/build-repos.sh -o sites/site-evil -u $U evil rel1 rel2 rel3
EXTRA_CA=/path/to/proxy-ca.crt JOBS=5 python3 /path/to/ctrlpanel-rs/tests/e2e/pkgrepo_sweep.py sites out
```

The web server listens on the docker bridge (172.17.0.1:8765; `HOST=` and `PORT=` change it),
and the containers reach the distribution mirrors through the default bridge network
(`EXTRA_CA`: a CA for a TLS-intercepting proxy in front of them). Logs are in `out/NAME.log`.

Results (2026-12-20), 30 checks on each of the 15 distributions, all passing: Debian 12 and 13;
Ubuntu 22.04, 24.04 and 26.04; Fedora 41 and 44 (dnf 5, rpm 6 on 44); AlmaLinux 8, 9 and 10;
Rocky 8; CentOS Stream 9 and 10; Amazon Linux 2023; Arch. A repository signed with the wrong key
was refused everywhere with the installed version unchanged (apt `NO_PUBKEY`, dnf `repomd.xml
GPG signature verification error`, pacman `invalid or corrupted database (PGP signature)`); dnf
5 reports it and exits 0, as `skip_if_unavailable=1` asks. Found and fixed on the way: the Arch
container image ships its pacman keyring without the local key `--lsign-key` signs with (the
installer now runs `pacman-key --init` when there is none), pacman refuses any install while a
configured repository was never synced (the installer then syncs them all), and Debian's and
Ubuntu's rpm call `gpg2`, which they no longer ship (`rpmsign` now gets `__gpg`). The .rpm built
by Ubuntu 24.04's rpmbuild (the release workflow's) installed and verified on rpm 4.14
(AlmaLinux 8) and rpm 6.0 (Fedora 44); `sign-release.sh` on Ubuntu 24.04 signed it and
SHA256SUMS, checked there and on AlmaLinux 8.

### Network diagnosis

`e2e-netdiag.sh` puts each fault Network › Diagnose claims to find into a lab of network
namespaces and checks that the right layer reports it, and that a healthy network has no
failure: a client namespace, a router namespace and an "internet" namespace holding 1.1.1.1,
8.8.8.8 (and their IPv6 where the kernel has IPv6), a DNS server and HTTP and HTTPS servers
(`netlab_servers.py`) with a certificate for cloudflare.com from a lab CA the container trusts.
The faults: the interface down, no carrier, a self-assigned address, no default route, a gateway
that isn't there, a dead resolver, outbound TCP blocked, IPv6 broken past the router, a captive
portal (a 302 to a sign-in page), the server's clock two hours off, an MTU black hole (a
1400-byte hop with its "fragmentation needed" dropped) and the same hop reporting itself, 80%
loss to the gateway (an iptables random drop, so no netem is needed), a proxy that isn't there,
an interface without a default route. Then the speed test against a link shaped with tbf to 50
Mb/s down and 20 up, first with a 400 ms queue (bufferbloat must show), then a 5 ms one (it
mustn't), with the lab's web server sending with CUBIC as most servers do (this sandbox's kernel
defaults to BBR, which paces at the bottleneck's rate and keeps the queue short: 27 to 46 ms
measured on the 400 ms queue, and ping agreed, against 182 ms with CUBIC); the path (mtr, or tracepath); Compare with a second interface that has no default
route; the LAN test through a 30 Mb/s link, a 20 s run on 8 connections (its report is more
than a pipe holds), and as a one-test server; TCP health during a
download; the history (no address of this machine kept); and the checks as nobody.

```bash
docker run --rm --privileged -v "$PWD/work:/work" IMAGE sh /work/e2e-netdiag.sh
```

with the binary, `e2e-netdiag.sh` and `netlab_servers.py` in `work/`, and an image that has
iproute2, iputils-ping, iputils-tracepath, mtr-tiny, iperf3, curl, python3, openssl, iptables
and ca-certificates (Debian 12 with those, for the results below).

`e2e-netdiag-cli.sh` runs the commands in a plain container of any distribution, as root and as
nobody, with whatever tools the image lacks: every command answers, all twelve layers are in the
JSON, nothing panics, a missing tool is named, and bad input (an unknown interface, a server URL
that isn't http(s), a host with a `;`, a target starting with `-`, an unknown size) is refused.

`LAB_SKIP_SPEED=1` leaves out the shaped-link speed checks where the CPU, not the link, is the
bottleneck (QEMU without KVM). The lab also runs in a Debian 12 guest, whose kernel has the IPv6
the sandbox's container kernel lacks:

```bash
CTRLPANEL_WORK=work python3 tests/e2e/qemu_vm.py boot ndv6 debian-12-nocloud-amd64.qcow2 3072
python3 tests/e2e/qemu_vm.py run ndv6 'apt-get install -y iproute2 iputils-ping iputils-tracepath mtr-tiny iperf3 curl python3 openssl iptables' 2400
python3 tests/e2e/qemu_vm.py run ndv6 'LAB_SKIP_SPEED=1 sh /work/e2e-netdiag.sh' 5400
```

Results (this branch's build for glibc 2.17):
- `e2e-netdiag.sh` in a privileged Debian 12 container: 44 passed, 0 failed. Bufferbloat 0.1 →
  186 to 213 ms on the 400 ms queue, 13 ms on the 5 ms one; download 49.3 Mb/s on 50, upload 19
  on 20; LAN 28.9 Mb/s on 30; a server that isn't there ends the speed test in 4 s, with curl's
  reason (it took about two minutes: each of twenty URLs in curl's batch had its own connection
  timeout).
- The same in a Debian 12 guest (QEMU, TCG; kernel 6.1 with IPv6), `LAB_SKIP_SPEED=1`: 40 passed,
  0 failed, IPv6 included: healthy, broken past the router, and as nobody.
- `e2e-netdiag-cli.sh` on all 15 sweep distributions: 36 passed, 0 failed each.
- The Network section's walk (`AUDIT_SECTIONS=6`, every screen, popup and key of its 18 tabs)
  and the latency check (every section and tab, 0.5 s limit), as root and as nobody:
  none failed. Root: Debian 12 164 screens, Fedora 44 169, AlmaLinux 9 170, Ubuntu 24.04 164,
  Arch 171; nobody: 146, 148, 148, 147 and 158; latency 123 views each, root and nobody, the
  slowest 0.16 s (Packages › Catalog). That walk ran on the build before the last fixes, which
  change no screen but Diagnose's first visit: Network › Diagnose was the second-slowest switch
  everywhere (0.13 to 0.15 s, `ip` run on the UI thread for the interface list); it now reads
  them in the background, and here it left the five slowest (0.13 s before, under 0.08 after).
  The walker leaves `r` alone (a key the shell owns elsewhere), so Diagnose's own run in the
  panel was driven with pyte: all twelve layers, the verdict, the detail popup.
- Unit tests: 627 passed, the DNS reply parser among them, fed 40,000 random and mutated replies.
- Idle CPU on each Diagnose tab (`--dry-run`, 20 s after 15 s to settle): 0.0035 to 0.0074 s/s,
  against 0.0085 on Interfaces. The binary grew by 0.6 MB (15.5 MB, against 14.9 for 0.6.0).

Found and fixed on the way:
- iperf3's report was read only after it exited: a long LAN test (20 s on 8 connections: 67,948
  bytes, more than a pipe's 64 KiB) left iperf3 waiting on the write until the time limit.
- The speed test asked an unreachable server twenty times before saying so (above).
- Diagnose added systemd-resolved's servers even where /etc/resolv.conf doesn't point at its stub,
  so programs never ask them; in a network namespace, resolvectl answers for the host's link.
- The DNS probe's query id was the same on every run (RFC 5452 asks for a random one), and a
  stream of other packets kept its receive loop past its timeout.
- curl read ~/.curlrc (one in a HOME that sudo kept could change what it writes, and where): it
  now runs with -q. Interface names refuse `.` and `..`.
- Loaded latency counted the sizing transfer and each round's ramp-up: it now counts once a
  round of parallel transfers has run 0.75 s.
- A speed test that measured nothing (no curl, no answer) went into History as a row of dashes;
  it now says why. Compare said "no ping answer" where ping isn't installed; the gateway check
  now names that, with the neighbour table's state.
- In the lab: under BBR (this kernel's default) the 400 ms queue never filled (27 to 46 ms, and
  ping agreed), so the lab's web server sends with CUBIC; IPv6 addresses were flushed by the link
  faults (`keep_addr_on_down`); a bare `wait` waited for the lab's servers.

### Network monitoring

`e2e-netmon.sh` drives Network › Usage and Alerts with real traffic and real faults in network
namespaces, sample by sample (`ctrlpanel net sample` in the client namespace): a client (c0)
behind a router shaped to 20 Mb/s with an iperf3 server, and a resolver address with no server
behind it. It checks that the first sample only sets the baseline; that a 4-second download shows
in the next row and fires the rate rule; that the next quiet sample ends it; that a dns rule `for 2`
fires on the second failure and isn't repeated while it holds; the other end down (no carrier:
down and gateway alerts), back up (both end, two link changes fire flap), ICMP dropped at the
router (gateway); c0 made again (counters from 0: read as a reset, not a wrap); usage over the hour,
as JSON and text; the rules and the log; today's file; a day older than kept removed; `--dry-run`
writing nothing; a second sample while one runs refused; a rules file others can write to
ignored; a data directory that is a link, or another user's, refused; reading as nobody, and
sampling or turning monitoring on as nobody refused; and what a sample costs.

```bash
docker run --rm --privileged -v "$PWD/work:/work" IMAGE sh /work/e2e-netmon.sh
```

`e2e-netmon-systemd.sh` runs it for real, on a booted system (sweep.py runs it on each
distribution) or where cron and no systemd run: `net monitor on` writes the default rules and the
timer (`systemd-analyze verify` has nothing to say about the units) or the cron line; samples
arrive on their own; an alert reaches the journal at priority warning and the panel's alert log;
the gateway rule's ping works inside the hardened service; usage reads as nobody; `off` removes
the timer or the line and keeps the data; and rolling `off` back brings the timer back.

Results (this branch's build for glibc 2.17):
- `e2e-netmon.sh` in a privileged Debian 12 container: 32 passed, 0 failed. A sample without
  probes takes 4 to 6 ms (`ip netns exec` included) and 5 ms of CPU.
- `e2e-netmon-systemd.sh` on booted Debian 12 and 13, Ubuntu 22.04 and 24.04, Fedora 41 and 44,
  AlmaLinux 8, 9 and 10 and Arch (systemd 239 to 262): 20 passed, 0 failed each; with cron and no
  systemd (Debian 12): 15 passed. `systemd-analyze security` rates the service 2.2 (systemd 239)
  to 2.6, OK; 7.7 to 7.9, EXPOSED, before its sandbox (below). The gateway rule pinged from inside
  the sandboxed service on AlmaLinux 8 and 9; the other containers have no ping, which the rule
  reports ("not checked: ping isn't installed").
- The two tabs with real samples, driven with pyte in the lab container (traffic on lo, a rate
  and a dns rule alerting): the table, Enter's details, the range, the alerts, a rule's details,
  the log, the new rule form, monitoring on (here: why not): 10 passed.
- Network's walk (`AUDIT_SECTIONS=6`: every screen, popup and key of its 20 tabs) and the latency
  check, as root and as nobody: Debian 12 182 and 161 screens, Ubuntu 24.04 178 and 164,
  AlmaLinux 8 187 and 160, Arch 181 and 164, Fedora 44 183 and 163 (one build earlier, the
  same screens); 125 views each, none over 0.5 s, the slowest 0.25 s (Packages › Catalog).
- The command line on all 15 sweep distributions, root and nobody (`e2e-netdiag-cli.sh`, now with
  the monitor's commands): 47 passed, 0 failed each. Unit tests: 637 passed.

Found and fixed on the way:
- The service ran with everything root has: `systemd-analyze security` 7.9, EXPOSED. It now keeps
  CAP_NET_RAW only (ping, for the gateway rule), the sockets it opens (UNIX, INET, INET6,
  NETLINK), a syscall filter, private /dev and /tmp, no namespaces, no writable-executable memory,
  the file system read-only but its StateDirectory: 2.2 to 2.6. Every directive is in systemd
  239; `systemd-analyze verify` has nothing to say on 239 to 262, and the journal entry still
  arrives through the private /dev.
- Usage read every row of the range into memory, and the tab read it again every 20 seconds: a
  month of 5 interfaces (216,000 rows) took 0.11 s and 39 MB each time. It now adds up while it
  reads (0.07 s, 9 MB for any range, the same output) and reads again only after a new sample.
- A first sample (or a dry run) said "0 interface(s)": it now lists what it read.
- `systemd-analyze verify` follows Documentation=man:ctrlpanel(1) with man; a copied binary has
  no man page, and each systemd words that its own way (239, 252 and 262 differ): the check leaves
  those lines out.

### Egress profiles and Prometheus

`e2e-netegress.sh` drives Network › Egress and the egress rules in the same kind of namespace lab:
a client behind a router that accepts on every port used, connections held open by
`egress-hold.py` (python, inert) through repeated samples. The positives copy what was reported:
Redis turned miner, known on 6379 and then on a pool's 14433 (Migo, Cado Security and Darktrace
2024, https://www.darktrace.com/blog/migo-a-redis-miner-with-novel-system-weakening-techniques),
a mail gateway's `openssl s_client -connect IP:8080` (Barracuda ESG, Mandiant 2023,
https://cloud.google.com/blog/topics/threat-intelligence/barracuda-esg-exploited-globally), and
a program that deleted its own file. The negatives: what runs at the first sample (the
baseline), inbound connections to a port served here, loopback, the same connections again, a
rule still learning, a port rule that names another program. The variations: argv[0] and comm
changed (`[kworker/0:1]`, `kworker`: the profile names the file that runs), connected UDP, an
IPv4-mapped IPv6 socket (skipped where the kernel has no IPv6; the mapping is in the unit tests),
interpreters named by their script, `python -c`, another user's process, a burst of 8 new
programs (5 alerts and one that counts the rest), a connection that comes and goes between two
samples (not seen: the documented blind spot). Then the profile as root and as nobody (counts
only), the metrics, the textfile (written atomically; a directory that is a link refused), a
destination older than kept forgotten and new again when it comes back, a corrupt profile, and
the rule refusals.

```bash
docker run --rm --privileged -v "$PWD/work:/work" IMAGE sh /work/e2e-netegress.sh
```

`e2e-netmon-systemd.sh` (above) now also checks, where systemd runs: the sampler's service names
another user's connection from inside its sandbox (CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH), the
textfile written through `ReadWritePaths=` and taken away again, an older service file updated
by `monitor on`, and the endpoint: GET 200 with `text/plain; version=0.0.4`, HEAD without a
body, 404, 405, each scrape a dynamic user with no capabilities and no new privileges, a client
that sends nothing dropped after 5 seconds, six that hang up mid-answer (three with a reset) not
counted as failures, `systemd-analyze verify` silent, another address refused at the socket and
answered once allowed, a busy port refused, bad input refused, `off` leaving nothing listening.

Results (this branch's build for glibc 2.17):
- `e2e-netegress.sh` in a privileged Debian 12 container: 43 passed, 0 failed (IPv4-mapped IPv6
  skipped: no IPv6 in this kernel).
- `promtool check metrics` (Prometheus 3.17) on the lab's metrics, the endpoint's and the
  textfile, and on metrics with hostile label values (`"`, `\`, spaces): nothing to say. A real
  Prometheus scraped `net metrics --http` behind an inetd-style listener (each connection as
  standard input and output, as `Accept=yes` gives it): target up, the hostile labels read back
  exactly; node_exporter read the textfile, `node_textfile_scrape_error` 0.
- `e2e-netmon-systemd.sh` on the 15 sweep distributions (systemd 239 to 262): 43 passed, 0 failed
  each. Debian 12, Ubuntu 24.04, AlmaLinux 8, Rocky 8, Arch and Fedora 44 ran the final build;
  the other nine the build one step before it (the same but for the interpreter list and the
  total cap, which this suite doesn't reach). Another address was refused at the socket and
  answered once allowed on every one, AlmaLinux 8 and Rocky 8 (systemd 239) included.
  `systemd-analyze security`: the sampler 2.7 (systemd 239) to 3.1, OK, for its two new
  capabilities (2.2 to 2.6 before); a scrape 0.8 (239, SAFE) to 1.3, OK.
- Network's walk (`AUDIT_SECTIONS=6`: every screen, popup and key of its 21 tabs) and the latency
  check, as root and as nobody, on the final build: Debian 12 197 and 180 screens, Ubuntu 24.04
  196 and 181, AlmaLinux 8 206 and 184, Rocky 8 204 and 184, Arch 209 and 191, Fedora 44 197
  and 179, all passed; 126 views each, none over 0.5 s, the slowest 0.28 s (Packages › Catalog
  on AlmaLinux 8, Kernel › Hardware on Arch).
- Network › Egress with real samples, driven with pyte as root and as nobody (`egress_ui.py`): the table, a
  deleted program, Enter's destinations, the alert form for the selected program, the
  Prometheus form, ↓ in Alerts and in TCP health, nobody seeing counts and no destinations: 21
  passed, 0 failed.
- The command line on all 15 sweep distributions, root and nobody (`e2e-netdiag-cli.sh`, now with
  `net metrics`, `--http` fed from a file, `net egress` and the new refusals): 63 passed, 0
  failed each. Unit tests: 644 passed.

Found and fixed on the way:
- `net metrics --http` was refused by the option parser ("unknown option --http") before the
  command saw it: every scrape through the socket would have failed. The unit tests called the
  HTTP code directly; the real Prometheus scrape found it. `--http` is now a global option, and
  the command-line check feeds it a request from a file on every distribution.
- A program new in a sample with two connections was reported as new and then as connecting to
  a new address. One alert per new program now.
- A scraper that hung up mid-answer ended the scrape with SIGPIPE and left a failed unit in
  `systemctl --failed` (seen once on Ubuntu 26.04). The scrape now ignores SIGPIPE and a closed
  or reset connection.
- ↑ and ↓ didn't move the selection on Usage, Alerts and Egress, nor on Diagnose's tables (the
  views never passed them to their table; only the mouse could). Found by the pyte check.
- systemd skips `IPAddressAllow=`/`IPAddressDeny=` where the kernel or hierarchy lacks cgroup
  eBPF, logging it only at debug level (systemd.resource-control(5): "These settings will have no
  effect in that case"). An endpoint on an outside address is now refused where the unified
  cgroup hierarchy isn't mounted, its plan says a firewall rule is the second lock, and the
  scrape service has `IPAddressDeny=any` of its own, as the man page advises.
- RHEL 8's system Python is /usr/libexec/platform-python3.6, which the interpreter list didn't
  know: every system Python script (dnf among them) was one program. Found by the systemd suite
  on AlmaLinux 8 and Rocky 8; `platform-python` (and `python3.6m`-style names, pypy, zsh, ksh)
  are in the list now.
- The profile's first sample alerted on everything already running when a rule had `after 0`:
  it is now the baseline, as the first sample is for the rates.
- The profile was capped per program (1,000 destinations) and in programs (2,000): a user
  opening connections from many programs could grow it toward two million entries, read and
  written by root each minute. 20,000 destinations in all now (500 programs), the oldest seen
  going first: 1.5 MB, a sample 24 to 31 ms (20 ms of CPU, 12 MB at most).

### Packet capture

`e2e-netcap.sh` drives Network › Capture in the namespace lab: a client (c0) and a router (r0)
with a DNS server (UDP and TCP, `capture-lab.py`), an HTTP server, TLS on 443 (ALPN h2) and on
8443, an SSH banner, iperf3; the client sends DNS (an answer, an NXDOMAIN, one over TCP), HTTP
with a Host, two TLS ClientHellos, an SSH identification, a DHCPDISCOVER, a QUIC v1 Initial, an
NTP request and pings, while `ctrlpanel net capture c0` and tcpdump both capture. Checked: a line
for every one of those, the directions, the program behind the long TLS connection (and how many
of the few-millisecond ones were named), the start and end of the capture in the system log
(a /dev/log of the test's own), the file 0600 and root's. Then Wireshark: tshark reads
our file (LINUX_SLL2) and gives the same DNS names, TLS server names, HTTP hosts, DHCP host
names and packet count, the same QUIC version, SSH line, ALPN, NTP mode and ARP; we read
tcpdump's Ethernet pcap and give the same names and the same lines as the live capture, and the
same file turned into pcapng and nanosecond pcap by editcap reads identically, packet for packet.
Then filters live and on a file, a name in a filter refused, an existing file and a link at the
file's path refused (the link's target untouched), the size limit (the file stops whole), nobody
refused a capture and root's file but reading a public one, promiscuous mode on one interface
(the client's broadcast seen as bcast) and gone with the socket, a bad interface, a file that
isn't a capture, a cut file, Ctrl-C (the summary printed, the file whole), an escape sequence in
a DNS name shown escaped, and a busy link: its packet rate, drops and CPU.

```bash
docker run --rm --privileged -v "$PWD/work:/work" IMAGE sh /work/e2e-netcap.sh
```

`capture_ui.py` drives the tab through a terminal (pyte): the form with a filter and a time, the
packets arriving, a packet's layers and bytes, conversations, names, hosts and protocols, a
capture saved (0700 directory, 0600 file) and one stopped with s, clear, a file opened; as
nobody, capturing refused (with the panel's restart as root) and a file opened.

Results (this branch's build for glibc 2.17):
- `e2e-netcap.sh` in a privileged Debian 12 container with tshark 4.0.17 and tcpdump 4.99.3: 55
  passed, 0 failed on the final build (54 of 54 in two runs before the system log check came). Short-lived conversations named: 3 of 5 with a
  sweep running on the same machine; curl and dig every time on a quiet one. A busy veth (iperf3,
  15 to 19 Gbit/s): 52,000 to 69,000 packets a second captured, about half of one core, the
  kernel dropping 0.02 to 0.4%, and 2.2% once with three sweep containers busy beside it.
- `capture_ui.py`: 23 passed, 0 failed.
- The command line on all 15 sweep distributions, root and nobody (`e2e-netdiag-cli.sh`, now with
  a capture while `getent` looks a name up: 4 DNS packets on each, the file 0600, read back,
  nobody refused then reading it): 73 passed, 0 failed each.
- Unit tests: 653 passed, among them the decoders, the filter, pcap and pcapng both ways; the
  fuzz test (mutated packets, damaged pcap and pcapng files, random filters) also at 200 times
  its usual size (140,000 cases): nothing panicked, looped or over-allocated.
- Network's walk (`AUDIT_SECTIONS=6`: every screen, popup and key of its 22 tabs, forms sent as
  they open) and the latency check, root and nobody, on the final build: Debian 12 205 and 190
  screens, Ubuntu 24.04 204 and 187, AlmaLinux 8 213 and 193, Rocky 8 210 and 194, Arch 215 and
  197, Fedora 44 203 and 186, all passed; 127 views each. With three walks sharing four cores,
  Rocky 8 had three views over 0.5 s (Packages › Catalog 0.57 s, Security › Checks, Kernel ›
  sysctl, none of them touched here); on its own it passed 127 of 127, root and nobody, the
  slowest 0.41 s. One build earlier the walk had found the open form's empty-path message
  (": No such file or directory"), fixed above.

Found and fixed on the way:
- Flags in the order Wireshark shows them (`[PSH, ACK]`); a host talking to itself counted once;
  the duration is the capture's, not the first to last packet's.
- The program behind a short connection was missed: the program list was read again only 500 ms
  after a miss, by `ss`, by which time curl and dig had gone. A miss now looks up that one port
  at once (its inode in /proc/net/tcp or udp, then the process holding it, newest first), with a
  negative cache and a budget of 50 a second so forwarded traffic can't make it scan endlessly.
- Opening a capture with no file named said ": No such file or directory": the form (and
  `read` and `write` on the command line) now ask for the path instead.
- The test's own Ctrl-C reached the shell around the capture, not the capture: jobs are started
  with `ip netns exec` directly so `$!` is the program.
- A capture left no trace: it now writes its start and end to the system log (ctrlpanel-capture,
  facility auth), with the interface, the file and the user (SUDO_USER under sudo). Interface
  names, which Linux lets hold control characters, are escaped before they are shown.

### The live list of connections

`e2e-conns.sh` holds `ctrlpanel net connections` and `watch` against connections whose bytes are known.
`conns-lab.py` is both ends: a server here, one in a network namespace joined by a veth pair (cl-other),
one in a namespace without a number (`unshare -n`), and clients that each do one thing. The judges are the
client's own count, `ss -tnpie` before and after, Python's hashlib for the Community ID, and the lab's
knowledge of who does what.

- The list: a unit's download (process, program, script, user, unit, direction, state, both ends, bytes
  between what ss says before and after), every connection of ss there and no other, a process that calls
  itself kworker/9:9 named by its file, both ends in both other namespaces with their names, the text's
  columns and last line.
- The filter: 48 filters (54 with IPv6), each compared with what the lab says of the whole list taken before
  and after; 32 wrong ones refused with a sentence, exit code 1 and nothing on standard output; and what a
  filter by program or direction can't tell is counted in the last line.
- What can't be looked into: root without CAP_SYS_PTRACE, root in a PID namespace of its own, and an
  ordinary user whose own process refuses (PR_SET_DUMPABLE) are told so, and never "no process"; a kernel
  that calls itself 3.10 doesn't report closed sockets, and the last line says what that means.
- Who began a connection: a program that listens on the port it connects from, one that listens no more, one
  with a low port: all told right by the kernel's counters; UDP from a port that is open for all can't be told,
  and is counted.
- Odd holders: a server that listens here and went to another network namespace, sockets in a namespace that
  only `ip netns` keeps, a connection that waits to be accepted, a program that Python reads from a pipe or
  takes from its command line (its text, with a password in it, is nowhere in the list).
- One watch (as JSON, as text, as nobody, and with a filter) runs beside 200 short connections and 50 the
  other way, 20 refused, 10 reset at once and one after a look had seen it, 20 closed here first while the
  other end stays, 20 UDP sockets that never send, 20 whose sockets are in a namespace that no process is in,
  2,000 held and closed at once. At the end, more than a minute after those that leave FIN-WAIT-2 and
  TIME-WAIT behind: each opened once and closed once, with its exact bytes (received may be one more: the
  FIN), and the sum after Ctrl-C is the sum of the lines.
- The end of a watch: one more look, so that what opened just before Ctrl-C is there; five connections asked
  for, of which one is answered late, one is given up and three never have an answer; a reader that takes
  nothing more, and /dev/full.
- strace counts the namespaces entered over ten looks, `getrusage` what 30 seconds of watching 4,000 ends
  cost against `ss -tnpi` once a second. No check depends on the machine's speed: each waits for what it
  needs to see (a connection made afterwards that a look has found), not for a time.

```bash
SUITES="e2e-conns.sh conns_ui.py" python3 tests/e2e/sweep.py BINARY OUTDIR deb12 alma8
```

`conns_ui.py` drives the two pages: rows that appear, move, close (dim) and fail (red); `c`, `a`, a right
and a wrong filter, also letter by letter; Enter's box, `p`, `w`; the sort by key and by a click; the columns
further right; Traffic, its Enter, `o` and Esc. While five newer connections a second push the rows down, the
box's buttons, Copy and a double click still mean the row they were about; a program that takes another name
is still found; and beside 5,200 newer ones a sort by rate still begins with the busiest. It takes about five
minutes, and python3.12 on AlmaLinux 8 (pyte needs 3.8).

Results (0.6.6 and the live list, the release build for glibc 2.17):
- `e2e-conns.sh`: 133 checks where the image has strace (Debian, Ubuntu, Arch), 132 where it hasn't: all
  passed on Debian 13 and AlmaLinux 8, and 143 in a Fedora 44 guest (kernel 6.19, SELinux enforcing, IPv6).
  The build before, with four checks fewer, passed on all nine distributions.
- `conns_ui.py`: 165 passed, none failed, on each of the nine distributions with the build before, and on
  Debian 13 and AlmaLinux 8 with this one.
- Run one of them at a time: a container hears the closes of its host and so of the other one, and more than
  5,000 a second for three seconds silence every watch on that kernel for 30 (the suite then says so).
- Watching 4,000 ends for 30 seconds: 0.5 to 0.6 s of one processor (`ss -tnpi` once a second in both
  namespaces: 1.9 to 2.8 s).
- With wrong expectations written into both on purpose (74 of the first suite's checks, 35 in the second,
  some in every group), each of those checks failed.

By hand, ctrlpanel in a container of its own (`docker run --network host --pid host`, Docker 29, 15
connections on the host and 24 in six other namespaces): with `--cap-add SYS_PTRACE` all 15 were named and
the 24 left out with a word, with `--cap-add SYS_ADMIN` as well all 39 were there; without SYS_PTRACE, or
without `--pid host`, none of the 15 had a name. Of ten connections that a container on the bridge made
to itself, each over in milliseconds, a watch in such a container (SYS_PTRACE and SYS_ADMIN) told none,
and with `--cap-add NET_BROADCAST` both ends of all ten. Docker's AppArmor profile stands in the way too:
under `aa-exec -p docker-default` in a Debian 12 guest (kernel 6.1) root with every capability could name
none of the lab's 4 connections, and without the profile all 4.

A container hears of connections that closed in its host's namespace too (the veth pair gives that one a
number there): lines about `nsid 0` in a sweep are the machine's own.

### The closer look at the list

`e2e-closer.sh` holds `net connections watch packets hook` against programs that know what they did.
`closer-lab.py` is both ends, one here and one in a network namespace joined by a veth pair (cz-other); it
needs nothing but python3 (3.6 or later). The judges are the clients' own counts, the numbers of their own
processes, and bpf(2) and /proc, read by the suite itself.

- Clients that are gone at once: 200 each of UDP with connect(2), UDP with sendto(2), TCP, and TCP to a closed
  port, eight at a time. Each is a process of its own that takes a name (PR_SET_NAME), every second one as uid
  65534, sends a number of bytes that no other one sends, reads its answer and is gone. Every one must be one
  connection, opened once and closed once, with its process, its user, its name (its file, where somebody could
  still look it up), its bytes both ways and its datagrams, as JSON and as a line of text; and the servers' ends in
  the other namespace the same, one row for each client of one unconnected socket, over after a minute of silence.
  Then a program that has a port and closes it, and another one that sends from the same port right after; and
  2,200 connections of one program, more than the list keeps, before everything that follows.
- Names: a whole TLS 1.2 handshake (without a certificate: AECDH), a ClientHello of 1,800 bytes in three packets, QUIC version 1
  and 2 and one whose ClientHello is in two datagrams with its end first, HTTP on port 8081, DNS over UDP and TCP,
  an address that a DNS answer had just named, and two connections with the same two ends right after each other,
  which must not take each other's name. Nobody answers the QUIC packets: the lab makes them itself, with
  AES, GCM and HKDF of its own, which it first proves with the examples in RFC 9001 (Appendix A) and RFC 9369.
- Protocols: conversations of SSH, MySQL, PostgreSQL, Redis, MQTT, FTP, BitTorrent, SNMP, STUN, WireGuard, OpenVPN,
  NTP, SSDP and NetBIOS, recorded from real programs, on ports of other numbers where the protocol can be told there.
  40 bytes of nothing to TCP and UDP port 443 are TLS and QUIC by their port only: `by_port`, and a question mark.
- Secrets: every path, query, password, token, cookie, community, topic and key that the lab sends holds one word. It is in
  none of the files that the watches wrote, nor in the system log.
- Filters: six watches with one each (`app:`, `name:`, `proto:`, `iface:`, `container:`, `not app:`) told of exactly what the watch
  without one says they should, each once; and one that reads a single interface has no names from the others.
- Somebody else's address: a namespace that gives itself one of the other's gets none of its connections, and what it sends in this
  machine's name is its own line. So is what one with a part of the card (macvlan on cz0) sends that way, which only the link
  address tells, and the name that it asks a DNS server for in this machine's name isn't that of a connection here.
- From outside: SYNs from an address that nobody has, to 300 closed ports and 40 times to an open one, are no
  connections, and the sum says who tried how many.
- Rights: the refusals as nobody; root without CAP_NET_RAW, without CAP_SYS_ADMIN and in a PID namespace goes on, and
  says what is missing and why. The process that reads packets is uid 65534 in no group, with no capability, with
  seccomp, no_new_privs and nice 10, and has one packet socket, pipes and no file. The rootkit scan finds nothing in it, and does find
  a program that took its name.
- Nothing is left: before each end the suite writes down the eBPF programs, their links and table, the process and its
  packet socket, and looks for each of them afterwards. Without `packets` and `hook` there is none of it from the start.
- The system log has a start and an end for each closer look, with the program's number.

The kernel notes the process numbers of the machine, so `hook` is refused in a PID namespace of its own: there the
suite checks the words of the refusal, leaves out who made each socket, and says so in its last line. `sweep.py` runs both
suites in the container's files and network, but outside its PID namespace (`OUTSIDE`). By hand:

```bash
SUITES="e2e-closer.sh closer_ui.py" python3 tests/e2e/sweep.py BINARY OUTDIR deb12 alma8
# or in a container that needs no systemd
docker run --rm --privileged --pid=host --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup \
  -v "$PWD/work:/work" IMAGE sh /work/e2e-closer.sh /work/ctrlpanel
```

Where there is no /dev/log the suite is the system log itself, for as long as it runs. It takes three to four minutes
(a minute of it waiting for UDP to be over), and no check depends on the machine's speed.

`closer_ui.py` drives the pages, not as a dry run: the form and what it says each part does and leaves behind, and what
it says when nothing is ticked; the title, the process and the eBPF programs once it has begun; rows with their
protocol and name (TLS, QUIC, HTTP, DNS, `QUIC?`), a login in the clear in yellow, programs that were gone at once;
three boxes; `t` before and after 300 closed ports were tried; Traffic, where a program that sends UDP moves, and
`o`; the box of that connection once it is over, with the client's own count to the byte; `s`, after which nothing
is left; a closer look that ends by itself because nobody looks at the list for two minutes, and doesn't begin
again; the same column and box in 80x24; and in Capture a request whose secrets are held back until `a`. It takes
five to eight minutes, and python3.12 on AlmaLinux 8 (pyte needs 3.8).

Run them one at a time on one machine: they use the same addresses, and each sees the other's namespaces.

Results (0.6.6 and the closer look, the release build for glibc 2.17): `e2e-closer.sh` 132 passed, none failed, on
AlmaLinux 8, and `closer_ui.py` 47, none failed, on Ubuntu 24.04. In virtual machines, where the kernel is the distribution's own, 200 clients of each of ten kinds (UDP connected
and not, TCP, refused TCP, over IPv4, IPv6 and IPv4 inside IPv6), all gone at once: none of 2,000 with a wrong program or a wrong
count on AlmaLinux 8.10 (4.18), Debian 12 (6.1), Ubuntu 24.04 (6.8) and Fedora 44 (6.19), and no process, eBPF program or packet
socket left after `kill -9`.

Results for 0.7.1 (the release build for glibc 2.17, in containers on Linux 6.18): `e2e-closer.sh` 135 passed, none failed,
on all nine distributions; `e2e-conns.sh` 133 or 132 (without strace) on all nine; `closer_ui.py` 49 and `conns_ui.py` 171
on Ubuntu 24.04, AlmaLinux 8, Fedora 44 and Arch; `e2e-netcap.sh` 73, `capture_ui.py` 34, `e2e-netegress.sh` 43 and
`egress_ui.py` 21 on Ubuntu 24.04. A program beside them that opens tens of thousands of sockets makes the kernel drop
messages, or forget who made some: then these suites fail, and say so.

In a virtual machine with AlmaLinux 10.3 (Linux 6.12): none of 2,000 short clients wrong, 0 of 96 connections over VLANs,
bonds and bridges wrong, 20 of 20 through a published port (10 of 20 where nf_conntrack_netlink isn't loaded: UDP is listed
twice there, and the sum says so), and none of 375 while the clock was set back and forth by hours. The builds before it
gave the same on AlmaLinux 8.10 and 9.9 and Debian 12 and 13. A guest that stands still for half a minute, as its host is
busy, logs "soft lockup" with the name of whatever ran then: seen with `systemd`, `date`, Python and once with this program.

### GeoIP and WHOIS

`mmdb-diff.py` holds the panel's MaxMind DB reader against MaxMind's own (python3-maxminddb):
the ignored unit test `sys::mmdb::tests::conformance_files` looks every address of a list up in
every file of MaxMind's conformance set (github.com/maxmind/MaxMind-DB, test-data: 24, 28 and
32-bit records in IPv4, IPv6 and mixed trees, the decoder file with every type, nested and pointer
files, broken pointers and a broken search tree, the GeoIP2 City and Country and GeoLite2 ASN test
databases), and the script compares each answer, value and network length, with MaxMind's.

```bash
python3 tests/e2e/mmdb-diff.py ips /tmp/ips.txt
CTRLPANEL_MMDB_DIR=test-data CTRLPANEL_MMDB_IPS=/tmp/ips.txt CTRLPANEL_MMDB_OUT=/tmp/ours.jsonl cargo test --release conformance_files -- --ignored
python3 tests/e2e/mmdb-diff.py compare test-data /tmp/ours.jsonl
```

`whois-live.sh BINARY` asks the live registries (root, HTTPS to them): addresses and AS numbers of
each of the five RIRs and of a national registry behind LACNIC, and domains under four
registries; each answer is checked against the same registry's raw RDAP JSON, fetched again with
curl and read with jq (name, handle, country, registration date, abuse contacts). Then, under
strace, private, shared, loopback, link-local, documentation, multicast and unique local
addresses and private, documentation and reserved AS numbers start no curl and open no
connection; the bootstrap cache is 0700 and a second lookup doesn't fetch IANA's files again; and
bad queries (`-x`, `--output=...`, a URL) are refused.

`geo_ui.py BINARY` drives the panel through a terminal (pyte): a capture file with public,
private and documentation addresses opened in Network › Capture; the WHERE columns of the
conversations and hosts and a packet's places; `w` on a public host (ARIN's record, with its
GeoIP place and the DB-IP credit), on a private one (answered here: strace counts no curl), on a
name (the domain's record); `G`, the form and its download (both files replaced, 0644, nothing
left behind); Network › Connections; then with no database, and as nobody.

Results (this branch's build):
- MaxMind's own reader against the panel's on DB-IP's Country and ASN Lite databases of December
  2026: 28,563 addresses (19,592 IPv4 and 8,971 IPv6, random and the edges of the networks they
  fell in) gave the same country, AS number, organisation and network length every time; the C
  library (mmdblookup) agreed with the Python reader on a sample of 300.
- MaxMind's conformance files: 45,771 lookups (19 files, 2,409 addresses each), 45,771 the same,
  3,630 of them with data; the broken files' damaged answers refused by both.
- `whois-live.sh`: 50 passed, 0 failed (ARIN, RIPE NCC, APNIC, LACNIC and registro.br, AFRINIC;
  Verisign for .com and .net, Nominet, Public Interest Registry). Port 43 is closed in the test
  machine's network, so whois(1) itself couldn't be the reference: the registries' JSON was.
- `geo_ui.py`: 32 passed, 0 failed.
- The command line on all 15 sweep distributions, root and nobody (`e2e-netdiag-cli.sh`, now with
  no database, then DB-IP's files in /usr/share/GeoIP, WHOIS of private and reserved numbers with
  no network, bad input, `net geoip update` refused to nobody): 99 passed, 0 failed each.
- Unit tests: 662 passed, among them every record size and type and the pointer forms through a
  test writer, damaged files, the special ranges, the bootstrap's longest match, and answers of
  each registry's shape with escape sequences in them. The fuzz test (damaged databases and
  registry answers) at 200 times its usual size: 60,000 files, 16,379 of them still opening and
  probed, and 60,000 answers: nothing panicked, looped or over-allocated.
- Lookups: one address 19 ms from start to end (reading the two databases, 18 MB), 2,000 in
  25 ms, 20,000 in 137 ms; 39 MB resident at most.
- The walk (`AUDIT_SECTIONS=6`, every screen, popup and key of Network's tabs, forms sent as they
  open, in --dry-run: `G`'s download answered "dry run: ... would be downloaded") and the latency
  check, root and nobody, on the final build: Debian 12 213 and 192 screens, Ubuntu 24.04 214 and
  192, AlmaLinux 8 219 and 197, Rocky 8 219 and 196, Arch 225 and 205, Fedora 44 210 and 189, all
  passed; 127 views each, none over 0.5 s (the slowest 0.48 s, AlmaLinux 8's Settings › About).

### fish

In fish the commands are the same, except the `for` loops (`for d in noble stonking alma9 alma10;
...; end`), `$(...)`, which is `(...)` there, `${spec%%:*}` (use `string split -f1 : $spec`),
`export GNUPGHOME=...` (`set -gx GNUPGHOME (mktemp -d)`), and the heredoc above, which you write as
a file and `sudo cp` into place.

## SELinux, AppArmor and LSMs in QEMU

A container can't load an SELinux policy or AppArmor profiles of its own, and shares its host's
LSMs, so these run in VMs driven by `qemu_vm.py` (TCG is enough; every semanage or semodule change
rebuilds the policy, about a minute each without KVM). Fedora Cloud needs a cloud-init seed that
sets a root password; Debian's nocloud image logs root in without one.

```bash
sudo apt-get install -y qemu-system-x86 qemu-utils cloud-image-utils
curl -LO https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-nocloud-amd64.qcow2
curl -LO https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2
printf '#cloud-config\ndisable_root: false\nchpasswd:\n  expire: false\n  users:\n    - name: root\n      password: ctrlpanel\n      type: text\nssh_pwauth: false\n' > user-data
printf 'instance-id: fed44\nlocal-hostname: fed44\n' > meta-data && cloud-localds seed.iso user-data meta-data
mkdir -p work && cp target/x86_64-unknown-linux-gnu/release/ctrlpanel tests/e2e/e2e-selinux.sh tests/e2e/e2e-apparmor.sh tests/e2e/mac_ui.py work/
```

```bash
export CTRLPANEL_WORK=work
CTRLPANEL_VM_SEED=$PWD/seed.iso CTRLPANEL_VM_PASSWORD=ctrlpanel python3 tests/e2e/qemu_vm.py boot fed44 Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2 3072
CTRLPANEL_VM_PASSWORD=ctrlpanel python3 tests/e2e/qemu_vm.py run fed44 'sh /work/e2e-selinux.sh /work/ctrlpanel' 2900
CTRLPANEL_VM_PASSWORD=ctrlpanel python3 tests/e2e/qemu_vm.py run fed44 'python3 /work/mac_ui.py' 900
```

```bash
python3 tests/e2e/qemu_vm.py boot deb12 debian-12-nocloud-amd64.qcow2 3072
python3 tests/e2e/qemu_vm.py run deb12 'sh /work/e2e-apparmor.sh /work/ctrlpanel 1' 1400
python3 tests/e2e/qemu_vm.py reboot deb12
python3 tests/e2e/qemu_vm.py run deb12 'sh /work/e2e-apparmor.sh /work/ctrlpanel 2' 600
python3 tests/e2e/qemu_vm.py reboot deb12
python3 tests/e2e/qemu_vm.py run deb12 'sh /work/e2e-apparmor.sh /work/ctrlpanel 3' 600
python3 tests/e2e/qemu_vm.py run deb12 'python3 /work/mac_ui.py' 900
```

`mac_ui.py` needs pyte in the guest (`dnf install python3-pyte`, `apt-get install python3-pyte`;
behind a TLS-inspecting proxy, install its CA in the guest first).

## auditd rule sets in QEMU

auditd needs a kernel of its own (a container's audit is its host's), so `e2e-auditd-rules.sh`
runs in the same VMs: Fedora Cloud has auditd, Debian's nocloud image needs `auditd` and
`libauparse0` installed (`apt-get download` them in a Debian 12 container and `dpkg -i` them from
the work folder if the guest has no network). It drives the CLI: the default file filled by
`watch`, `rule add` and `pick`, a rule the kernel refuses rolled back with the old rules loaded
again, a rule removed with its comment, then every one of ctrlpanel's sample sets added on its
own, its keys checked in `auditctl -l`, each key it has a harmless trigger for tried
(`audit-triggers.sh`: a file made and removed where persistence goes, a setuid bit set on a copy
of /bin/true, /etc/shadow read by a person acting as root, a copy of /bin/true run from /var/tmp,
a sysctl written back with its own value...) and found with `ausearch -k KEY`, then every set at
once with all the triggers run and no record lost. The triggers that need a person write a
login uid to /proc/self/loginuid; those that need a service use `systemd-run`.

```bash
mkdir -p work && cp target/x86_64-unknown-linux-gnu/release/ctrlpanel tests/e2e/e2e-auditd-rules.sh tests/e2e/audit-triggers.sh work/
python3 tests/e2e/qemu_vm.py run fed44 'bash /work/e2e-auditd-rules.sh /work/ctrlpanel /work/audit-triggers.sh' 2400
```

What it found, fixed in the panel: a set naming a program that isn't installed (`exe=` on dash
or perl on Fedora) is refused by the kernel, which stops the whole load, so such rules are left
out; a rule loaded twice (picked into the default file, then its set added) fails the load with
"File exists", so a rule another rules.d file loads is left out or commented. And about testing
audit: `ausearch --start` takes the date and the time as two words in the locale's format;
`auditctl -l` prints a watch without an ABI as `-w`; the kernel keeps the first matching rule's
key, so a trigger meant for a broad rule must not match a specific one first.

## Test setups worth knowing

- Docker and Podman use a local image built from the container's own `/usr/bin/sleep` and its
  libraries (`setup-guests.sh`), so nothing is pulled. Containers run with `--network none`, and
  Podman's with `--cgroups=disabled`, because nspawn delegates no cgroup controllers here.
- "What happens at boot" is checked by restarting what starts guests at boot: docker.service,
  podman-restart.service, and `lxc-autostart -L` for LXC.
- grub-editenv probes the device under `/boot/grub/grubenv`, which the 26.10 container can't see;
  `e2e-guests.sh` first checks that ctrlpanel reports that failure (grub-set-default would have
  exited 0), then gives it a stand-in device and checks the real write.
- The AlmaLinux image has no diffutils or procps, so `e2e-alma.sh` compares files with sha256sum
  and reads sysctls from /proc/sys.

## What the panel costs at rest

`idle_cpu.py` opens each section in `--dry-run`, lets its first load pass (15 seconds, excluded),
then reads the panel's own CPU time over 25 seconds, the programs it waited for included. No
tracer is attached. Under strace each traced system call stops the panel, and #110's first
figures came out several times too high that way: Dashboard 0.43 CPU-seconds a second, Tuning
0.37, Processes 0.34. Those runs also counted the startup audit in the first section's figure.

On main as of #116 plus this branch, in this repository's Ubuntu 24.04 development container,
every section stays under 2% of one CPU:

| Section | CPU s/s | Section | CPU s/s | Section | CPU s/s |
|---|---|---|---|---|---|
| Dashboard | 0.0056 | Network | 0.0088 | Kernel | 0.0048 |
| Processes | 0.0112 | Storage | 0.0048 | Clean-up | 0.0060 |
| Services | 0.0040 | Users | 0.0060 | Tuning | 0.0064 |
| Startup | 0.0048 | Packages | 0.0048 | Containers | 0.0180 |
| Logs | 0.0052 | Security | 0.0064 | Troubleshoot | 0.0056 |

Containers is the highest: it asks docker for its containers on each refresh.

```bash
python3 tests/e2e/idle_cpu.py ./ctrlpanel 25 15
```

## Screenshots

The screens in `screenshots/` come from `capture.py`, a tour of every section and its tabs with the
dialogs and previews worth showing (each declined), in web01, a booted Ubuntu 24.04 container.
`capture-web01.sh` makes it, on a Docker host as root: the packages, a second container
(`cap2404-net`) that is its whole network, and the demo data (`capture.py --setup`):

```bash
sh tests/e2e/capture-web01.sh target/release/ctrlpanel cap2404    # about 5 minutes
docker exec cap2404 python3 /work/capture.py                      # the tour, about 10 minutes
docker exec cap2404 sh /work/incident-demo.sh                     # a made-up incident, then Investigate
docker exec cap2404 python3 /work/capture.py --only investigate
docker exec cap2404 sh /work/perfhist-demo.sh                     # a day of sysstat samples, about 6 minutes
docker exec cap2404 python3 /work/capture.py --only history
docker cp cap2404:/work/shots work-cap
python3 tests/e2e/render.py work-cap work-cap/out                 # needs pyte, rsvg-convert and Pillow
docker rm -f cap2404 cap2404-net
```

`capture.py --only logs,users` takes the tour in parts; its first lines name them. It reads the
screen through pyte and waits for what must be on it; what didn't come is listed at the end, and
the exit status is 1. Look at every picture all the same, then copy the `.png` files that are
right into `screenshots/`.

All addresses are documentation ones, and names resolve to them, so nothing of the host's network
is in a picture. What a container can't show is left out or as it is: the kernel's modules (where
the host has none), LVM volumes, the NFS server and the automount daemon (its maps show either
way). The kernel's command line is the host's, so a plain one lies over it while the pages that
name it are taken. Tables that would leave columns out at 150 columns are taken in a wider
terminal.

Storage's Disks, Disk health, RAID, Btrfs and Network disks, and Security's Controls, auditd and
SELinux need a kernel of their own. They come from a Fedora 44 VM (the image and `seed.iso` as in
[SELinux, AppArmor and LSMs in QEMU](#selinux-apparmor-and-lsms-in-qemu)) with five blank 1 GiB
disks, two of them SATA and one NVMe, because QEMU's virtio disks have no SMART.
`capture-vm-setup.sh` makes what the pictures show; its first lines say what that is:

```bash
mkdir -p work-vm && cp target/release/ctrlpanel tests/e2e/capture.py tests/e2e/capture-vm-setup.sh tests/e2e/netdisk-servers.sh work-vm/
export CTRLPANEL_WORK=work-vm CTRLPANEL_VM_SEED=$PWD/seed.iso CTRLPANEL_VM_PASSWORD=ctrlpanel
export CTRLPANEL_VM_DISKS=5x1G CTRLPANEL_VM_DISK_BUS=sata,sata,virtio,virtio,nvme
python3 tests/e2e/qemu_vm.py boot fed44 Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2 2048
python3 tests/e2e/qemu_vm.py run fed44 'dnf -y install --setopt=install_weak_deps=False mdadm nbd scsi-target-utils iscsi-initiator-utils lvm2 xfsprogs dosfstools btrfs-progs smartmontools policycoreutils-python-utils rpcbind python3-pyte' 1800
python3 tests/e2e/qemu_vm.py run fed44 'sh /work/capture-vm-setup.sh' 1800
python3 tests/e2e/qemu_vm.py run fed44 'python3 /work/capture.py --only storage-vm' 2400
python3 tests/e2e/qemu_vm.py run fed44 'python3 /work/capture.py --only security-vm' 2400
python3 tests/e2e/qemu_vm.py stop fed44
python3 tests/e2e/render.py work-vm/shots work-vm/out
```

Without KVM that takes about half an hour. The terminal is 184 by 54 here, the same shape as the
others: the columns of these tables need the width.

Connections as it looks closer (`s`) needs one as well: who makes a socket the kernel says only to a
program outside every container. So web01 is a virtual machine for those two pictures, and for the watch
shown in the README. `capture-closer.sh` makes it from Ubuntu's cloud image (`seed.iso` as above), alone
with a network namespace that plays its network on documentation addresses, takes them with
`capture.py --only closer-vm`, and removes both again:

```bash
curl -LO https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img
sudo CTRLPANEL_VM_SEED=$PWD/seed.iso CTRLPANEL_VM_PASSWORD=ctrlpanel \
  sh tests/e2e/capture-closer.sh target/release/ctrlpanel noble-server-cloudimg-amd64.img work-closer
python3 tests/e2e/render.py work-closer/shots work-closer/out      # and work-closer/watch.txt
```

The interface screens (`screenshots/net/`) come from a second container, whose only interfaces are
the test's own. `/etc/resolv.conf` gets the test's DNS server, because the form for a new
configuration starts from it:

```bash
mkdir -p work-net && cp target/release/ctrlpanel tests/e2e/e2e-net.sh tests/e2e/capture_net.py work-net/
docker run -d --name net2404 --hostname web01 --privileged -v "$PWD/work-net:/work" ubuntu:24.04 \
  sh -c 'until [ -e /go ]; do sleep 1; done; umount -R /sys/fs/cgroup; mount -t cgroup2 cgroup2 /sys/fs/cgroup && exec /sbin/init'
docker exec net2404 sh -c 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y systemd systemd-sysv dbus python3 python3-pyte iproute2 netplan.io network-manager openssh-server sudo'
docker network disconnect bridge net2404
docker exec net2404 sh -c 'echo nameserver 10.10.1.1 > /etc/resolv.conf; touch /go'
until docker exec net2404 systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do sleep 1; done
docker exec net2404 sh /work/e2e-net.sh /work/ctrlpanel
docker exec net2404 python3 /work/capture_net.py
python3 tests/e2e/render.py work-net/shots-net work-net/out
```

`capture_net.py` moves the change history of `e2e-net.sh` aside while it runs: it ends with a
change the test cut off on purpose, which the panel would report at start.

The flows (`screenshots/apps/`, `screenshots/manage/`, `screenshots/hardening/`) and the two theme
pictures come from another Ubuntu 24.04 container. It waits for `/go`, so that everything is in
place before systemd starts:

```bash
mkdir -p work-flow && cp target/release/ctrlpanel tests/e2e/capture_*.py work-flow/
docker run -d --name flow2404 --hostname web01 --privileged -v "$PWD/work-flow:/work" ubuntu:24.04 \
  sh -c 'until [ -e /go ]; do sleep 1; done; rm /go; umount -R /sys/fs/cgroup; mount -t cgroup2 cgroup2 /sys/fs/cgroup && exec /sbin/init'
docker exec -i flow2404 bash -e <<'EOF'
umask 022
export DEBIAN_FRONTEND=noninteractive
apt-get update
modules=$(apt-cache depends linux-image-generic | grep -om1 '6\..*-generic')
apt-get install -y systemd systemd-sysv dbus python3 python3-pyte openssh-server nginx haproxy cron \
  ufw chrony sudo fdisk iproute2 less kmod "linux-modules-$modules"
ln -s "$modules" "/lib/modules/$(uname -r)"
sed -i '/listen \[::\]/d' /etc/nginx/sites-available/default
rm -f /usr/sbin/policy-rc.d /usr/sbin/initctl /usr/bin/man
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nReadKMsg=no\n' > /etc/systemd/journald.conf.d/no-host-kernel.conf
for f in hostname hosts resolv.conf; do
  cp /etc/$f /tmp/$f; umount /etc/$f; cat /tmp/$f > /etc/$f; chmod 644 /etc/$f; rm /tmp/$f
done
touch /go
EOF
until docker exec flow2404 systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do sleep 1; done
docker exec flow2404 python3 /work/capture_apps.py
docker exec flow2404 python3 /work/capture_manage.py
```

What the lines after the installation are for: a container has no modules of the kernel it runs
on, so Could load gets those of Ubuntu's own kernel; nginx doesn't start on `[::]:80` without IPv6;
Rootkit scan reports the three files the image has beside its packages as unpackaged; a privileged container's journal
would take in the host's kernel messages; and Docker mounts the three files in `/etc` from the
host.

The hardening screens come after the apps, so that the change history has those edits in it too.
They need a network link of the container's own, `host0`. Give the host's end an address, set up
the container's end and the demo listeners, hold a connection open from the host (so Connections
shows a remote peer), then capture:

```bash
docker network disconnect bridge flow2404
sudo ip link add ve-flow type veth peer name host0 netns "$(docker inspect -f '{{.State.Pid}}' flow2404)"
sudo ip addr add 10.42.0.1/24 dev ve-flow && sudo ip link set ve-flow up
docker exec flow2404 python3 /work/capture_hardening.py --setup-only
python3 -c 'import socket, time; s = socket.create_connection(("10.42.0.2", 8443)); time.sleep(900)' &
docker exec flow2404 python3 /work/capture_hardening.py
docker exec flow2404 python3 /work/capture_themes.py /work/ctrlpanel /work/shots-themes /work/out capture
for d in apps manage hardening; do python3 tests/e2e/render.py work-flow/shots-$d work-flow/$d; done
python3 tests/e2e/capture_themes.py - work-flow/shots-themes screenshots tile
docker rm -f flow2404      # the link goes with it
```

`capture_hardening.py` turns ufw off first, applies the firewall fix for real, keeps it, rolls it
back from the history, and runs the audit commands in a pseudo-terminal so their colors show; the
renderer trims the empty rows under command-line output. `capture_themes.py` captures each theme
in the container and draws and tiles them on the host. Look at every picture, then copy the
`.png` files alone into `screenshots/`. With systemd-nspawn (`-b --network-veth`, the scripts
dropped into its `/work/queue`), the host's end of the link is `ve-` and the machine's name.

Each script waits for the text its next picture needs and stops with an error, the screen printed,
when that doesn't come; what it set up is put back either way. The meters in the header show the
host, so take the pictures while it has nothing else to do. Where Docker's host still has cgroup
v1, every container that mounts cgroup2 sees the same root: run no second one with systemd at the
same time, or give each a cgroup of its own the way `sweep-boot.sh` does (then the scripts have to
be started with `nsenter -t 1 -C`, or the panel finds no unit's processes).

### Arch with systemd 262 on a cgroup v1 host

systemd 262 refuses the legacy cgroup hierarchy ("Detected cgroup v1 hierarchy ... refusing
execution"), and Docker on a cgroup v1 host gives a container one. A privileged container can
mount its own cgroup2 hierarchy before systemd starts:

```bash
docker run -d --name archb --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    -v "$PWD/work:/work" archlinux:latest \
    sh -c 'umount -R /sys/fs/cgroup 2>/dev/null; mount -t cgroup2 cgroup2 /sys/fs/cgroup && exec /sbin/init'
```

```bash
docker exec archb sh -c 'pacman -Sy --noconfirm && pacman -S --noconfirm --needed python python-pyte pacman-contrib openssh arch-audit procps-ng'
```

```bash
docker exec archb bash /work/e2e-arch.sh
```

## Tuning on a real kernel

A distribution's kernel can take values the kernel's documentation doesn't list (Debian's and
Ubuntu's `kernel.perf_event_paranoid` 3 and Ubuntu's 4), and only a real kernel shows them (a
container reads its host's). The `kernel` group of `sweep_vm.py` runs both in each guest:

- `e2e-tuning.sh BINARY` (root):
  - `tune check` finds no value without a description (and prints this kernel's differences);
  - every setting with choices previews cleanly at its value now;
  - a value typed in that isn't a choice previews, saying what it means, while a word isn't taken;
  - four settings are set and rolled back (perf_event_paranoid, protected_fifos, kptr_restrict,
    tcp_slow_start_after_idle), each checked in /proc/sys and in the sysctl.d file.
- `tuning_ui.py BINARY`: opens every setting's form from Tuning › Settings and checks that it
  shows the value now, offers it as a choice even off the documented list, marks it in the list
  of what each value means, and previews that value. `ONLY=ID,ID` limits it to those settings;
  `DUMP=1` prints each form.

## Kernel modules in QEMU

Containers share their host's kernel, which may have no module support, so the module tests run
in a VM. TCG emulation is enough (no KVM needed):

```bash
sudo apt-get install -y qemu-system-x86 qemu-utils
curl -LO https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-nocloud-amd64.qcow2
mkdir -p work && cp target/x86_64-unknown-linux-gnu/release/ctrlpanel tests/e2e/e2e-modules.sh tests/e2e/modules_ui.py work/
```

```bash
CTRLPANEL_WORK=work python3 tests/e2e/qemu_vm.py boot deb12 debian-12-nocloud-amd64.qcow2 3072
CTRLPANEL_WORK=work python3 tests/e2e/qemu_vm.py run deb12 'sh /work/e2e-modules.sh /work/ctrlpanel 1' 900
CTRLPANEL_WORK=work python3 tests/e2e/qemu_vm.py reboot deb12
CTRLPANEL_WORK=work python3 tests/e2e/qemu_vm.py run deb12 'sh /work/e2e-modules.sh /work/ctrlpanel 2' 600
```

`modules_ui.py` needs pyte in the guest (`apt-get install python3-pyte`; behind a TLS-inspecting
proxy, install its CA in the guest first).


## Software RAID in QEMU

md arrays need a kernel and block devices of their own. `CTRLPANEL_VM_DISKS=4x256M` gives the
guest four blank disks with serial numbers ctrlpanel-1 to ctrlpanel-4 after its own (the system
disk is named first in the boot order). `e2e-raid.sh` and `raid_ui.py` find them by those serial
numbers, refuse to start without them, and touch no other disk. The guests have no route out:
the packages come from a container of the same release (`apt-get download mdadm python3-pyte
python3-wcwidth`, `dnf download mdadm libreport-filesystem`) and are installed from /work.

```bash
mkdir -p work && cp target/x86_64-unknown-linux-gnu/release/ctrlpanel tests/e2e/e2e-raid.sh tests/e2e/raid_ui.py work/
CTRLPANEL_WORK=work CTRLPANEL_VM_DISKS=4x256M python3 tests/e2e/qemu_vm.py boot raid debian-12-nocloud-amd64.qcow2 2048
CTRLPANEL_WORK=work python3 tests/e2e/qemu_vm.py run raid 'DEBIAN_FRONTEND=noninteractive dpkg -i /work/*.deb' 900
CTRLPANEL_WORK=work python3 tests/e2e/qemu_vm.py run raid 'sh /work/e2e-raid.sh /work/ctrlpanel' 1800
CTRLPANEL_WORK=work python3 tests/e2e/qemu_vm.py run raid 'python3 /work/raid_ui.py /work/ctrlpanel' 900
```

Installing mdadm on Debian rebuilds the initramfs, as does `raid conf` and its rollback: several
minutes each without KVM.


## Btrfs in QEMU

`e2e-btrfs.sh` and `btrfs_ui.py` take the same four test disks, 512 MiB each (a raid1 of two
256 MiB disks has too little room for the space tests), and format only those. Fedora's cloud
image has btrfs-progs; pyte comes from `dnf download python3-pyte python3-wcwidth` in a fedora:44
container, and the seed image is the one made for the SELinux tests above.

```bash
mkdir -p work && cp target/x86_64-unknown-linux-gnu/release/ctrlpanel tests/e2e/e2e-btrfs.sh tests/e2e/btrfs_ui.py work/
CTRLPANEL_WORK=work CTRLPANEL_VM_DISKS=4x512M CTRLPANEL_VM_SEED=$PWD/seed.iso CTRLPANEL_VM_PASSWORD=ctrlpanel python3 tests/e2e/qemu_vm.py boot btr Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2 2048
CTRLPANEL_WORK=work CTRLPANEL_VM_PASSWORD=ctrlpanel python3 tests/e2e/qemu_vm.py run btr 'dnf -y install /work/*.rpm' 900
CTRLPANEL_WORK=work CTRLPANEL_VM_PASSWORD=ctrlpanel python3 tests/e2e/qemu_vm.py run btr 'sh /work/e2e-btrfs.sh /work/ctrlpanel' 3400
CTRLPANEL_WORK=work CTRLPANEL_VM_PASSWORD=ctrlpanel python3 tests/e2e/qemu_vm.py run btr 'python3 /work/btrfs_ui.py /work/ctrlpanel' 1400
```

## Backups in booted containers

`e2e-backups.sh` and `backups_ui.py` need systemd running, restic, and for the rest of their
sections borgmatic, rsnapshot and a cron daemon; every repository is local, under /srv. Fedora 44
(systemd 259) refuses the cgroup v1 hierarchy Docker may give a container, so the container mounts
its own cgroup2 first, as for Arch. Behind a TLS-inspecting proxy, give dnf the proxy's CA. EPEL 8
no longer has restic: on AlmaLinux 8, restic's static release build (checked against its
SHA256SUMS) goes in /usr/bin, and ctrlpanel is the glibc 2.17 build (`cargo zigbuild --target
x86_64-unknown-linux-gnu.2.17`).

```bash
docker run -d --name bak-deb13 --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock -v "$PWD/work:/work" debian:13 \
    sh -c 'apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus restic borgbackup borgmatic cron rsnapshot rsync python3 python3-pyte procps; umount -R /sys/fs/cgroup; mount -t cgroup2 cgroup2 /sys/fs/cgroup && exec /sbin/init'
docker run -d --name bak-fed44 --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock -v "$PWD/work:/work" fedora:44 \
    sh -c 'dnf -y install systemd restic borgbackup borgmatic cronie rsnapshot rsync python3 python3-pyte procps-ng; umount -R /sys/fs/cgroup; mount -t cgroup2 cgroup2 /sys/fs/cgroup && exec /sbin/init'
docker exec bak-deb13 sh /work/e2e-backups.sh /work/ctrlpanel
docker exec bak-deb13 python3 /work/backups_ui.py /work/ctrlpanel
```

Each run names its restic unit afresh (the journal remembers a unit's runs, an earlier test's
too). Two things the runs found about the tools themselves: restic 0.19 stops when a service has
neither `$HOME` nor `$XDG_CACHE_HOME` (0.18 only warned), so the test unit sets
`CacheDirectory=` and `RESTIC_CACHE_DIR`; and a `Persistent=true` timer's stamp file is written
when the timer first starts, so its LastTriggerUSec is not proof of a run.

## Package upgrades in booted containers

`e2e-upgrades.sh` runs in a sweep container (sweep-boot.sh as PID 1). A local HTTP repository
plays the mirror, so every case happens for certain:

- **Stale lists:** the client reads the mirror's index; the mirror then replaces lab-conf 2.0
  with 2.1 and deletes 2.0. A plain `apt-get upgrade` (or dnf with cached metadata) asks for
  2.0 and gets a 404, as a server did in the field. `ctrlpanel pkg upgrade` refreshes first and
  works.
- **Configuration file:** an edited conffile is kept, with the package's copy next to it.
- **Lock:** a dpkg lock held for 25 seconds is waited for.
- **Full upgrade:** a package that needs another removed is kept back by an upgrade and
  installed by a full upgrade, whose preview names the removal.
- **Held, phased, interrupted:** held and phased packages (apt 2.7.11+), an interrupted dpkg and
  its repair.
- **Security only, nothing left:** security-only upgrades, and the "nothing to do" exit.

`upgrades_ui.py` checks Packages › Updates (how old the lists are, held packages, the U and D
previews, F).

Results, 2026-12-13 (the binary built with `cargo zigbuild` for glibc 2.17):

| System | e2e-upgrades.sh |
|---|---|
| Ubuntu 22.04 | 27/27; a real security update (tar, from jammy-security) installed by `pkg upgrade security`; upgrades_ui.py 8/8 |
| Ubuntu 24.04 | 28/28 (phasing included) |
| Debian 12 | 27/27 |
| Debian 13 | 28/28 (phasing included) |
| AlmaLinux 8, 9 (a 2021 image, 107 updates), 10 | 10/10 each |
| Fedora 41 (dnf5, end of life: nothing to do), 44 (dnf5) | 10/10 each |
| Arch | 2/2 (up to date after an earlier run that upgraded with the keyring first) |
| CentOS 7 (no systemd) | the preview names the end of life and `pkg repo on vault` |
