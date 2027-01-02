# Binary RPM of the prebuilt release: no compiler needed. Build with packaging/rpm/build-rpm.sh.
# The package header. Version must match Cargo.toml (doc_tests checks it). Release counts builds
# of one version (build-rpm.sh passes PKG_RELEASE as pkg_release; 1 without it), followed by the
# distribution's tag (the dist macro; build-rpm.sh empties it, as the package is for them all).
Name:           ctrlpanel
Version:        0.7.1
Release:        %{!?pkg_release:1}%{?pkg_release}%{?dist}
Summary:        Linux control panel for the terminal
License:        MIT
URL:            https://github.com/Truvis/AIP-LinuxControlPanel
# the prebuilt binary is for x86-64 only
ExclusiveArch:  x86_64
# The files build-rpm.sh puts in SOURCES: the release binary, the man page, the three
# completions, the licenses and the README.
Source0:        ctrlpanel-x86_64-linux-gnu
Source1:        ctrlpanel.1
Source2:        ctrlpanel.bash
Source3:        _ctrlpanel
Source4:        ctrlpanel.fish
Source5:        LICENSE
Source6:        THIRD-PARTY-LICENSES.txt
Source7:        README.md

# The binary comes stripped and built already: no debuginfo package.
%global debug_package %{nil}

%description
One full-screen terminal panel for processes, services, what starts at boot,
the journal, network, storage, users, packages, a hardening audit, the kernel
and clean-up tasks. Every change is previewed (commands and diffs), applied
with backups, recorded and can be rolled back. The same changes are available
as commands for scripts.

Removing the package keeps /var/lib/ctrlpanel, the change history and the
backups it holds; delete it by hand once nothing needs rolling back.

%prep
# Nothing to unpack or build: the files are installed as they come.

%build

%install
# Into the build root: the binary, the man page, the completions where bash-completion, zsh and
# fish look for them, and the state directory (0700: the change history is root's alone). The
# licenses and the README are copied into the build directory, where the license and doc
# entries of the file list pick them up.
install -Dpm 0755 %{SOURCE0} %{buildroot}%{_bindir}/ctrlpanel
install -Dpm 0644 %{SOURCE1} %{buildroot}%{_mandir}/man1/ctrlpanel.1
install -Dpm 0644 %{SOURCE2} %{buildroot}%{_datadir}/bash-completion/completions/ctrlpanel
install -Dpm 0644 %{SOURCE3} %{buildroot}%{_datadir}/zsh/site-functions/_ctrlpanel
install -Dpm 0644 %{SOURCE4} %{buildroot}%{_datadir}/fish/vendor_completions.d/ctrlpanel.fish
install -dm 0700 %{buildroot}/var/lib/ctrlpanel
cp -p %{SOURCE5} %{SOURCE6} %{SOURCE7} .

%preun
# Removed, not upgraded (0 versions left): stop the network monitor and the metrics endpoint, if
# ctrlpanel was told to run them (units it wrote, running this binary).
if [ "$1" = 0 ]; then
    for u in ctrlpanel-netmon.timer:ctrlpanel-netmon.service ctrlpanel-metrics.socket:ctrlpanel-metrics@.service; do
        grep -qs '^ExecStart=/usr/bin/ctrlpanel ' "/etc/systemd/system/${u#*:}" || continue
        if [ -d /run/systemd/system ]; then systemctl disable --now "${u%%:*}" >/dev/null 2>&1 || true; fi
    done
    if grep -qs '/usr/bin/ctrlpanel net sample' /etc/cron.d/ctrlpanel-netmon; then rm -f /etc/cron.d/ctrlpanel-netmon; fi
fi

%files
# What the package owns: the files installed above.
%license LICENSE THIRD-PARTY-LICENSES.txt
%doc README.md
%{_bindir}/ctrlpanel
# with whatever suffix compression gave it (rpmbuild gzips man pages)
%{_mandir}/man1/ctrlpanel.1*
%{_datadir}/bash-completion/completions/ctrlpanel
%{_datadir}/zsh/site-functions/_ctrlpanel
%{_datadir}/fish/vendor_completions.d/ctrlpanel.fish
# The state directory itself, with its mode and owner, but not what ctrlpanel writes into it:
# that stays when the package is removed.
%dir %attr(0700,root,root) /var/lib/ctrlpanel

%changelog
* Sat Jan 02 2027 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.7.1-1
- Release 0.7.1: repairs for the live list of connections. A container can no longer mislead it
  with an address, a sender or a DNS name that isn't its own.
- Both ends of a connection over an address translation are named, and several connections
  between the same two ends each keep their own site name.
- Capture says on a narrow terminal whether it still runs; completions of net capture fit.

* Sun Dec 27 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.7.0-1
- Release 0.7.0: a live list of every connection, on Network > Connections and Traffic and as
  "net connections", with watch as text or JSON.
- On request it looks closer: protocols and site names from packets, the bytes of UDP, and the
  programs of connections that are over at once (eBPF, Linux 5.8 or RHEL 8.10).
- Packets are decoded by a process without any rights, never as root. Capture holds back what
  can be a secret until all of it is asked for.
- Programs of interpreters have better names in the egress profile.
- The firewall preview says whom a limited rule lets in.

* Sat Dec 26 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.6.6-1
- Release 0.6.6: one line installs, updates, tries and removes a release (packaging/get.sh).
- install.sh works where nothing runs from /tmp, and leaves no half file on a full disk; the
  Arch package builds with makepkg; the Ansible playbook needs two files of a release.
- Loading a system profile that turns the firewall on waits to be kept: the firewall went off
  again after three minutes, unasked. On Debian and Ubuntu a package on hold is installed.
- Rootkit scan no longer takes HAProxy and Redis, as Debian runs them, for disguised programs.
- The keys for help and quit can be read in the Terminal theme on a dark terminal.
- An old "cancelled" no longer stands under a change just applied; audit names each area once;
  columns of colored text line up in the output of apps, net, modules and other commands.
- READMEs, guides and manual page checked against the program, every picture taken again.

* Fri Dec 25 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.6.5-1
- Release 0.6.5, with fixes only: update from 0.6.4, above all where sudo-rs is in use.
- Accounts: the check that keeps the last administrator reads sudo's rules as the sudo here
  reads them. It could stay silent with sudo-rs, with a rule that asks for a password beside
  Defaults !authenticate, with rootpw, targetpw or runas_default for some, and where sudo
  passes over a file or folder of rules for its owner or mode.
- Investigate leaves out the passwords in what sudo-rs logs, in commands too long for one
  message and of several lines, and in lists of Python and PHP code.
- A rollback keeps later settings in more cases, and names a later change that had to do with
  the same line.
- Investigate finds sites in SQL, CSV and the keys of JSON maps, names with a colour in them,
  and the homes of a Windows domain's accounts; a long cron line cuts the time line no more.

* Fri Dec 25 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.6.4-1
- Release 0.6.4, with fixes that matter on a server you reach over SSH: update from any
  earlier version. Several quick changes in a row could leave SSH, or the journal and with
  it logins, stopped or hanging: systemd refuses to start a service too often in a short time.
- Accounts: the last one that can become root can't be deleted, locked, or left without a
  shell or its group; where that can't be told, the preview says so in red.
- A rollback takes back what its change did and keeps what was edited since; where it can't,
  it says so before, and keeps the later version. The journal's settings also count where a
  later drop-in sets the same one.
- New: Investigate, for the day something looks wrong. A time line from the logs, packages,
  accounts and files, the shell histories compared with what intruders do, one file in depth,
  a search for what a report names, and one evidence archive in the order of volatility.
- New: 53 settings of the system's own services (SSH server, passwords and lockouts, journal,
  power, DNS, time, crash dumps, updates, encryption policy), each with what it does and which
  file decides it, with preview and rollback.
- New: a guide for every page (? in the panel, ctrlpanel guide), and references that open from
  every box. All boxes, buttons and keys follow one written standard.

* Thu Dec 24 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.6.3-1
- Release 0.6.3, with security fixes: update from any earlier version. The safety timer of
  a firewall, SSH or network change starts over once the change is made: a slow one was
  undone while there was still time to answer, and "keep" then said kept.
- Data and access: adding an SSH key keeps an authorized_keys that isn't UTF-8; no new
  partition table over a file system or LUKS straight on a disk; SSH on Ubuntu survives
  several quick changes; rolling back an account change touches that account alone; turning
  root logins off counts only admins that sshd and PAM let in.
- A rollback gives a program its setuid bit back only if nobody can still write to it. The
  audit finds login stacks opened for a rarer answer, isn't misled by a NUL byte or stalled
  by huge files and dead shares, and doesn't take ordinary backup scripts for an intruder's.
- Redis: its new signing keys. Plex: not offered on the 8 releases, whose rpm can't import
  its key. Keyboard layout on Debian and Ubuntu, IPv6 switched back on, Timers' keys, and
  forms in an 80x24 terminal work.
- --dry-run changes nothing anywhere, and options a command doesn't have are refused:
  scripts that passed --json to a command that ignored it get an error now.

* Thu Dec 24 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.6.2-1
- Release 0.6.2, with security fixes: update from any earlier version. In 0.6.1 a link in
  a user's home could make root create a directory elsewhere, such as /etc/nologin, which
  stops every login.
- Data and access: the clean-up of removed packages deletes no databases; a cron job run
  now keeps its variables; rolling back an account change leaves the other accounts; root
  logins are turned off only while another admin is certain to become root; an undo
  reverses only what its change did.
- The audit runs login stacks through as PAM does, reads the whole disk, knows sudo-rs, and
  one long line in a user's files can't stall it.
- Processes with odd names are listed; command lines and answers from the network can't
  fill the memory; passwords stay out of previews and reports.
- Debian 13 and Ubuntu 26.04: upgrades no longer refused when apt finds a list at the
  second try.
- The panel and its terminal end when their terminal is gone.

* Wed Dec 23 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.6.1-1
- Release 0.6.1, with security fixes: update from any earlier version. Files root changes
  in a user's home can't be sent elsewhere by a symbolic link there; copies on their way
  through /tmp are in private directories; a repository's signing key is written as it was
  checked; a file in a home directory can't hang a scan that root runs.
- Firewall changes: a rollback, or a change that isn't kept, gives back the rule it
  replaced, in its place. Removing volumes others depend on is refused.
- The audit finds rules that are reworded or continued on another line, and reports what
  it couldn't read as unknown; new check for hooks no package brought.
- The terminal panel, slow network mounts and commands that leave a process behind no
  longer freeze the panel.
- Network: Diagnose, Speed test, Path, Usage and Alerts, Egress, Prometheus metrics,
  Capture, GeoIP places and WHOIS.
- Removing the package stops the network monitor and the metrics socket.

* Tue Nov 24 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.6.0-1
- Release 0.6.0: network interfaces are traced to the tool that configures them
  (NetworkManager, netplan, systemd-networkd, ifupdown, ifupdown2) and changed through
  it: IPv4 method, addresses, gateway, DNS and MTU in a form, the file behind an
  interface in the editor, add, remove, up and down; every change waits to be kept,
  with a systemd timer that undoes it; Proxmox VE's pending interfaces.new locks them.
- Accounts (add, delete, groups, shell; groups), /etc/fstab (add with findmnt --verify,
  remove, edit, mount, unmount, swap), packages (search, install, remove with a dry-run
  preview) and firewall rules (ufw, firewalld; add and delete with the keep timer).
- Forms in the panel; the net, user, group, fstab, pkg and fw commands.

* Tue Nov 24 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.5.0-1
- Release 0.5.0: installed server software is discovered from what systemd runs and
  gets a section each, with its configuration files (from the package data, plus local
  files), its own configuration check, and edits in your editor that are checked,
  reloaded and undone on failure (sshd edits wait for confirmation); the apps commands.
- Kernel: every module that could load and what decides it (modprobe.d precedence,
  install hooks, the autoload helper, command line blocks), block and unblock; preload
  libraries and LD_PRELOAD/LD_AUDIT in settings and running programs, read through libc
  and with direct system calls; hidden processes and modules; the preload and modules
  commands; ten new checks.

* Tue Nov 24 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.4.3-1
- Release 0.4.3: after a change, the other sections reload when next shown, so the
  Network Firewall tab no longer shows the state from before a firewall fix.

* Mon Nov 23 2026 ctrlpanel packagers <packagers@ctrlpanel.invalid> - 0.4.2-1
- Release 0.4.2: shell completions, man page, packages and the deployment guide.
