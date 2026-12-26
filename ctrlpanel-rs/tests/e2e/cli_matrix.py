#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""Every command-line form ctrlpanel has, with valid, invalid, missing and hostile arguments,
run inside a target system. Nothing may panic or hang; refusals must say why; JSON output must
parse; and no case may record a change (each one is read-only, a --dry-run, invalid, or an
unconfirmed prompt), which the change history checks at the end.

usage: cli_matrix.py LABEL BIN [UID] -- EXEC...
  EXEC is the prefix that runs a command inside the target, for example
    nsenter -t <pid> -a                       a booted container
    systemd-nspawn -q -D <root> --register=no --private-network --bind=<work>:/work
                                              a root filesystem with no systemd running
  UID, when given, runs every case as that user (through setpriv, or nspawn --user)."""
import json
import re
import subprocess
import sys
import time

# LABEL names the run in the report; BIN is the binary's path inside the target; a UID, if any,
# comes before the --.
label, binary = sys.argv[1], sys.argv[2]
rest = sys.argv[3:]
uid = None
if rest and rest[0] != "--":
    uid = rest.pop(0)
# Without the --, stop with the usage (the module docstring). It is an assert, so python -O
# would skip the check.
assert rest and rest[0] == "--", __doc__
EXEC = rest[1:]
# systemd-nspawn starts a container for each case, so it can be given --user; nsenter enters a
# running one.
NSPAWN = EXEC and EXEC[0].endswith("systemd-nspawn")
# what systemd-nspawn itself prints on the way out; it must not count as ctrlpanel saying why
NSPAWN_NOISE = re.compile(r'^Attempted to remove disk file system under "/run/systemd/nspawn/.*\n?', re.M)
# a name far past any limit (systemd caps unit names at 255 characters)
LONG = "a" * 5000

# What each case must do. RO: read-only, exit 0, or 2 (the audit found failing checks, or an
# alert). DRY: a --dry-run, previewed and not made. BAD: invalid or hostile, refused (exit 1)
# with a reason. CANCEL: a change asked without --yes, whose prompt reads end of file and must
# cancel. NOTTY: no arguments starts the panel, which needs a terminal.
RO, DRY, BAD, CANCEL, NOTTY = "read-only", "dry-run", "refused", "unconfirmed", "no-tty"
# read-only, but may have nothing to answer about (no such app on this system): 1 with a reason
MAYBE = "read-or-why"
# a --dry-run (added to it) on a name that isn't here: refused, with a reason
GONE = "not-here"
CASES = [
    # stdin is /dev/null and stdout a pipe: the panel must refuse to start
    (NOTTY, []),
    # help, version, the reports and the generated files
    (RO, ["--help"]), (RO, ["-h"]), (RO, ["--version"]), (RO, ["-V"]),
    (RO, ["audit"]), (RO, ["audit", "--json"]), (RO, ["audit", "--fail-only"]), (RO, ["audit", "--json", "--fail-only"]),
    (RO, ["history"]), (RO, ["history", "--json"]), (RO, ["cleanup"]), (RO, ["cleanup", "--json"]),
    (RO, ["checks"]), (RO, ["checks", "--markdown"]),
    # Markdown reports: a section, and one process (PID 1 exists everywhere; as a normal user its
    # executable, environment and files say they can't be read)
    (RO, ["report", "firewall"]), (RO, ["report", "process", "1"]),
    (BAD, ["report", "process"]), (BAD, ["report", "process", "x;reboot"]), (BAD, ["report", "process", "2147483647"]), (BAD, ["report", "process", "1", "extra"]),
    (BAD, ["report", "no-such-section"]),
    # the Dashboard's settings, a process, a unit, packages and modules now (CLI parity 3); PID 1
    # stands in for a process that exists everywhere, and signalling it is refused
    (RO, ["system"]), (RO, ["system", "--json"]), (RO, ["proc", "1"]), (RO, ["proc", "1", "--json"]),
    (DRY, ["system", "hostname", "cpmatrix-host", "--dry-run"]), (DRY, ["system", "ntp", "on", "--dry-run"]),
    (DRY, ["proc", "set", "1", "oom", "0", "--dry-run"]), (DRY, ["service", "restart", "cpmatrix.service", "--dry-run"]),
    (MAYBE, ["pkg", "refresh", "--dry-run"]), (MAYBE, ["pkg", "upgrade", "--dry-run"]), (DRY, ["modules", "load", "dummy", "--dry-run"]),
    (BAD, ["system", "hostname", "bad_name!", "--yes"]), (BAD, ["system", "hostname", LONG, "--yes"]), (BAD, ["system", "timezone", "Mars/Olympus", "--yes"]),
    (BAD, ["system", "ntp", "maybe", "--yes"]), (BAD, ["system", "frob"]), (BAD, ["system", "hostname", "a", "b"]),
    (BAD, ["proc"]), (BAD, ["proc", "x;reboot"]), (BAD, ["proc", "signal", "1", "KILL", "--yes"]), (BAD, ["proc", "signal", "2147483647", "TERM", "--yes"]),
    (BAD, ["proc", "set", "1", "nice", "abc", "--yes"]), (BAD, ["proc", "set", "1", "frob", "1", "--yes"]),
    (BAD, ["service", "start", "a;reboot", "--yes"]), (BAD, ["service", "frob", "x"]), (BAD, ["pkg", "upgrade", "everything", "--yes"]),
    (BAD, ["modules", "unload", "a;b", "--yes"]), (BAD, ["modules", "load"]),
    # the firewall as it is, and setting one up where none is in charge (fw setup may have nothing
    # to do: a firewall is already in charge)
    (RO, ["fw", "status"]), (RO, ["fw", "status", "--json"]), (MAYBE, ["fw", "setup", "--dry-run"]),
    (RO, ["completions", "bash"]), (RO, ["completions", "zsh"]), (RO, ["completions", "fish"]), (RO, ["manpage"]),
    # missing, unknown and extra arguments, and an escape sequence in an argument (ESC [2J would
    # clear the screen)
    (BAD, ["completions"]), (BAD, ["completions", "tcsh"]), (BAD, ["completions", "bash", "extra"]), (BAD, ["manpage", "extra"]),
    (BAD, ["completions", "\x1b[2Jzsh"]),
    # the Startup reports
    (RO, ["startup"]), (RO, ["startup", "--all"]), (RO, ["startup", "--json"]), (RO, ["startup", "--all", "--json"]),
    (RO, ["startup", "list"]), (RO, ["startup", "boot"]), (RO, ["startup", "boot", "--json"]), (RO, ["startup", "target"]),
    (RO, ["startup", "entries"]), (RO, ["startup", "entries", "--json"]), (RO, ["startup", "guests"]), (RO, ["startup", "guests", "--json"]),
    # an option the command doesn't have is refused, not left out: text with exit 0 reads as the
    # answer to a script that asked for JSON, and `fix ID --failed` would have fixed everything
    (BAD, ["checks", "--json"]), (BAD, ["report", "summary", "--json"]), (BAD, ["profile", "list", "--json"]), (BAD, ["startup", "target", "--json"]), (BAD, ["fw", "preset", "--json"]),
    (BAD, ["user", "add", "cpmatrix", "--json", "--yes"]), (BAD, ["fix", "ssh-x11", "--failed", "--yes"]), (BAD, ["service", "start", "cron", "--now", "--yes"]), (BAD, ["--json"]),
    # the services' settings: read, explained, previewed; a wrong value or name is refused
    (RO, ["settings"]), (RO, ["settings", "--json"]), (RO, ["settings", "--all", "--json"]), (RO, ["settings", "show", "login.UMASK"]), (RO, ["settings", "show", "pass_max_days", "--json"]),
    (DRY, ["settings", "set", "logind.HandleLidSwitch", "ignore", "--dry-run"]), (DRY, ["settings", "set", "login.PASS_WARN_AGE", "12", "--dry-run"]), (MAYBE, ["settings", "default", "login.PASS_WARN_AGE", "--dry-run"]),
    (BAD, ["settings", "frob"]), (BAD, ["settings", "show"]), (BAD, ["settings", "show", "cpmatrix"]), (BAD, ["settings", "set", "login.UMASK"]), (BAD, ["settings", "set", "login.UMASK", "999", "--yes"]),
    (BAD, ["settings", "set", "logind.HandleLidSwitch", "explode", "--yes"]), (BAD, ["settings", "set", "login.PASS_MAX_DAYS", "90;reboot", "--yes"]), (BAD, ["settings", "default", "cpmatrix", "--yes"]),
    # Investigate: read-only but for collect, which only writes its archive; as a normal user a part
    (RO, ["investigate", "timeline", "1h"]), (RO, ["investigate", "timeline", "2h", "1h", "--json"]), (RO, ["investigate", "timeline", "30m", "csv"]),
    (RO, ["investigate", "commands"]), (RO, ["investigate", "commands", "--all", "--json"]), (RO, ["investigate", "files"]), (RO, ["investigate", "files", "--json"]),
    (RO, ["investigate", "file", "/usr/bin/env"]), (RO, ["investigate", "file", "/etc/passwd", "--json"]), (RO, ["investigate", "list"]), (RO, ["investigate", "list", "/tmp", "--json"]),
    (RO, ["investigate", "sweep", "203.0.113[.]77"]), (RO, ["investigate", "sweep", "path", "/etc/cpmatrix.conf", "--json"]), (DRY, ["investigate", "collect", "/tmp", "case", "7", "--dry-run"]),
    (BAD, ["investigate"]), (BAD, ["investigate", "frob"]), (BAD, ["investigate", "file"]), (BAD, ["investigate", "file", "relative"]), (BAD, ["investigate", "file", "/cpmatrix"]),
    (BAD, ["investigate", "timeline", "yesterdayish"]), (BAD, ["investigate", "timeline", "1h", "2h"]), (BAD, ["investigate", "timeline", "1h", "csv", "--json"]), (BAD, ["investigate", "sweep", "nothing here"]), (BAD, ["investigate", "sweep", "path", "/etc/passwd"]),
    (BAD, ["investigate", "collect", "/cpmatrix"]), (BAD, ["investigate", "collect", "case"]), (BAD, ["investigate", "collect", "/tmp", "files", "maybe"]), (BAD, ["investigate", "verify", "/etc/passwd"]), (BAD, ["investigate", "bodyfile", "--json"]),
    (RO, ["guide"]), (RO, ["guide", "security", "auditd"]), (RO, ["guide", "Investigate"]), (BAD, ["guide", "cpmatrix"]), (BAD, ["guide", "security", "cpmatrix"]),
    # a negative number is an argument: a day back, a nice value
    (MAYBE, ["troubleshoot", "history", "-1"]), (DRY, ["proc", "set", "1", "nice", "-5", "--dry-run"]), (BAD, ["startup", "timeout", "-5", "--yes"]),
    # a name that isn't here (a misspelt unit, account, package, jail, module, interface) is refused
    # before anything is previewed: limits for no unit were "applied", and so was a panel for no one
    (GONE, ["service", "limits", "cpmatrix", "memory", "512M"]), (GONE, ["service", "start", "cpmatrix"]), (GONE, ["service", "stop", "cpmatrix"]), (GONE, ["service", "restart", "cpmatrix"]),
    (GONE, ["startup", "enable", "cpmatrix.service"]), (GONE, ["startup", "disable", "cpmatrix.service"]), (GONE, ["startup", "mask", "cpmatrix.service"]), (GONE, ["startup", "off", "cpmatrix"]),
    (GONE, ["user", "del", "cpmatrix"]), (GONE, ["user", "groups", "cpmatrix", "none"]), (GONE, ["user", "groups", "nobody", "cpmatrix"]), (GONE, ["user", "shell", "cpmatrix", "/bin/sh"]),
    (GONE, ["user", "lock", "cpmatrix"]), (GONE, ["user", "unlock", "cpmatrix"]), (GONE, ["user", "reset", "cpmatrix"]), (GONE, ["group", "del", "cpmatrix"]),
    (GONE, ["sshkey", "cpmatrix"]), (GONE, ["sshkey", "pairs", "cpmatrix"]), (GONE, ["sshkey", "new", "cpmatrix"]), (GONE, ["sshkey", "fix", "cpmatrix"]),
    (GONE, ["autostart", "on", "cpmatrix"]), (GONE, ["autostart", "on", "@cpmatrix"]), (GONE, ["shares", "smb", "add", "cpmatrix", "/srv", "ro", "cpmatrix"]), (GONE, ["shares", "smb", "password", "cpmatrix"]),
    (GONE, ["shares", "nfs", "remove", "/cpmatrix"]), (GONE, ["shares", "smb", "remove", "cpmatrix"]), (GONE, ["shares", "unmount", "/cpmatrix"]), (GONE, ["fstab", "remove", "/cpmatrix"]),
    (GONE, ["mac", "bool", "cpmatrix", "on"]), (GONE, ["mac", "profile", "cpmatrix", "complain"]), (GONE, ["fw", "unban", "cpmatrix", "192.0.2.1"]), (GONE, ["fw", "rules", "cpmatrix"]),
    (GONE, ["controls", "fail2ban", "on", "cpmatrix"]), (GONE, ["controls", "fail2ban", "unban", "cpmatrix", "192.0.2.1"]), (GONE, ["controls", "auditd", "remove", "cpmatrix.rules"]),
    (GONE, ["pkg", "remove", "cpmatrix"]), (GONE, ["pkg", "hold", "cpmatrix"]), (GONE, ["pkg", "unhold", "cpmatrix"]), (GONE, ["pkg", "repo", "on", "cpmatrix"]),
    (GONE, ["modules", "load", "cpmatrix"]), (GONE, ["modules", "unload", "cpmatrix"]), (GONE, ["modules", "add", "cpmatrix"]), (GONE, ["modules", "tree", "cpmatrix"]),
    (GONE, ["net", "show", "cpmatrix"]), (GONE, ["net", "set", "cpmatrix", "dhcp"]), (GONE, ["net", "up", "cpmatrix"]), (GONE, ["net", "remove", "cpmatrix"]),
    (GONE, ["net", "diagnose", "cpmatrix"]), (GONE, ["net", "speed", "cpmatrix"]), (GONE, ["net", "path", "127.0.0.1", "cpmatrix"]), (GONE, ["net", "lan", "127.0.0.1", "cpmatrix"]),
    (GONE, ["net", "lan", "serve", "cpmatrix"]), (GONE, ["net", "compare", "cpmatrix"]), (GONE, ["net", "usage", "cpmatrix"]), (GONE, ["net", "capture", "cpmatrix", "seconds", "1"]),
    # the connections there are, and as they open and close; a filter word that isn't one, a port, a
    # network and a time that aren't, an option among the words
    (RO, ["net", "connections"]), (RO, ["net", "connections", "--json"]), (RO, ["net", "connections", "all"]), (RO, ["net", "connections", "all", "--json"]),
    (RO, ["net", "connections", "filter", "is:out", "not", "port:443", "host:10.0.0.0/8"]), (RO, ["net", "connections", "filter", "is:local", "process:*", "--json"]), (RO, ["net", "connections", "filter", LONG]),
    (RO, ["net", "connections", "watch", "seconds", "1"]), (RO, ["net", "connections", "watch", "all", "seconds", "1", "filter", "proto:tcp", "--json"]),
    (BAD, ["net", "connections", "cpmatrix"]), (BAD, ["net", "connections", "port:443"]), (BAD, ["net", "connections", "filter"]), (BAD, ["net", "connections", "seconds", "1"]),
    (BAD, ["net", "connections", "filter", "cpmatrix:x"]), (BAD, ["net", "connections", "filter", "port:x;reboot"]), (BAD, ["net", "connections", "filter", "port:99999999999999999999"]),
    (BAD, ["net", "connections", "filter", "host:10.0.0.0/33"]), (BAD, ["net", "connections", "filter", "host:example.com"]), (BAD, ["net", "connections", "filter", "user:cpmatrix"]),
    (BAD, ["net", "connections", "filter", "not"]), (BAD, ["net", "connections", "filter", '"a b']), (BAD, ["net", "connections", "filter", "-process:x"]), (BAD, ["net", "connections", "filter", LONG + ":x"]),
    (BAD, ["net", "connections", "watch", "seconds"]), (BAD, ["net", "connections", "watch", "seconds", "-1"]), (BAD, ["net", "connections", "watch", "seconds", "1e9"]), (BAD, ["net", "connections", "watch", "cpmatrix"]),
    (GONE, ["backups", "run", "cpmatrix"]), (GONE, ["raid", "check", "cpmatrix"]), (GONE, ["apps", "reload", "cpmatrix"]), (GONE, ["container", "start", "cpmatrix"]),
    (GONE, ["netdisk", "nbd", "disconnect", "cpmatrix"]), (GONE, ["ldap", "leave", "cpmatrix"]), (GONE, ["tune", "profile", "cpmatrix"]), (GONE, ["tune", "set", "io_scheduler:cpmatrix", "none"]),
    (GONE, ["proc", "signal", "2147483647", "TERM"]), (GONE, ["rollback", "cpmatrix"]), (GONE, ["cleanup", "run", "cpmatrix"]),
    # after --, --version is an argument (so an unknown command), not the option
    (BAD, ["--", "--version"]),
    # every kind of change, previewed only (-n is --dry-run)
    (DRY, ["fix", "ssh-x11", "--dry-run"]), (DRY, ["fix", "--failed", "--dry-run"]), (DRY, ["fix", "acct-umask", "net-rp-filter", "-n"]),
    (DRY, ["rollback", "latest", "--dry-run"]),
    (DRY, ["cleanup", "run", "pkg-cache", "--dry-run"]), (DRY, ["cleanup", "run", "journal", "--dry-run"]), (DRY, ["cleanup", "run", "tmp", "--dry-run"]),
    (DRY, ["startup", "enable", "cron.service", "--dry-run"]), (DRY, ["startup", "disable", "cron.service", "--now", "--dry-run"]),
    (DRY, ["startup", "mask", "cron.service", "--dry-run"]), (DRY, ["startup", "unmask", "cron.service", "--dry-run"]),
    (DRY, ["startup", "target", "multi-user", "--dry-run"]), (DRY, ["startup", "timeout", "3", "--dry-run"]),
    (DRY, ["startup", "param", "add", "quiet", "--dry-run"]), (DRY, ["startup", "default", "1", "--dry-run"]),
    (DRY, ["startup", "on", "rc-local", "--dry-run"]), (DRY, ["startup", "guest", "on", "docker:web", "--dry-run"]),
    # unknown commands, options and ids
    (BAD, ["frob"]), (BAD, ["--frob"]), (BAD, ["audit", "--frob"]), (BAD, ["fix"]), (BAD, ["fix", "no-such-check", "--yes"]),
    (BAD, ["fix", "ssh-x11", "no-such-check", "--yes"]), (BAD, ["rollback"]), (BAD, ["rollback", "no-such-change", "--yes"]),
    # a change id that climbs out of the history folder
    (BAD, ["rollback", "../../etc/passwd", "--yes"]), (BAD, ["cleanup", "run"]), (BAD, ["cleanup", "run", "no-such-task", "--yes"]),
    # An unknown subcommand, then unit names: missing, empty, unknown, with a space, with shell
    # syntax ($(id), ;reboot) that must never reach a shell, 5000 characters, non-ASCII, and one
    # that starts with - (after --, so it isn't ctrlpanel's option) that systemctl would read as
    # an option.
    (BAD, ["startup", "frob"]), (BAD, ["startup", "enable"]), (BAD, ["startup", "enable", "", "--yes"]),
    (BAD, ["startup", "enable", "no-such-unit.service", "--yes"]), (BAD, ["startup", "enable", "bad name.service", "--yes"]),
    (BAD, ["startup", "enable", "$(id).service", "--yes"]), (BAD, ["startup", "enable", "x;reboot", "--yes"]),
    (BAD, ["startup", "enable", LONG + ".service", "--yes"]), (BAD, ["startup", "enable", "é🙂.service", "--yes"]),
    # then units logging, logins and device handling can't do without: journald can't be disabled,
    # dbus can't be masked
    (BAD, ["startup", "enable", "--yes", "--", "-x.service"]), (BAD, ["startup", "disable", "systemd-journald.service", "--yes"]),
    (BAD, ["startup", "mask", "dbus.service", "--yes"]), (BAD, ["startup", "mask"]), (BAD, ["startup", "on"]),
    # startup entries: unknown, a newline in the id, and an id (cron:FILE:HASH) naming a file that
    # isn't a crontab
    (BAD, ["startup", "on", "no-such-item", "--yes"]), (BAD, ["startup", "off", "x\ny", "--yes"]), (BAD, ["startup", "on", "cron:/etc/passwd:0", "--yes"]),
    # Boot settings. The target is graphical or multi-user only, so rescue is refused. The timeout
    # must be a number that fits, not negative. Kernel parameters: empty, two words, and root= and
    # init= (they locate and start the root file system; init=/bin/sh would boot to a root shell).
    # Menu entries count from 1.
    (BAD, ["startup", "target", "rescue", "--yes"]), (BAD, ["startup", "target", "multi-user;reboot", "--yes"]),
    (BAD, ["startup", "timeout", "abc", "--yes"]), (BAD, ["startup", "timeout", "99999999999999999999", "--yes"]),
    (BAD, ["startup", "timeout", "--yes", "--", "-5"]), (BAD, ["startup", "timeout"]),
    (BAD, ["startup", "param", "add", "", "--yes"]), (BAD, ["startup", "param", "remove", "root", "--yes"]),
    (BAD, ["startup", "param", "add", "a b", "--yes"]), (BAD, ["startup", "param", "add", "init=/bin/sh", "--yes"]),
    (BAD, ["startup", "param", "frob", "x", "--yes"]), (BAD, ["startup", "default", "--yes"]), (BAD, ["startup", "default", "0", "--yes"]),
    (BAD, ["startup", "default", "999", "--yes"]), (BAD, ["startup", "default", "é🙂", "--yes"]),
    # guests and the startup order: missing, unknown, and on/off misspelled
    (BAD, ["startup", "guest", "on", "--yes"]), (BAD, ["startup", "guest", "on", "no-such:x", "--yes"]),
    (BAD, ["startup", "guest", "maybe", "x", "--yes"]), (BAD, ["startup", "order", "x", "--yes"]),
    (BAD, ["startup", "order", "no-such:x", "order=1", "--yes"]),
    # changes without --yes: stdin is /dev/null, so the prompt reads end of file, which must cancel
    (CANCEL, ["fix", "ssh-x11"]), (CANCEL, ["startup", "enable", "cron.service"]), (CANCEL, ["cleanup", "run", "tmp"]),
    # loader, modules and apps (0.5.0)
    (RO, ["preload"]), (RO, ["preload", "--json"]), (RO, ["preload", "list"]), (RO, ["modules"]), (RO, ["modules", "--all"]),
    (RO, ["modules", "--json"]), (RO, ["modules", "--all", "--json"]), (RO, ["apps"]), (RO, ["apps", "--json"]), (RO, ["apps", "list"]),
    # apps that may not be on this system
    (MAYBE, ["apps", "show", "cron"]), (MAYBE, ["apps", "show", "cron", "--json"]), (MAYBE, ["apps", "show", "sshd"]), (MAYBE, ["apps", "check", "sshd"]),
    (DRY, ["preload", "off", "--dry-run"]), (DRY, ["modules", "block", "pcspkr", "--dry-run"]), (DRY, ["modules", "unblock", "pcspkr", "--dry-run"]),
    (DRY, ["apps", "reload", "cron", "--dry-run"]),
    (BAD, ["preload", "frob"]), (BAD, ["modules", "frob"]), (BAD, ["modules", "block"]), (BAD, ["modules", "unblock"]),
    (BAD, ["modules", "block", "x;reboot", "--yes"]), (BAD, ["modules", "unblock", "no-such-module", "--yes"]),
    (BAD, ["apps", "frob"]), (BAD, ["apps", "show"]), (BAD, ["apps", "show", "no-such-app"]), (BAD, ["apps", "check", "no-such-app"]),
    # An escape sequence in a name. Editing with no file, with a file that isn't one of the app's,
    # with a path that climbs out of /etc/cron.d, and with sshd's private host key, which is never
    # offered for editing.
    (BAD, ["apps", "show", "\x1b[2Jcron"]), (BAD, ["apps", "edit", "cron"]), (BAD, ["apps", "edit", "cron", "/etc/passwd", "--yes"]),
    (BAD, ["apps", "edit", "cron", "/etc/cron.d/../../etc/passwd", "--yes"]), (BAD, ["apps", "edit", "sshd", "/etc/ssh/ssh_host_ed25519_key", "--yes"]),
    (BAD, ["apps", "reload", "no-such-app", "--yes"]),
    # network interfaces, accounts, fstab, packages, firewall rules
    (RO, ["net"]), (RO, ["net", "--json"]), (RO, ["net", "list"]), (MAYBE, ["net", "show", "lo"]), (MAYBE, ["net", "show", "lo", "--json"]),
    (DRY, ["net", "set", "lo", "static", "10.9.9.9/8", "--dry-run"]), (DRY, ["net", "down", "lo", "--dry-run"]), (DRY, ["net", "remove", "lo", "--dry-run"]),
    (BAD, ["net", "frob"]), (BAD, ["net", "show"]), (BAD, ["net", "show", "no-such-if0"]), (BAD, ["net", "set", "no-such-if0", "dhcp", "--yes"]),
    # a method that doesn't exist, an address without its prefix length, an MTU below 68 (the IPv4
    # minimum, RFC 791)
    (BAD, ["net", "set", "lo", "bogus", "--yes"]), (BAD, ["net", "set", "lo", "static", "10.0.0.1", "--yes"]), (BAD, ["net", "set", "lo", "static", "10.0.0.1/8", "mtu", "9", "--yes"]),
    # IPv6 (after dhcp, so IPv4 is no reason to refuse): a mode that doesn't exist, static without
    # an address, an address without its prefix length, a multicast address, a gateway with
    # automatic IPv6
    (BAD, ["net", "set", "lo", "dhcp", "ipv6", "bogus", "--yes"]), (BAD, ["net", "set", "lo", "dhcp", "ipv6", "static", "--yes"]),
    (BAD, ["net", "set", "lo", "dhcp", "addr6", "2001:db8::1", "--yes"]), (BAD, ["net", "set", "lo", "dhcp", "ff02::1/64", "--yes"]),
    (BAD, ["net", "set", "lo", "dhcp", "ipv6", "auto", "gw6", "fe80::1", "--yes"]),
    # Flatpak (where it isn't installed, each says so): listings, previews, and a remote over the
    # network without signatures, unknown names and a hostile ID refused
    (MAYBE, ["flatpak"]), (MAYBE, ["flatpak", "--json"]), (MAYBE, ["flatpak", "available", "no-such-remote"]),
    (DRY, ["flatpak", "remote-add", "flathub", "--dry-run"]), (DRY, ["flatpak", "update", "--dry-run"]), (DRY, ["flatpak", "unused", "--dry-run"]),
    (BAD, ["flatpak", "frob"]), (BAD, ["flatpak", "remote-add", "evil", "https://example.org/repo", "unsigned", "--yes"]),
    (BAD, ["flatpak", "remote-delete", "no-such-remote", "--yes"]), (BAD, ["flatpak", "install", "no-such-remote", "org.example.App", "--yes"]),
    (BAD, ["flatpak", "remove", "org.example.NotInstalled", "--yes"]), (BAD, ["flatpak", "remote-add", "x", "--gpg-import=/etc/shadow", "--yes"]),
    # autofs (where it isn't installed, the listing says so and changes are refused): a system
    # directory, a mount point that doesn't exist, a relative direct path, a hostile location
    (MAYBE, ["autofs"]), (MAYBE, ["autofs", "--json"]), (DRY, ["autofs", "add-dir", "/cpmatrix", "cpmatrix", "--dry-run"]),
    (BAD, ["autofs", "frob"]), (BAD, ["autofs", "add-dir", "/etc", "etc", "--yes"]), (BAD, ["autofs", "add", "/no-such-point", "k", "srv:/x", "--yes"]),
    (BAD, ["autofs", "add-direct", "relative/path", "srv:/x", "--yes"]), (BAD, ["autofs", "add-direct", "/data/x", "srv:/x;reboot", "--yes"]), (BAD, ["autofs", "remove", "/no-such-point", "--yes"]),
    # firewall rule sets: the list, a preset previewed (where no firewall is in charge it says
    # so), and names and arguments that don't exist
    (RO, ["fw", "preset"]), (DRY, ["fw", "preset", "web", "--dry-run"]), (DRY, ["fw", "preset", "listening", "only", "--dry-run"]),
    (BAD, ["fw", "preset", "nosuch", "--yes"]), (BAD, ["fw", "preset", "web", "bogus", "--yes"]),
    (RO, ["fstab"]), (RO, ["fstab", "--json"]), (MAYBE, ["fw"]), (MAYBE, ["fw", "--json"]), (MAYBE, ["pkg", "search", "zzzz-no-such-package"]),
    (DRY, ["user", "add", "cpmatrix", "--dry-run"]), (DRY, ["group", "add", "cpmatrix", "--dry-run"]), (DRY, ["fstab", "add", "tmpfs", "/mnt/cpmatrix", "tmpfs", "--dry-run"]),
    (DRY, ["pkg", "install", "zzzz-no-such-package", "--dry-run"]), (DRY, ["fw", "add", "allow", "8443", "tcp", "--dry-run"]),
    # Accounts: missing arguments, a name with a space, deleting root, an unknown keyword. fstab: a
    # mount that isn't there, a relative mount point. Packages: a "name" that is an option (-rf), no
    # search words. Firewall: shell syntax in a port, a rule that doesn't exist.
    (BAD, ["user"]), (BAD, ["user", "add", "Bad Name", "--yes"]), (BAD, ["user", "del", "root", "--yes"]), (BAD, ["user", "add", "cpx", "bogus", "1", "--yes"]),
    (BAD, ["group", "del", "root", "--yes"]), (BAD, ["fstab", "remove", "/no/such/mount", "--yes"]), (BAD, ["fstab", "add", "x", "relative", "ext4", "--yes"]),
    (BAD, ["pkg"]), (BAD, ["pkg", "install", "-rf", "--yes"]), (BAD, ["pkg", "search"]), (BAD, ["fw", "add", "allow", "22;reboot", "--yes"]), (BAD, ["fw", "delete", "x", "--yes"]),
    # tuning, module use, and the panel's actions from the command line (0.7)
    (RO, ["tune"]), (RO, ["tune", "--json"]), (RO, ["tune", "suggest"]), (RO, ["tune", "suggest", "--json"]), (RO, ["tune", "profiles"]), (RO, ["tune", "profiles", "--json"]),
    (RO, ["modules", "idle"]), (RO, ["modules", "idle", "--all", "--json"]), (RO, ["fw", "bans"]), (RO, ["fw", "bans", "--json"]),
    (MAYBE, ["tune", "buffers", "10000", "50", "--dry-run"]), (MAYBE, ["tune", "profile", "throughput-performance", "--dry-run"]),
    (DRY, ["user", "lock", "nobody", "--dry-run"]), (DRY, ["user", "unlock", "nobody", "--dry-run"]), (DRY, ["fw", "unban", "sshd", "203.0.113.9", "--dry-run"]),
    (DRY, ["service", "limits", "systemd-journald", "memory", "512M", "cpu", "50%", "--dry-run"]),
    # a setting that doesn't exist, a subcommand that doesn't, a zero-speed link, a size that isn't
    # one, an odd number of limit words, root's password, an account that doesn't exist, an option
    # as a package, shell syntax in a jail
    (BAD, ["tune", "set", "no.such.setting", "1", "--yes"]), (BAD, ["tune", "frob"]), (BAD, ["tune", "buffers", "0", "10", "--yes"]), (BAD, ["tune", "profile", "no-such-profile", "--yes"]),
    (BAD, ["service", "limits", "systemd-journald", "memory", "lots", "--yes"]), (BAD, ["service", "limits", "systemd-journald", "memory", "--yes"]), (BAD, ["service", "frob"]),
    (BAD, ["user", "lock", "root", "--yes"]), (BAD, ["user", "lock", "no-such-user", "--yes"]), (BAD, ["pkg", "hold", "-rf", "--yes"]), (BAD, ["fw", "unban", "x;reboot", "1.2.3.4", "--yes"]),
    # SSH keys, trust, access control, storage, containers and power
    (MAYBE, ["sshkey", "root"]), (MAYBE, ["sshkey", "root", "--json"]), (RO, ["mac"]), (RO, ["mac", "--json"]), (RO, ["container"]), (RO, ["container", "--json"]),
    (DRY, ["sshkey", "add", "root", "ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", "cpmatrix", "--dry-run"]),
    (DRY, ["sshkey", "fix", "root", "--dry-run"]), (DRY, ["power", "reboot", "+30", "cpmatrix", "--dry-run"]), (DRY, ["power", "poweroff", "03:00", "--dry-run"]), (DRY, ["power", "cancel", "--dry-run"]),
    (MAYBE, ["swap", "add", "/cpmatrix-swap", "64M", "--dry-run"]),
    # a key line that isn't one, a key for no one, a file that isn't a certificate, a trust-store
    # escape, booleans that aren't on or off, a volume that doesn't exist, a container that doesn't,
    # a policy that isn't one, a time that isn't one, a sub-command that doesn't exist
    (BAD, ["sshkey", "add", "root", "not-a-key", "--yes"]), (BAD, ["sshkey", "add", "no-such-user", "ssh-ed25519", "AAAA", "--yes"]), (BAD, ["sshkey", "remove", "root", "SHA256:nope", "--yes"]),
    (BAD, ["ca", "trust", "/etc/hostname", "--yes"]), (BAD, ["ca", "untrust", "/etc/passwd", "--yes"]), (BAD, ["ca", "untrust", "/usr/local/share/ca-certificates/../../../etc/passwd", "--yes"]),
    (BAD, ["mac", "bool", "x", "maybe", "--yes"]), (BAD, ["mac", "frob"]), (BAD, ["lv", "grow", "no/such", "1G", "--yes"]), (BAD, ["swap", "add", "/x", "lots", "--yes"]),
    (BAD, ["container", "stop", "no-such-container", "--yes"]), (BAD, ["container", "frob", "x"]), (BAD, ["power", "reboot", "25:00", "--yes"]), (BAD, ["power", "reboot", "+0", "--yes"]), (BAD, ["power", "frob"]),
]


# After how many seconds a case counts as hung. The sweep reads what is in /usr/local, /etc, /opt, /srv and
# more: a machine that builds software has hundreds of thousands of files there, and on a slow disk that
# isn't cached a build without optimisation takes minutes over them.
def limit(args):
    return 900 if args[:2] == ["investigate", "sweep"] else 180


# Run ctrlpanel ARGS in the target, as UID if one was given: systemd-nspawn takes --user= (put
# right after the program's name), nsenter its own -S and -G, and anything else goes through
# setpriv (real and effective ids, no supplementary groups). stdin is /dev/null, so no case can
# wait for input. Returns (exit code, stdout, stderr), or (None, "", "TIMEOUT") once TIMEOUT
# seconds (by itself those of limit()) have passed (subprocess kills it).
def run(args, timeout=None):
    timeout = timeout or limit(args)
    argv = list(EXEC)
    if uid is not None:
        if NSPAWN:
            argv.insert(1, f"--user={uid}")
            argv += [binary] + args
        elif argv and argv[0].endswith("nsenter"):
            # nsenter's own --setuid/--setgid (which also drops supplementary groups), so the
            # target needs no setpriv
            argv[1:1] = ["-S", uid, "-G", uid]
            argv += [binary] + args
        else:
            # with a home to write to, as a person has: without one dnf5 answers nothing
            argv += ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", "env", "HOME=/tmp", binary] + args
    else:
        argv += [binary] + args
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        err = p.stderr.decode("utf-8", "replace")
        if NSPAWN:
            err = NSPAWN_NOISE.sub("", err)
        return p.returncode, p.stdout.decode("utf-8", "replace"), err
    except subprocess.TimeoutExpired:
        return None, "", "TIMEOUT"


# the number of passed and failed cases
PASS = FAIL = 0


def ok(m):
    global PASS
    PASS += 1
    print(f"  ok    {m}", flush=True)


# a failed case, with the first six lines of what it said (stderr first), each cut to 200
# characters
def bad(m, out="", err=""):
    global FAIL
    FAIL += 1
    print(f"  FAIL  {m}", flush=True)
    for line in (err.strip().splitlines() + out.strip().splitlines())[:6]:
        print(f"          | {line[:200]}")


# JSON output must parse: one value, or one a line where events are printed as they happen.
def parse_json(args, out):
    if args[:3] == ["net", "connections", "watch"]:
        for line in out.splitlines():
            json.loads(line)
    else:
        json.loads(out)


# How many changes the history holds, or None if it can't be read (a user without access to
# /var/lib/ctrlpanel, say). Taken before and after: no case may add one.
def history_count():
    code, out, _ = run(["history", "--json"])
    try:
        return len(json.loads(out)) if code == 0 else None
    except ValueError:
        return None


print(f"== {label}: {len(CASES)} command-line cases{' as uid ' + uid if uid else ' as root'}")
before = history_count()
for kind, args in CASES:
    # the arguments as printed: long ones cut to 12 characters, a newline shown as \n
    shown = " ".join(a if len(a) < 40 else a[:12] + "…" for a in args).replace("\n", "\\n") or "(no arguments)"
    since = time.monotonic()
    code, out, err = run(args + ["--dry-run"] if kind == GONE else args)
    both = out + err
    if code is None:
        bad(f"{kind:12} {shown}: hung (killed after {limit(args)} s)")
        continue
    took = time.monotonic() - since
    if took > 20:
        print(f"  slow  {kind:12} {shown}: {took:.0f} s")
    # Rust's panic message ("thread 'main' panicked at ...", with a note about RUST_BACKTRACE): a
    # crash, whatever the exit code
    if "panicked" in both or "RUST_BACKTRACE" in both:
        bad(f"{kind:12} {shown}: panicked", out, err)
        continue
    nonroot = uid is not None
    # the first line of what it said (stderr first), for the report
    msg = (err.strip() or out.strip()).splitlines()
    first = msg[0][:110] if msg else ""
    # the panel won't start without a terminal, and says so
    if kind == NOTTY:
        good = code == 1 and "terminal" in err
    elif kind == RO:
        # A question the system can't answer (the default target without systemctl) exits 1
        # and says why.
        cant = args[:2] == ["startup", "target"] and code == 1 and "can't tell the default target" in err
        # 0 or 2; 1 with a reason as a user (no permission); or the default target, which can't be told
        # without systemctl
        good = code in (0, 2) or (nonroot and code == 1 and bool(err.strip())) or cant
        # a sweep that found nothing but couldn't look everywhere says so: large directories here, and as a
        # user everybody else's processes and files
        if args[:2] in (["investigate", "sweep"], ["investigate", "files"]) and code == 3:
            good = "Left out:" in both or '"left_out"' in out
        # --json output must parse as JSON
        if good and "--json" in args and code in (0, 2, 3):
            try:
                parse_json(args, out)
            except ValueError as e:
                bad(f"{kind:12} {shown}: --json output doesn't parse ({e})", out[:300], err)
                continue
    elif kind == MAYBE:
        # 0 or 2, or 1 with a reason (nothing by that name here)
        good = code in (0, 1, 2) and (code != 1 or bool(err.strip()))
        if good and "--json" in args and code == 0:
            try:
                parse_json(args, out)
            except ValueError as e:
                bad(f"{kind:12} {shown}: --json output doesn't parse ({e})", out[:300], err)
                continue
    elif kind == DRY:
        # a preview, or 1 with a reason (it doesn't apply here, or needs root)
        good = code in (0, 1) and (code == 0 or bool(err.strip()))
    elif kind in (BAD, GONE):
        # refused: exit 1, with something said
        good = code == 1 and bool(both.strip())
    else:  # CANCEL: stdin is empty, so the prompt reads end-of-file, which must mean no
        good = code == 1 and ("cancelled" in out or "needs root" in err or bool(err.strip()))
    if good:
        ok(f"{kind:12} {shown}  -> {code}{': ' + first if code else ''}")
    else:
        bad(f"{kind:12} {shown}: exit {code}", out, err)
# The history must not have grown. A user may be unable to read it; that is noted, not failed.
after = history_count()
if before is None or after is None:
    print(f"  note  change history unreadable here (before {before}, after {after})")
elif after == before:
    ok(f"no case recorded a change ({after} records before and after)")
else:
    bad(f"the change history grew from {before} to {after} records")
print(f"\n{label}: passed {PASS}, failed {FAIL}")
sys.exit(1 if FAIL else 0)
