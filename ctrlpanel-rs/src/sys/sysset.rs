// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Settings of the system's own services that people otherwise edit by hand in a dozen files: the SSH
//! server, passwords and lockouts, the journal, lid and power key, sleep, DNS and time, crash dumps,
//! service time-outs, automatic updates and the system-wide encryption policy. One table: what each
//! does, what it is now and where that comes from, the default, the values it takes, the manual.
//!
//! | Place | Read from | Written to | Taken over by |
//! |---|---|---|---|
//! | SSH server | `sshd -T` | the drop-in the hardening fixes use, or a block at the top of sshd_config | `sshd -t`, `sshd -T`, reload |
//! | systemd's services | NAME.conf and its drop-ins, as systemd reads them | /etc/systemd/NAME.conf.d/60-ctrlpanel.conf (zz- where another drop-in would win) | restart, SIGHUP (logind) or daemon-reload |
//! | new passwords and accounts | /etc/login.defs, faillock.conf, pwquality.conf | the same file, that line only | the next login or account |
//! | automatic updates | `apt-config dump`; dnf's automatic.conf | /etc/apt/apt.conf.d/52ctrlpanel-auto-upgrades; automatic.conf (dnf 5: a drop-in) | the next run |
//! | encryption policy | /etc/crypto-policies/state/current | `update-crypto-policies --set` | each program's next start |

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::security::checks::{self, systemd_conf_value};
use crate::security::pro;

/// Where a setting lives.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Place {
    /// sshd_config.
    Sshd,
    /// /etc/systemd/NAME.conf, this section of it.
    Systemd(&'static str, &'static str),
    LoginDefs,
    Faillock,
    Pwquality,
    /// apt's configuration, under this prefix.
    Apt(&'static str),
    /// dnf's automatic.conf, [commands].
    Dnf,
    /// The system-wide encryption policy.
    Crypto,
}

/// What a setting takes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Takes {
    /// One of these; with what each means.
    One(&'static [(&'static str, &'static str)]),
    /// A whole number between the two.
    Number(u64, u64),
    /// systemd.time(7): 90s, 15min, 2h, 1month.
    Time,
    /// Bytes with K, M, G or T.
    Size,
    /// IP addresses, as resolved.conf(5) takes them (port, interface and name allowed).
    Addresses,
    /// Host names or addresses.
    Hosts,
    /// HH:MM.
    Clock,
    /// Octal digits.
    Octal,
    /// A file, or none.
    File,
}

/// One setting.
#[derive(Debug)]
pub struct Item {
    pub group: &'static str,
    /// Its name in words.
    pub name: &'static str,
    pub place: Place,
    /// Its key, as the program writes it.
    pub key: &'static str,
    pub takes: Takes,
    /// The program's own default, as documented (the one a shipped file shows comes first).
    pub default: &'static str,
    /// What it does and why one would change it.
    pub about: &'static str,
    /// Where it is documented.
    pub doc: &'static str,
}

impl Item {
    /// Its manual, at its own place where the page has one for each setting.
    pub fn manual(&self) -> String {
        if self.place == Place::Sshd { format!("{}#{}", self.doc, self.key) } else { self.doc.to_string() }
    }
}

const YES_NO: Takes = Takes::One(&[("yes", ""), ("no", "")]);
/// What logind can do about a key, a lid or idleness (logind.conf(5)).
const POWER: Takes = Takes::One(&[
    ("ignore", "do nothing; a desktop may still act on it"),
    ("suspend", "sleep, the memory stays powered"),
    ("hibernate", "memory to disk, then off; needs swap as large as the memory in use"),
    ("suspend-then-hibernate", "sleep, and hibernate later"),
    ("lock", "lock the screens"),
    ("poweroff", "shut down"),
    ("reboot", "restart"),
]);
const SSHD: &str = "https://man.openbsd.org/sshd_config";
const JOURNALD: &str = "https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html";
const LOGIND: &str = "https://www.freedesktop.org/software/systemd/man/latest/logind.conf.html";
const SLEEP: &str = "https://www.freedesktop.org/software/systemd/man/latest/systemd-sleep.conf.html";
const RESOLVED: &str = "https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html";
const TIMESYNCD: &str = "https://www.freedesktop.org/software/systemd/man/latest/timesyncd.conf.html";
const COREDUMP: &str = "https://www.freedesktop.org/software/systemd/man/latest/coredump.conf.html";
const SYSTEM: &str = "https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html";
const LOGIN_DEFS: &str = "https://manpages.debian.org/trixie/login.defs/login.defs.5.en.html";
const FAILLOCK: &str = "https://manpages.debian.org/bookworm/libpam-modules/faillock.conf.5.en.html";
const PWQUALITY: &str = "https://manpages.debian.org/trixie/libpwquality-common/pwquality.conf.5.en.html";
const APT: &str = "https://wiki.debian.org/UnattendedUpgrades";
const DNF: &str = "https://dnf.readthedocs.io/en/latest/automatic.html";
const CRYPTO: &str = "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/using-the-system-wide-cryptographic-policies_security-hardening";

const JOURNAL: Place = Place::Systemd("journald", "Journal");
const LOGIN: Place = Place::Systemd("logind", "Login");
const RESOLVE: Place = Place::Systemd("resolved", "Resolve");
const MANAGER: Place = Place::Systemd("system", "Manager");

macro_rules! item {
    ($group:expr, $name:expr, $place:expr, $key:expr, $takes:expr, $default:expr, $about:expr, $doc:expr) => {
        Item { group: $group, name: $name, place: $place, key: $key, takes: $takes, default: $default, about: $about, doc: $doc }
    };
}

/// The settings, in the order shown.
pub const ITEMS: &[Item] = &[
    item!("SSH server", "Log in as root", Place::Sshd, "PermitRootLogin", Takes::One(&[
        ("no", "never: log in as yourself, then sudo. Every action has a name in the log"),
        ("prohibit-password", "only with a key"),
        ("forced-commands-only", "only with a key that is tied to one command (backups)"),
        ("yes", "also with the password: every scanner on the Internet tries this"),
    ]), "prohibit-password", "whether root may log in over SSH directly", SSHD),
    item!("SSH server", "Log in with a password", Place::Sshd, "PasswordAuthentication", Takes::One(&[
        ("no", "only keys: guessing passwords becomes pointless"),
        ("yes", "passwords too: then use fail2ban or lockouts, and long passwords"),
    ]), "yes", "whether sshd itself accepts passwords. PAM can still ask for one through the next setting", SSHD),
    item!("SSH server", "Questions from PAM", Place::Sshd, "KbdInteractiveAuthentication", Takes::One(&[
        ("no", "none: together with the setting above, no password gets in"),
        ("yes", "PAM may ask: needed for one-time codes; it also asks for the password"),
    ]), "yes", "keyboard-interactive login: a second way in with a password, and the one that codes from a phone use", SSHD),
    item!("SSH server", "Tries per connection", Place::Sshd, "MaxAuthTries", Takes::Number(1, 20), "6", "failed attempts before sshd hangs up. A client that offers five keys uses five of them, so not below the number of keys people have loaded", SSHD),
    item!("SSH server", "Time to log in (s)", Place::Sshd, "LoginGraceTime", Takes::Number(0, 3600), "120", "seconds a connection may stay without logging in; 0 is no limit. Short ones free the places that half-open connections occupy", SSHD),
    item!("SSH server", "Sessions per connection", Place::Sshd, "MaxSessions", Takes::Number(0, 1000), "10", "shells and file transfers over one connection; 1 turns sharing a connection off, 0 allows only forwarding", SSHD),
    item!("SSH server", "Ask idle clients every (s)", Place::Sshd, "ClientAliveInterval", Takes::Number(0, 86_400), "0", "after so many silent seconds sshd asks the client whether it is still there; 0 never does. It finds dead connections, and keeps firewalls from dropping quiet ones. It doesn't log out idle people", SSHD),
    item!("SSH server", "Unanswered before it hangs up", Place::Sshd, "ClientAliveCountMax", Takes::Number(0, 1000), "3", "how many of those questions may stay unanswered", SSHD),
    item!("SSH server", "Forward graphical programs", Place::Sshd, "X11Forwarding", YES_NO, "no", "whether programs here may draw on the client's screen. A server compromised by somebody else can then watch the client's keyboard", SSHD),
    item!("SSH server", "Forward ports", Place::Sshd, "AllowTcpForwarding", Takes::One(&[
        ("yes", "both ways"),
        ("local", "from the client through this machine, as for a database behind it"),
        ("remote", "from this machine back to the client"),
        ("no", "not at all; somebody with a shell can still install a forwarder of their own"),
    ]), "yes", "whether a login may carry other connections: useful for admins, and a way past the firewall", SSHD),
    item!("SSH server", "Forward the key agent", Place::Sshd, "AllowAgentForwarding", YES_NO, "yes", "whether somebody's keys may be used from here on. Root on this machine can use them, too, while they are connected (T1563.001)", SSHD),
    item!("SSH server", "Text before the login", Place::Sshd, "Banner", Takes::File, "none", "a file shown to everybody who connects, before they log in: a legal notice, often /etc/issue.net. none shows nothing", SSHD),
    item!("SSH server", "How much it logs", Place::Sshd, "LogLevel", Takes::One(&[
        ("INFO", "logins and failures, with the key's fingerprint"),
        ("VERBOSE", "also failed keys, and what a login opened: better for an investigation"),
        ("ERROR", "only errors: logins leave no trace here"),
        ("DEBUG", "for finding a fault; it breaks people's privacy, so not for long"),
    ]), "INFO", "what sshd writes to the log", SSHD),

    item!("Passwords", "Lock after failed logins", Place::Faillock, "deny", Takes::Number(1, 100), "3", "failed logins of one account within fail_interval (15 minutes) before it is locked. Lower stops guessing sooner, and lets anybody lock out a name they know", FAILLOCK),
    item!("Passwords", "Locked for (s)", Place::Faillock, "unlock_time", Takes::Number(0, 604_800), "600", "seconds until a locked account opens by itself; 0 waits for an admin (Users › Accounts, reset failed logins)", FAILLOCK),
    item!("Passwords", "Shortest new password", Place::Pwquality, "minlen", Takes::Number(6, 128), "8", "characters a new password needs. Length counts for more than special characters (SP 800-63B)", PWQUALITY),
    item!("Passwords", "Characters that must be new", Place::Pwquality, "difok", Takes::Number(0, 128), "1", "how many characters of a new password mustn't be in the old one", PWQUALITY),
    item!("Passwords", "Days a password lasts", Place::LoginDefs, "PASS_MAX_DAYS", Takes::Number(1, 99_999), "99999", "for accounts made from now on; existing ones have their own (Users › Accounts, aging). 99999 is never: NIST advises against changing passwords by the calendar (SP 800-63B), while CIS and PCI DSS ask for it", LOGIN_DEFS),
    item!("Passwords", "Days before it may change", Place::LoginDefs, "PASS_MIN_DAYS", Takes::Number(0, 99_999), "0", "for accounts made from now on: keeps people from changing a password several times to get the old one back", LOGIN_DEFS),
    item!("Passwords", "Days of warning", Place::LoginDefs, "PASS_WARN_AGE", Takes::Number(0, 99_999), "7", "for accounts made from now on: how long before the end a login says so", LOGIN_DEFS),
    item!("Passwords", "Rights taken from new files", Place::LoginDefs, "UMASK", Takes::Octal, "022", "022 lets everybody read a new file, 027 only the group, 077 nobody else. It also decides the rights of new home directories where HOME_MODE isn't set", LOGIN_DEFS),

    item!("Journal", "Where the journal is kept", JOURNAL, "Storage", Takes::One(&[
        ("persistent", "on disk: it survives a restart, which an investigation needs"),
        ("auto", "on disk if /var/log/journal is there, else in memory"),
        ("volatile", "in memory: gone after a restart; spares an SD card"),
        ("none", "nowhere; it is only passed on"),
    ]), "auto", "whether the log of the last start is still there after this one", JOURNALD),
    item!("Journal", "Most disk space for it", JOURNAL, "SystemMaxUse", Takes::Size, "10%, at most 4G", "the oldest entries go when it is reached: more space is a longer memory", JOURNALD),
    item!("Journal", "Delete entries older than", JOURNAL, "MaxRetentionSec", Takes::Time, "0", "for a rule that limits how long logs are kept; 0 leaves it to the space", JOURNALD),
    item!("Journal", "Pass entries to syslog", JOURNAL, "ForwardToSyslog", YES_NO, "no", "hand every entry to a syslog daemon through its socket. rsyslog usually reads the journal by itself and doesn't need it", JOURNALD),

    item!("Power", "Lid closed", LOGIN, "HandleLidSwitch", POWER, "suspend", "what closing a laptop's lid does; ignore, for one that works as a server", LOGIND),
    item!("Power", "Lid closed, on mains", LOGIN, "HandleLidSwitchExternalPower", POWER, "as for the lid", "the same while it is plugged in", LOGIND),
    item!("Power", "Power key", LOGIN, "HandlePowerKey", POWER, "poweroff", "what a short press does. A desktop usually takes it over while somebody is logged in", LOGIND),
    item!("Power", "When nobody is active", LOGIN, "IdleAction", POWER, "ignore", "what happens once every session says it is idle, for the time below. A text console or SSH session counts by its last key", LOGIND),
    item!("Power", "Nobody active for", LOGIN, "IdleActionSec", Takes::Time, "30min", "how long everybody has to be idle before that happens", LOGIND),
    item!("Power", "Stop programs at logout", LOGIN, "KillUserProcesses", YES_NO, "no", "yes ends everything that somebody left running, also tmux, screen and nohup; `systemd-run --user --scope` and lingering survive", LOGIND),
    item!("Power", "Allow suspend", Place::Systemd("sleep", "Sleep"), "AllowSuspend", YES_NO, "yes", "no for a machine that has to stay reachable: then nothing can put it to sleep, neither a lid nor a desktop", SLEEP),
    item!("Power", "Allow hibernation", Place::Systemd("sleep", "Sleep"), "AllowHibernation", YES_NO, "yes", "hibernation writes the memory, keys included, to swap: only with encrypted swap", SLEEP),

    item!("Names and time", "DNS servers", RESOLVE, "DNS", Takes::Addresses, "", "servers for the whole machine, besides those that a connection brings: 9.9.9.9, or with a name for DNS over TLS 9.9.9.9#dns.quad9.net", RESOLVED),
    item!("Names and time", "Encrypt DNS questions", RESOLVE, "DNSOverTLS", Takes::One(&[
        ("no", "in the clear, as everywhere"),
        ("opportunistic", "encrypted where the server can; somebody in between can prevent it"),
        ("yes", "always, else no answer: every server used has to support it"),
    ]), "no", "whether others on the way see which names this machine asks for", RESOLVED),
    item!("Names and time", "Check DNS signatures", RESOLVE, "DNSSEC", Takes::One(&[
        ("no", "trust the server's answer"),
        ("allow-downgrade", "check where the server supports it"),
        ("yes", "refuse answers that aren't proven: servers that strip signatures then break every name"),
    ]), "no", "whether forged answers for signed names are found out", RESOLVED),
    item!("Names and time", "Names of neighbours (LLMNR)", RESOLVE, "LLMNR", Takes::One(&[("yes", "ask and answer"), ("resolve", "ask only"), ("no", "neither")]), "yes", "Windows' way to find machines without DNS. Anybody on the network can answer, which is used to collect password hashes (T1557.001): no, unless something needs it", RESOLVED),
    item!("Names and time", "Names in .local (mDNS)", RESOLVE, "MulticastDNS", Takes::One(&[("yes", "ask and answer"), ("resolve", "ask only"), ("no", "neither")]), "yes", "printers and the like by name. Avahi does the same: only one of the two can", RESOLVED),
    item!("Names and time", "Time servers", Place::Systemd("timesyncd", "Time"), "NTP", Takes::Hosts, "", "for systemd-timesyncd, before those of the distribution. chrony has its own (Dashboard, `s`)", TIMESYNCD),

    item!("Crash dumps", "Keep crashed programs", Place::Systemd("coredump", "Coredump"), "Storage", Takes::One(&[
        ("external", "as files in /var/lib/systemd/coredump: needed to find a bug"),
        ("journal", "in the journal"),
        ("none", "only the note that it crashed: a dump holds the program's memory, with its passwords"),
    ]), "external", "what is kept of a program that crashed (Logs › Crashes shows them)", COREDUMP),
    item!("Crash dumps", "Most disk space for them", Place::Systemd("coredump", "Coredump"), "MaxUse", Takes::Size, "10%, at most 4G", "older ones go when it is reached", COREDUMP),

    item!("Services", "Time a service gets to stop", MANAGER, "DefaultTimeoutStopSec", Takes::Time, "90s", "before it is killed, for services that don't say: it is what a slow shutdown waits for. Too short, and a database loses its last writes", SYSTEM),
    item!("Services", "Time a service gets to start", MANAGER, "DefaultTimeoutStartSec", Takes::Time, "90s", "before the start counts as failed, for services that don't say", SYSTEM),
    item!("Services", "Hardware watchdog", MANAGER, "RuntimeWatchdogSec", Takes::Time, "off", "restarts the machine by itself when the system hangs for so long; needs a watchdog device (/dev/watchdog0). off or 0: not used", SYSTEM),

    item!("Updates", "Refresh package lists (days)", Place::Apt("APT::Periodic::"), "Update-Package-Lists", Takes::Number(0, 365), "0", "every so many days; 0 never. Without it nothing here knows about new updates", APT),
    item!("Updates", "Install security fixes (days)", Place::Apt("APT::Periodic::"), "Unattended-Upgrade", Takes::Number(0, 365), "0", "every so many days; 0 never. What is installed is set in 50unattended-upgrades: by default only security updates", APT),
    item!("Updates", "Restart when one needs it", Place::Apt("Unattended-Upgrade::"), "Automatic-Reboot", Takes::One(&[
        ("false", "no: a new kernel waits for somebody to restart the machine"),
        ("true", "yes, without asking, at the time below"),
    ]), "false", "whether an update that needs a restart gets one", APT),
    item!("Updates", "Restart at", Place::Apt("Unattended-Upgrade::"), "Automatic-Reboot-Time", Takes::Clock, "now", "a time such as 02:00; without one it restarts at once. Not the same on every machine of a cluster", APT),
    item!("Updates", "Remove what nothing needs", Place::Apt("Unattended-Upgrade::"), "Remove-Unused-Dependencies", Takes::One(&[("false", ""), ("true", "")]), "false", "whether packages that came only as somebody's dependency go once nothing needs them", APT),
    item!("Updates", "Install updates by itself", Place::Dnf, "apply_updates", YES_NO, "no", "whether dnf's timer installs, or only looks. The timer has to be on as well (Security › Checks, automatic updates)", DNF),
    item!("Updates", "Which updates", Place::Dnf, "upgrade_type", Takes::One(&[
        ("security", "those with a security advisory; CentOS Stream publishes none"),
        ("default", "all of them"),
    ]), "default", "which of the waiting updates it looks at", DNF),
    item!("Updates", "Restart after updates", Place::Dnf, "reboot", Takes::One(&[
        ("never", "somebody has to"),
        ("when-needed", "after a new kernel, systemd or the like"),
        ("when-changed", "after every update"),
    ]), "never", "whether it restarts the machine, five minutes after a warning", DNF),

    item!("Encryption", "Encryption the system accepts", Place::Crypto, "policy", Takes::One(&[
        ("DEFAULT", "what is secure today"),
        ("DEFAULT:SHA1", "the same, with SHA-1 signatures for an old partner"),
        ("LEGACY", "also old and weak ones, for very old systems: a last resort"),
        ("FUTURE", "stricter: no RSA keys below 3072 bits, which many websites still have; for testing"),
    ]), "DEFAULT", "one setting for OpenSSL, GnuTLS, NSS, OpenSSH, Kerberos and more: which protocols, ciphers and key sizes they take. FIPS mode isn't switched here: it has to be chosen when the system is installed", CRYPTO),
];

/// A setting as this machine has it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Row {
    /// Its place in [`ITEMS`].
    #[serde(skip)]
    pub item: usize,
    /// Its name for `ctrlpanel settings`: logind.HandleLidSwitch.
    pub id: String,
    /// Set value, or the default where nothing sets one; None where this system doesn't have it.
    pub value: Option<String>,
    /// The file that sets it; empty for the default.
    pub from: String,
    /// Set by a file of the panel's own, which can be taken back.
    pub ours: bool,
    /// The default here: what the shipped file shows, else what the manual says.
    pub default: String,
    /// Why it isn't here, or what keeps it from working.
    pub note: String,
}

impl Row {
    pub fn item(&self) -> &'static Item {
        &ITEMS[self.item]
    }

    /// Whether it has another value than the default.
    pub fn changed(&self) -> bool {
        self.value.as_ref().is_some_and(|v| !self.from.is_empty() && !v.eq_ignore_ascii_case(&self.default))
    }
}

/// `ctrlpanel settings`'s name for an item.
pub fn id(i: &Item) -> String {
    let p = match i.place {
        Place::Sshd => "sshd",
        Place::Systemd(n, _) => n,
        Place::LoginDefs => "login",
        Place::Faillock => "faillock",
        Place::Pwquality => "pwquality",
        Place::Apt(_) => "apt",
        Place::Dnf => "dnf",
        Place::Crypto => "crypto",
    };
    format!("{p}.{}", i.key)
}

const FAILLOCK_CONF: &str = "/etc/security/faillock.conf";
const PWQUALITY_CONF: &str = "/etc/security/pwquality.conf";
const DNF_CONF: &str = "/etc/dnf/automatic.conf";

/// dnf 5, whose automatic plugin reads drop-ins.
fn dnf5(ctx: &Ctx) -> bool {
    ctx.have("dnf5") && !ctx.have("dnf-3")
}

/// Why a place doesn't exist here; None where it does.
fn missing(ctx: &Ctx, i: &Item) -> Option<&'static str> {
    let prog = |n: &str| ["/usr/lib/systemd", "/lib/systemd"].iter().any(|d| ctx.exists(&format!("{d}/{n}")));
    let no = |here: bool, why: &'static str| (!here).then_some(why);
    match i.place {
        Place::Sshd => no(ctx.exists("/etc/ssh/sshd_config"), "the SSH server isn't installed"),
        Place::Systemd("journald", _) => no(prog("systemd-journald"), "there is no systemd-journald here"),
        Place::Systemd("logind", _) => no(prog("systemd-logind"), "there is no systemd-logind here"),
        Place::Systemd("sleep", _) => no(prog("systemd-sleep"), "there is no systemd-sleep here"),
        Place::Systemd("resolved", _) => no(prog("systemd-resolved"), "systemd-resolved isn't installed: /etc/resolv.conf or NetworkManager decides"),
        Place::Systemd("timesyncd", _) => no(prog("systemd-timesyncd"), "systemd-timesyncd isn't installed: chrony or nothing keeps the time"),
        Place::Systemd("coredump", _) => no(prog("systemd-coredump"), "systemd-coredump isn't installed: the kernel writes dumps itself, or none"),
        Place::Systemd(..) => no(prog("systemd"), "systemd doesn't run this system"),
        Place::LoginDefs => no(ctx.exists("/etc/login.defs"), "there is no /etc/login.defs"),
        Place::Faillock => no(pro::in_stack(ctx, "auth", "pam_faillock.so"), "pam_faillock isn't in use: Security › Checks has a fix that sets it up"),
        Place::Pwquality => no(pro::in_stack(ctx, "password", "pam_pwquality.so"), "pam_pwquality isn't in use: Security › Checks has a fix that sets it up"),
        Place::Apt("APT::Periodic::") if i.key == "Update-Package-Lists" => None,
        Place::Apt(_) => no(ctx.installed().contains("unattended-upgrades"), "unattended-upgrades isn't installed"),
        Place::Dnf => no(ctx.exists(DNF_CONF) || ctx.exists("/usr/share/dnf5/dnf5-plugins/automatic.conf"), "dnf's automatic updates aren't installed: Security › Checks has a fix that sets them up"),
        Place::Crypto => no(ctx.have("update-crypto-policies"), "this system has no system-wide encryption policy"),
    }
}

/// The value a shipped file shows as a comment, which is the compiled-in default (`#Storage=auto`).
fn shown_default(ctx: &Ctx, name: &str, key: &str) -> Option<String> {
    [format!("/etc/systemd/{name}.conf"), format!("/usr/lib/systemd/{name}.conf")].iter().filter_map(|f| ctx.file(f)).find_map(|t| {
        t.lines().find_map(|l| l.trim().strip_prefix('#')?.trim_start().strip_prefix(key)?.trim_start().strip_prefix('=').map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
    })
}

/// The value of `key` in the [commands] section of dnf's automatic.conf and, with dnf 5, its drop-ins.
fn dnf_value(ctx: &Ctx, key: &str) -> Option<(String, String)> {
    let mut files = vec![DNF_CONF.to_string()];
    if dnf5(ctx) {
        files.extend(ctx.glob("/etc/dnf/automatic.conf.d/*.conf"));
    }
    files.into_iter().rev().find_map(|f| ini_value(&ctx.file(&f)?, "commands", key).map(|v| (v, f)))
}

/// The last value of `key` in `section` of an INI text.
fn ini_value(text: &str, section: &str, key: &str) -> Option<String> {
    let (mut inside, mut found) = (false, None);
    for l in text.lines().map(str::trim) {
        if l.starts_with('[') {
            inside = l == format!("[{section}]");
        } else if inside && !l.starts_with(['#', ';']) && let Some((k, v)) = l.split_once('=') && k.trim() == key {
            found = Some(v.trim().to_string());
        }
    }
    found
}

/// `text` with `key` set in `section`; None takes it out.
fn ini_set(text: &str, section: &str, key: &str, value: Option<&str>) -> String {
    let (mut out, mut inside, mut done): (Vec<String>, bool, bool) = (Vec::new(), false, value.is_none());
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with('[') {
            if inside && !done {
                out.push(format!("{key} = {}", value.unwrap_or("")));
                done = true;
            }
            inside = t == format!("[{section}]");
        } else if inside && !t.starts_with(['#', ';']) && t.split_once('=').is_some_and(|(k, _)| k.trim() == key) {
            if !done {
                out.push(format!("{key} = {}", value.unwrap_or("")));
                done = true;
            }
            continue;
        }
        out.push(l.to_string());
    }
    if !done {
        if !inside {
            out.push(format!("[{section}]"));
        }
        out.push(format!("{key} = {}", value.unwrap_or("")));
    }
    out.join("\n") + "\n"
}

/// `yes`, `true`, `on` and `1` are one value, and so are their opposites: as the table spells it.
fn spelled(takes: Takes, v: String) -> String {
    let Takes::One(list) = takes else { return v };
    if let Some((s, _)) = list.iter().find(|(s, _)| s.eq_ignore_ascii_case(&v)) {
        return s.to_string();
    }
    let on = match v.to_ascii_lowercase().as_str() {
        "yes" | "true" | "on" | "1" => ["yes", "true"],
        "no" | "false" | "off" | "0" => ["no", "false"],
        _ => return v,
    };
    list.iter().find(|(s, _)| on.contains(s)).map_or(v, |(s, _)| s.to_string())
}

/// Every setting that belongs to this family, as it is now.
pub fn read(ctx: &Ctx) -> Vec<Row> {
    let apt = if ctx.family == Family::Debian { ctx.cmd(&["apt-config", "dump"]).out } else { String::new() };
    let mut out = Vec::new();
    for (n, i) in ITEMS.iter().enumerate() {
        let family = match i.place {
            Place::Apt(_) => ctx.family == Family::Debian,
            Place::Dnf | Place::Crypto => ctx.family == Family::Rhel,
            _ => true,
        };
        if !family {
            continue;
        }
        let mut r = Row { item: n, id: id(i), value: None, from: String::new(), ours: false, default: i.default.to_string(), note: String::new() };
        if let Some(why) = missing(ctx, i) {
            r.note = why.into();
            out.push(r);
            continue;
        }
        // (value, the file that sets it)
        let set: Option<(String, String)> = match i.place {
            Place::Sshd => {
                let s = ctx.sshd();
                match s {
                    Ok(s) => match s.values.get(&i.key.to_ascii_lowercase()) {
                        Some(v) => {
                            let v = if v == "without-password" { "prohibit-password".into() } else { v.clone() };
                            r.note = s.approximate.clone().unwrap_or_default();
                            Some((v, crate::security::sshd_set_in(ctx, i.key).unwrap_or_default()))
                        }
                        None => {
                            r.note = "this version of the SSH server doesn't have it".into();
                            out.push(r);
                            continue;
                        }
                    },
                    Err(e) => {
                        r.note = format!("the SSH server's settings can't be read: {e}");
                        out.push(r);
                        continue;
                    }
                }
            }
            Place::Systemd(name, section) => {
                if let Some(d) = shown_default(ctx, name, i.key) {
                    r.default = d;
                }
                systemd_conf_value(ctx, &format!("systemd/{name}.conf"), section, i.key).filter(|(v, _)| !v.is_empty())
            }
            Place::LoginDefs => crate::security::login_defs_value(ctx, i.key).map(|v| (v, "/etc/login.defs".into())),
            Place::Faillock => pro::conf_values(&ctx.file(FAILLOCK_CONF).unwrap_or_default()).into_iter().find(|(k, _)| k == i.key).map(|(_, v)| (v, FAILLOCK_CONF.into())),
            Place::Pwquality => pro::pwquality_set(ctx, i.key),
            Place::Apt(prefix) => apt.lines().find_map(|l| l.strip_prefix(prefix)?.strip_prefix(i.key)?.strip_prefix(' ')).map(|v| v.trim().trim_end_matches(';').trim_matches('"').to_string()).filter(|v| !v.is_empty()).map(|v| {
                let f = ctx.glob("/etc/apt/apt.conf.d/*").into_iter().rev().find(|f| ctx.file(f).is_some_and(|t| t.lines().any(|l| !l.trim_start().starts_with("//") && l.contains(i.key)))).unwrap_or_else(|| "apt's configuration".into());
                (v, f)
            }),
            Place::Dnf => dnf_value(ctx, i.key),
            Place::Crypto => ctx.file("/etc/crypto-policies/state/current").map(|v| (v.trim().to_string(), "/etc/crypto-policies/config".into())),
        };
        match set {
            Some((v, f)) => (r.value, r.from) = (Some(spelled(i.takes, v)), f),
            None => r.value = Some(if r.default.is_empty() { "not set".into() } else { r.default.clone() }),
        }
        r.default = spelled(i.takes, r.default);
        r.ours = r.from == crate::security::SSHD_DROPIN || r.from.ends_with("-ctrlpanel.conf") || r.from == checks::AUTO_UPGRADES_FILE || r.from == checks::DNF5_AUTOMATIC_DROPIN;
        out.push(r);
    }
    out
}

/// Whether `v` is something the setting takes: the value as it is written, or why not.
pub fn accept(i: &Item, v: &str) -> Result<String, String> {
    let v = v.trim();
    if v.is_empty() || v.chars().any(char::is_control) {
        return Err(format!("{}: a value", i.name));
    }
    let words = || v.split([' ', ',']).filter(|w| !w.is_empty());
    let some = words().next().is_some();
    let bad = |what: &str| Err(format!("{}: {what}, not {}", i.name, crate::util::sanitize(v)));
    match i.takes {
        Takes::One(list) => match list.iter().find(|(x, _)| x.eq_ignore_ascii_case(v)) {
            Some((x, _)) => Ok(x.to_string()),
            None => bad(&format!("one of {}", list.iter().map(|x| x.0).collect::<Vec<_>>().join(", "))),
        },
        Takes::Number(a, b) => match v.parse::<u64>() {
            Ok(n) if (a..=b).contains(&n) => Ok(n.to_string()),
            _ => bad(&format!("a number from {a} to {b}")),
        },
        Takes::Time => {
            const UNITS: [&str; 25] = ["us", "ms", "s", "sec", "second", "seconds", "m", "min", "minute", "minutes", "h", "hr", "hour", "hours", "d", "day", "days", "w", "week", "weeks", "M", "month", "months", "year", "years"];
            let one = |w: &str| {
                let n = w.trim_start_matches(|c: char| c.is_ascii_digit());
                n.len() < w.len() && (n.is_empty() || UNITS.contains(&n))
            };
            let special = matches!(v, "off" | "default") && i.key == "RuntimeWatchdogSec" || v == "infinity" && i.key.starts_with("DefaultTimeout");
            if special || v.split_whitespace().all(one) { Ok(v.to_string()) } else { bad("a time such as 90s, 15min, 2h or 1month") }
        }
        Takes::Size => {
            let n = v.trim_end_matches(['K', 'M', 'G', 'T']);
            if !n.is_empty() && v.len() - n.len() <= 1 && n.chars().all(|c| c.is_ascii_digit()) { Ok(v.to_string()) } else { bad("a size such as 500M or 2G") }
        }
        Takes::Addresses => {
            // ADDRESS[:PORT][%INTERFACE][#NAME], an IPv6 address with a port in brackets
            let ok = |w: &str| {
                let w = w.split('#').next().unwrap_or("").split('%').next().unwrap_or("");
                w.parse::<std::net::IpAddr>().is_ok() || w.parse::<std::net::SocketAddr>().is_ok()
            };
            let named = |w: &str| w.split_once('#').is_none_or(|(_, n)| host_name(n));
            if some && words().all(|w| ok(w) && named(w)) { Ok(words().collect::<Vec<_>>().join(" ")) } else { bad("IP addresses, with spaces between them") }
        }
        Takes::Hosts => if some && words().all(|w| w.parse::<std::net::IpAddr>().is_ok() || host_name(w)) { Ok(words().collect::<Vec<_>>().join(" ")) } else { bad("names or addresses of servers, with spaces between them") },
        Takes::Clock => match v.split_once(':').map(|(h, m)| (h.len() == 2 && m.len() == 2, h.parse::<u8>(), m.parse::<u8>())) {
            Some((true, Ok(0..=23), Ok(0..=59))) => Ok(v.to_string()),
            _ if v == "now" => Ok(v.to_string()),
            _ => bad("a time such as 02:00, or now"),
        },
        Takes::Octal => if v.len() <= 4 && v.len() >= 3 && v.chars().all(|c| ('0'..='7').contains(&c)) { Ok(v.to_string()) } else { bad("octal digits such as 027") },
        Takes::File => if v == "none" || v.starts_with('/') && v.len() > 1 && v.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+@:".contains(c)) { Ok(v.to_string()) } else { bad("a file's whole path, or none") },
    }
}

/// Whether `n` can be a host's name.
fn host_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 253 && n.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// Whether a wrong value can lock somebody out: such a change has to be confirmed, or it is undone.
fn risky(i: &Item) -> bool {
    matches!(i.place, Place::Crypto) || matches!(i.key, "PermitRootLogin" | "PasswordAuthentication" | "KbdInteractiveAuthentication")
}

/// The plan that sets a setting; `value` None goes back to the default.
pub fn plan(ctx: &Ctx, row: &Row, value: Option<&str>) -> Result<Plan, String> {
    let i = row.item();
    let Some(now) = &row.value else { return Err(format!("{}: {}", i.name, row.note)) };
    let new = value.map(|v| accept(i, v)).transpose()?;
    if new.is_none() && !row.ours && !matches!(i.place, Place::LoginDefs | Place::Faillock | Place::Pwquality | Place::Crypto) {
        return Err(if row.from.is_empty() { format!("{} is at its default already", i.name) } else { format!("{} is set by {}, which isn't the panel's: choose a value here (it wins over that file), or edit the file", i.name, row.from) });
    }
    if new.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(now)) {
        return Err(format!("{} is {now} already ({})", i.name, if row.from.is_empty() { "the default" } else { &row.from }));
    }
    let title = match &new {
        Some(v) => format!("Set \"{}\" to {v}", i.name),
        None => format!("Take back \"{}\"", i.name),
    };
    let mut p = Plan::new(title.clone(), format!("settings:{}", row.id));
    // the file written, its new text and whether it was there: what the safety timer puts back
    let mut touched: Option<super::keep::Touched> = None;
    let mut write = |p: &mut Plan, path: &str, content: Option<String>| {
        let existed = ctx.exists(path);
        match content {
            Some(c) => {
                // made here and not by the write, so that a rollback takes the directory away as well
                if let Some((dir, _)) = path.rsplit_once('/').filter(|(d, _)| !ctx.exists(d)) {
                    p.steps.push(Step::Mkdir { path: dir.into(), mode: 0o755 });
                }
                p.steps.push(Step::Write { path: path.into(), content: c.clone(), mode: 0o644 });
                touched = Some(super::keep::Touched { path: path.into(), new: Some(c), existed });
            }
            None => p.steps.push(Step::Remove { path: path.into() }),
        }
    };
    match i.place {
        Place::Sshd => {
            let made = match &new {
                Some(v) => {
                    // no way in with a password any more: somebody has to have a key that works
                    if matches!(i.key, "PasswordAuthentication" | "KbdInteractiveAuthentication") && v == "no" {
                        crate::security::keys_guard(ctx)?;
                    }
                    crate::security::fix_sshd(ctx, &[(i.key, v.clone())])?
                }
                None => crate::security::unset_sshd(ctx, i.key)?,
            };
            touched = made.steps.iter().find_map(|s| match s {
                Step::Write { path, content, .. } => Some(super::keep::Touched { path: path.clone(), new: Some(content.clone()), existed: ctx.exists(path) }),
                Step::Remove { path } => Some(super::keep::Touched { path: path.clone(), new: None, existed: true }),
                _ => None,
            });
            (p.steps, p.after, p.notes) = (made.steps, made.after, made.notes);
        }
        Place::Systemd(name, section) => {
            // taken back from the file it is in; set where it wins
            let path = if new.is_none() { row.from.clone() } else { checks::own_dropin(ctx, name, section, i.key) };
            let mut text = checks::systemd_dropin(ctx, &path, section, &new.iter().map(|v| (i.key, v.as_str())).collect::<Vec<_>>());
            if new.is_none() {
                text = ini_set(&text, section, i.key, None);
            }
            // nothing left in it: the file goes
            let empty = !text.lines().any(|l| !l.starts_with(['#', '[']) && !l.trim().is_empty());
            write(&mut p, &path, (!empty).then_some(text));
            let unit = format!("systemd-{name}.service");
            let runs = || ctx.cmd(&["systemctl", "is-active", "--", &unit]).out.trim() == "active";
            match name {
                "journald" => p.after.push(crate::engine::owned(&["systemctl", "restart", &unit])),
                // logind reads its configuration again on SIGHUP; restarted, it would forget its inhibitors
                "logind" if runs() => p.after.push(crate::engine::owned(&["systemctl", "kill", "-s", "HUP", "--", &unit])),
                "resolved" | "timesyncd" if runs() => p.after.push(crate::engine::owned(&["systemctl", "restart", &unit])),
                "logind" | "resolved" | "timesyncd" => p.notes.push(format!("{unit} doesn't run now: it reads this when it starts")),
                "system" => p.after.push(crate::engine::owned(&["systemctl", "daemon-reload"])),
                "coredump" => p.notes.push("applies to the next crash".into()),
                _ => p.notes.push("applies the next time the machine goes to sleep".into()),
            }
            if i.key == "Storage" && name == "journald" && matches!(new.as_deref(), Some("volatile" | "none")) {
                p.notes.push("what is on disk now stays in /var/log/journal, but isn't added to: `journalctl --vacuum-time=1s` deletes it".into());
            }
        }
        Place::LoginDefs => {
            let made = crate::security::fix_login_defs(ctx, i.key, new.as_deref().unwrap_or(i.default))?;
            (p.steps, p.notes) = (made.steps, made.notes);
        }
        Place::Faillock | Place::Pwquality => {
            let path = if i.place == Place::Faillock { FAILLOCK_CONF } else { PWQUALITY_CONF };
            let text = ctx.file(path).unwrap_or_default();
            write(&mut p, path, Some(pro::set_conf_keys(&text, &[(i.key, new.as_deref().unwrap_or(i.default))], " = ")));
            p.notes.push(if i.place == Place::Faillock { "applies to the next login".into() } else { "applies to the next password that is set; root can still set any".to_string() });
        }
        Place::Apt(prefix) => {
            let text = ctx.file(checks::AUTO_UPGRADES_FILE).unwrap_or_default();
            write(&mut p, checks::AUTO_UPGRADES_FILE, Some(checks::apt_set(&text, &[(&format!("{prefix}{}", i.key), new.as_deref())])));
            if i.key == "Automatic-Reboot" && new.as_deref() == Some("true") {
                p.notes.push("the machine restarts without asking when an update needs it, also with people logged in (Automatic-Reboot-WithUsers)".into());
            }
        }
        Place::Dnf => {
            let path = if dnf5(ctx) { checks::DNF5_AUTOMATIC_DROPIN } else { DNF_CONF };
            let text = ctx.file(path).unwrap_or_else(|| "# Managed by ctrlpanel.\n[commands]\n".into());
            write(&mut p, path, Some(ini_set(&text, "commands", i.key, new.as_deref())));
        }
        Place::Crypto => {
            let v = new.as_deref().unwrap_or(i.default);
            p.steps.push(Step::run_undo(&["update-crypto-policies", "--set", v], &["update-crypto-policies", "--set", now]));
            p.notes.push("programs follow it from their next start: restart the machine when it suits".into());
            if v == "FUTURE" {
                p.notes.push("many websites, mirrors and SSH clients still use what this refuses: check that updates and logins work before you keep it".into());
            }
        }
    }
    if risky(i) {
        let systemd = crate::util::systemd_timer();
        if i.place == Place::Crypto {
            super::keep::commands(&mut p, "crypto-policy", &[format!("update-crypto-policies --set {}", super::keep::word(now))], &title, systemd);
        } else if let Some(touched) = touched {
            // the counter of quick restarts is cleared first: refused, the server would stay stopped
            let unit = crate::security::ssh_unit(ctx);
            let verb = crate::security::ssh_apply_verb(ctx, &unit);
            super::keep::files(&mut p, i.key, &[touched], &[format!("systemctl reset-failed {u} 2>/dev/null; systemctl {verb} {u}", u = super::keep::word(&unit))], &title, systemd);
        }
        p.notes.push("log in from a second terminal before you keep it: not kept within 180 seconds, it is undone".into());
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsys::Root;

    /// A made-up system: these files, and what these commands print.
    fn system(tag: &str, family: Family, files: &[(&str, &str)], cmds: &[(&str, &str)]) -> Ctx {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-set-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        let cmds: Vec<(&str, i32, &str)> = cmds.iter().map(|(c, o)| (*c, 0, *o)).collect();
        Ctx::fake(root, family, &cmds)
    }

    fn row(ctx: &Ctx, id: &str) -> Row {
        read(ctx).into_iter().find(|r| r.id == id).unwrap_or_else(|| panic!("no {id}"))
    }

    fn text(p: &Plan) -> String {
        p.steps.iter().filter_map(|s| match s { Step::Write { path, content, .. } => Some(format!("{path}\n{content}")), _ => None }).collect()
    }

    const LOGIND: &[(&str, &str)] = &[("/usr/lib/systemd/systemd-logind", ""), ("/usr/lib/systemd/logind.conf", "[Login]\n#HandleLidSwitch=suspend\n#KillUserProcesses=no\n")];

    #[test]
    fn a_service_s_setting_goes_into_the_panel_s_own_file_and_back() {
        let c = system("logind", Family::Debian, LOGIND, &[("systemctl is-active -- systemd-logind.service", "active")]);
        let r = row(&c, "logind.HandleLidSwitch");
        assert_eq!((r.value.as_deref(), r.from.as_str(), r.changed()), (Some("suspend"), "", false));
        assert!(plan(&c, &r, None).is_err(), "nothing to take back");
        let p = plan(&c, &r, Some("ignore")).unwrap();
        assert!(text(&p).starts_with("/etc/systemd/logind.conf.d/60-ctrlpanel.conf\n") && text(&p).ends_with("[Login]\nHandleLidSwitch=ignore\n"), "{}", text(&p));
        assert_eq!(p.after, [crate::engine::owned(&["systemctl", "kill", "-s", "HUP", "--", "systemd-logind.service"])]);
        assert!(p.keep.is_none());
        // once written, it is the panel's: a second one joins it, and the last one out removes the file
        c.root.write_atomic("/etc/systemd/logind.conf.d/60-ctrlpanel.conf", b"[Login]\nHandleLidSwitch=ignore\n", 0o644, None).unwrap();
        let r = row(&c, "logind.HandleLidSwitch");
        assert_eq!((r.value.as_deref(), r.ours, r.changed()), (Some("ignore"), true, true));
        assert!(plan(&c, &r, Some("ignore")).unwrap_err().contains("already"));
        let two = plan(&c, &row(&c, "logind.KillUserProcesses"), Some("yes")).unwrap();
        assert!(text(&two).contains("HandleLidSwitch=ignore\nKillUserProcesses=yes\n"));
        assert!(matches!(&plan(&c, &r, None).unwrap().steps[0], Step::Remove { path } if path.ends_with("logind.conf.d/60-ctrlpanel.conf")));
        // somebody else's file isn't taken back
        c.root.write_atomic("/etc/systemd/logind.conf.d/90-admin.conf", b"[Login]\nHandleLidSwitch=lock\n", 0o644, None).unwrap();
        let r = row(&c, "logind.HandleLidSwitch");
        assert_eq!((r.value.as_deref(), r.ours), (Some("lock"), false));
        assert!(plan(&c, &r, None).unwrap_err().contains("90-admin.conf"));
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    #[test]
    fn values_that_a_program_wouldn_t_take_are_refused() {
        let item = |k: &str| ITEMS.iter().find(|i| i.key == k).unwrap();
        for (k, good, bad) in [
            ("HandleLidSwitch", &["ignore", "Lock"][..], &["explode", "", "lock\nIdleAction=poweroff"][..]),
            ("MaxAuthTries", &["4"], &["0", "x", "4;reboot", "-1"]),
            ("DefaultTimeoutStopSec", &["90s", "1min 30s", "2h", "infinity", "45"], &["soon", "5 parsecs", "s"]),
            ("SystemMaxUse", &["500M", "2G", "1048576"], &["2GB", "big", "10%"]),
            ("DNS", &["9.9.9.9", "9.9.9.9#dns.quad9.net 2620:fe::fe", "[2620:fe::fe]:853#dns.quad9.net", "10.0.0.1, 10.0.0.2"], &[",", "dns.quad9.net", "9.9.9", "9.9.9.9#-x", "1.1.1.1;x"]),
            ("NTP", &["0.pool.ntp.org 192.0.2.1"], &["-x", "a_b", "x..y"]),
            ("Automatic-Reboot-Time", &["02:00", "now"], &["2:00", "25:00", "noon"]),
            ("UMASK", &["027", "0077"], &["99", "27", "888"]),
            ("Banner", &["none", "/etc/issue.net"], &["issue", "/etc/my file", "/", "/etc/a\"b", "/etc/`x`"]),
        ] {
            for g in good {
                assert!(accept(item(k), g).is_ok(), "{k} takes {g}");
            }
            for b in bad {
                assert!(accept(item(k), b).is_err(), "{k} refuses {b:?}");
            }
        }
        assert_eq!(accept(item("DNS"), "10.0.0.1, 10.0.0.2").unwrap(), "10.0.0.1 10.0.0.2");
    }

    const SSHD: &str = "PermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 6\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nAuthorizedKeysFile .ssh/authorized_keys\nUsePAM no\nStrictModes no\n";

    #[test]
    fn passwords_stay_until_somebody_has_a_key_that_works() {
        let files: &[(&str, &str)] = &[
            ("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nMaxAuthTries 6\n"),
            ("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"),
            ("/etc/shadow", "root:$6$x:20000:0:99999:7:::\n"),
            ("/etc/group", "root:x:0:\n"),
            ("/bin/sh", "x"),
        ];
        let c = system("sshd", Family::Debian, files, &[("sshd -T", SSHD), ("systemctl show -p LoadState --value ssh.service", "loaded")]);
        c.root.chmod("/bin/sh", 0o755).unwrap();
        let r = row(&c, "sshd.PasswordAuthentication");
        assert_eq!((r.value.as_deref(), r.from.as_str()), (Some("yes"), ""));
        assert_eq!(row(&c, "sshd.MaxAuthTries").from, "/etc/ssh/sshd_config");
        let e = plan(&c, &r, Some("no")).unwrap_err();
        assert!(e.contains("nobody who can become root") && e.contains("root: it has no key"), "{e}");
        c.root.write_atomic("/root/.ssh/authorized_keys", b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtoPc3KLUyV5uFre+GfimIZkgQbX22KmBUHmGRywx5Y me\n", 0o600, None).unwrap();
        let p = plan(&c, &r, Some("no")).unwrap();
        assert!(text(&p).contains("sshd_config.d/01-ctrlpanel-hardening.conf") && text(&p).contains("\nPasswordAuthentication no\n"), "{}", text(&p));
        assert!(p.keep.is_some(), "it has to be confirmed");
        assert!(plan(&c, &row(&c, "sshd.MaxAuthTries"), Some("4")).unwrap().keep.is_none());
        // taken back, another file's value counts again: that can lock somebody out as well
        c.root.write_atomic(crate::security::SSHD_DROPIN, b"PasswordAuthentication yes\n", 0o600, None).unwrap();
        let p = plan(&c, &row(&c, "sshd.PasswordAuthentication"), None).unwrap();
        assert!(p.keep.is_some() && p.steps.iter().any(|s| matches!(s, Step::Remove { .. })), "{:?}", p.steps);
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    #[test]
    fn updates_and_dnf_keep_what_else_is_in_their_files() {
        let t = checks::apt_set("// mine\nAPT::Periodic::Enable \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n", &[("APT::Periodic::Unattended-Upgrade", Some("1")), ("Unattended-Upgrade::Automatic-Reboot", Some("true"))]);
        assert_eq!(t, "// mine\nAPT::Periodic::Enable \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\nUnattended-Upgrade::Automatic-Reboot \"true\";\n");
        assert_eq!(checks::apt_set(&t, &[("Unattended-Upgrade::Automatic-Reboot", None)]).lines().count(), 3);
        // a key that starts like another is another
        assert!(checks::apt_set("Unattended-Upgrade::Automatic-Reboot-Time \"02:00\";\n", &[("Unattended-Upgrade::Automatic-Reboot", Some("true"))]).contains("Reboot-Time \"02:00\""));
        let conf = "[commands]\n# comment\napply_updates = no\nreboot = never\n\n[emitters]\nemit_via = stdio\n";
        assert_eq!(ini_set(conf, "commands", "apply_updates", Some("yes")), conf.replace("apply_updates = no", "apply_updates = yes"));
        assert_eq!(ini_set(conf, "commands", "upgrade_type", Some("security")), conf.replace("\n\n[emitters]", "\n\nupgrade_type = security\n[emitters]"));
        assert_eq!(ini_value(&ini_set("", "commands", "a", Some("b")), "commands", "a").as_deref(), Some("b"));
        assert_eq!(ini_value(conf, "emitters", "reboot"), None);
    }

    /// Every entry can be shown and explained: a sentence, a manual that opens, values that fit it.
    #[test]
    fn the_table_is_complete() {
        let mut ids: Vec<String> = ITEMS.iter().map(id).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "a name twice");
        for i in ITEMS {
            assert!(i.about.len() > 25 && i.name.chars().count() <= 30 && !i.about.ends_with('.'), "{}: {}", i.key, i.name);
            assert!(crate::refs::trusted(i.doc), "{}", i.doc);
            if let Takes::One(l) = i.takes {
                assert!(l.len() > 1 && (l.iter().any(|(v, _)| *v == i.default) || i.default.contains(' ')), "{}: the default {} isn't among its values", i.key, i.default);
            }
        }
        // the groups stay together
        let mut seen: Vec<&str> = Vec::new();
        for i in ITEMS {
            if seen.last() != Some(&i.group) {
                assert!(!seen.contains(&i.group), "{} comes twice", i.group);
                seen.push(i.group);
            }
        }
    }
}
