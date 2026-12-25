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
//! | SSH server | `sshd -T`, with the options its unit gives it | the drop-in the hardening fixes use, or a block at the top of sshd_config | `sshd -t`, `sshd -T`, reload |
//! | systemd's services | NAME.conf and its drop-ins, as systemd reads them | /etc/systemd/NAME.conf.d/60-ctrlpanel.conf (zz- where another drop-in would win) | restart, SIGHUP (logind) or daemon-reload |
//! | new passwords and accounts | the PAM module's line, faillock.conf, pwquality.conf, /etc/login.defs | the settings file, that line only | the next login or account |
//! | automatic updates | `apt-config dump`; dnf's automatic.conf | /etc/apt/apt.conf.d/52ctrlpanel-auto-upgrades (zz-ctrlpanel where another file would win); automatic.conf (dnf 5: a drop-in) | the next run |
//! | encryption policy | /etc/crypto-policies/state/current | `update-crypto-policies --set` | each program's next start |
//!
//! What a program here doesn't know, or what something else decides whatever the files say, is shown with the
//! reason and refused ([`Row::held`]): a setting isn't reported as applied when nothing follows it.

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::security::checks::{self, systemd_conf_value};
use crate::security::pro;
use crate::sys::netdisk::systemd_version;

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
    item!("SSH server", "Time to log in (s)", Place::Sshd, "LoginGraceTime", Takes::Number(0, 3600), "120", "seconds a connection may stay without logging in; 0 is no limit, and 1 to 9 aren't taken, as nobody logs in so fast. Short ones free the places that half-open connections occupy", SSHD),
    item!("SSH server", "Sessions per connection", Place::Sshd, "MaxSessions", Takes::Number(0, 1000), "10", "shells and file transfers over one connection; 1 turns sharing a connection off. 0 isn't \"no limit\": with it nobody gets a shell or a file any more, only forwarding works", SSHD),
    item!("SSH server", "Ask idle clients every (s)", Place::Sshd, "ClientAliveInterval", Takes::Number(0, 86_400), "0", "after so many silent seconds sshd asks the client whether it is still there; 0 never does. It finds dead connections, and keeps firewalls from dropping quiet ones. It doesn't log out idle people", SSHD),
    item!("SSH server", "Unanswered before it hangs up", Place::Sshd, "ClientAliveCountMax", Takes::Number(0, 1000), "3", "how many of those questions may stay unanswered; 0 never hangs up", SSHD),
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
    item!("Journal", "Pass entries to syslog", JOURNAL, "ForwardToSyslog", YES_NO, "no", "hand every entry to a syslog daemon through its socket. On Debian and Ubuntu rsyslog gets everything this way: no there stops /var/log/syslog, auth.log and what rsyslog forwards. On Red Hat's family rsyslog reads the journal itself", JOURNALD),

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
    item!("Updates", "Install updates by itself", Place::Dnf, "apply_updates", YES_NO, "no", "whether dnf's timer installs, or only looks. That timer has to be on as well: dnf5-automatic.timer, or dnf-automatic.timer. dnf-automatic-install.timer (Security › Checks turns it on) installs whatever this says", DNF),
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
    /// Why no value set here would count: what decides instead, and where. Empty where one does.
    #[serde(skip)]
    pub held: String,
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

/// dnf 4's automatic restarts the machine from 4.15 on, and EL 9's 4.14; EL 8's ignores the setting without a
/// word. So its program is asked, not its version.
fn dnf4_reboots(ctx: &Ctx) -> bool {
    let program = ctx.glob("/usr/lib/python3*").into_iter().find_map(|d| ctx.file(&format!("{d}/site-packages/dnf/automatic/main.py")));
    program.is_none_or(|t| t.contains("'reboot'"))
}

/// Whether this system's systemd is older than the setting, or than the value of it: RHEL 8 has 239. A
/// version that isn't known is new enough.
fn too_new(ctx: &Ctx, i: &Item, value: Option<&str>) -> bool {
    let first = match (i.key, value) {
        ("AllowSuspend" | "AllowHibernation", _) => 240,
        // `yes` is no value of the older ones, which ignore the line
        ("DNSOverTLS", Some("yes")) => 243,
        // an address with a port, an interface or a name is no address to the older ones
        ("DNS", Some(v)) if !v.split_whitespace().all(bare) => 246,
        ("RuntimeWatchdogSec", Some("default")) => 250,
        _ => return false,
    };
    (1..first).contains(&systemd_version(ctx))
}

/// Whether a DNS server is an address and nothing more: all that systemd takes before 246.
fn bare(w: &str) -> bool {
    w.parse::<std::net::IpAddr>().is_ok()
}

/// Settings whose lines add up across the files, and are taken back by an empty one (resolved.conf(5),
/// timesyncd.conf(5)).
fn adds_up(i: &Item) -> bool {
    matches!(i.key, "DNS" | "NTP")
}

/// Why a place doesn't exist here; None where it does.
fn missing(ctx: &Ctx, i: &Item) -> Option<&'static str> {
    let prog = |n: &str| ["/usr/lib/systemd", "/lib/systemd"].iter().any(|d| ctx.exists(&format!("{d}/{n}")));
    let no = |here: bool, why: &'static str| (!here).then_some(why);
    match i.place {
        Place::Sshd => no(ctx.exists("/etc/ssh/sshd_config"), "the SSH server isn't installed"),
        Place::Systemd("journald", _) => no(prog("systemd-journald"), "there is no systemd-journald here"),
        Place::Systemd("logind", _) => no(prog("systemd-logind"), "there is no systemd-logind here"),
        Place::Systemd("sleep", _) if !prog("systemd-sleep") => Some("there is no systemd-sleep here"),
        Place::Systemd("sleep", _) => no(!too_new(ctx, i, None), "this version of systemd doesn't have it (240 is the first)"),
        Place::Systemd("resolved", _) => no(prog("systemd-resolved"), "systemd-resolved isn't installed: /etc/resolv.conf or NetworkManager decides"),
        Place::Systemd("timesyncd", _) => no(prog("systemd-timesyncd"), "systemd-timesyncd isn't installed: chrony or nothing keeps the time"),
        Place::Systemd("coredump", _) => no(prog("systemd-coredump"), "systemd-coredump isn't installed: the kernel writes dumps itself, or none"),
        Place::Systemd(..) => no(prog("systemd"), "systemd doesn't run this system"),
        Place::LoginDefs => no(ctx.exists("/etc/login.defs"), "there is no /etc/login.defs"),
        Place::Faillock => no(pro::in_stack(ctx, "auth", "pam_faillock.so"), "pam_faillock isn't in use: Security › Checks has a fix that sets it up"),
        Place::Pwquality => no(pro::in_stack(ctx, "password", "pam_pwquality.so"), "pam_pwquality isn't in use: Security › Checks has a fix that sets it up"),
        Place::Apt("APT::Periodic::") if i.key == "Update-Package-Lists" => None,
        Place::Apt(_) => no(ctx.installed().contains("unattended-upgrades"), "unattended-upgrades isn't installed"),
        Place::Dnf if i.key == "reboot" && !dnf5(ctx) && !dnf4_reboots(ctx) => Some("this version of dnf-automatic doesn't have it"),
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

/// The panel's drop-ins for dnf 5's automatic.conf: the usual one, and one that comes after a file of
/// somebody else's that sets the same.
const DNF5_OWN: [&str; 2] = [checks::DNF5_AUTOMATIC_DROPIN, "/etc/dnf/automatic.conf.d/zz-ctrlpanel.conf"];

/// The steps that set keys of dnf 5's automatic.conf, [commands], in the panel's own drop-ins.
pub(crate) fn dnf5_steps(ctx: &Ctx, sets: &checks::Sets) -> Result<Vec<Step>, String> {
    let which = |key: &str| {
        let others = ctx.glob("/etc/dnf/automatic.conf.d/*.conf").into_iter().rev().filter(|f| !DNF5_OWN.contains(&f.as_str()));
        checks::own_file(DNF5_OWN, others.into_iter().find(|f| ctx.file(f).is_some_and(|t| ini_value(&t, "commands", key).is_some())), key)
    };
    let edit = |text: &str, sets: &checks::Sets| {
        let text = if text.is_empty() { "# Managed by ctrlpanel (automatic updates and system settings).\n[commands]\n" } else { text };
        sets.iter().fold(text.to_string(), |t, (k, v)| ini_set(&t, "commands", k, *v))
    };
    checks::own_steps(ctx, DNF5_OWN, sets, &which, &edit)
}

/// The value of `key` in the [commands] section of dnf's automatic.conf and, with dnf 5, its drop-ins.
pub(crate) fn dnf_value(ctx: &Ctx, key: &str) -> Option<(String, String)> {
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

/// The timer of dnf 4 that decides about installing in place of the file, whose command it gives an option:
/// (it, what it does).
fn dnf4_timer(ctx: &Ctx) -> Option<(&'static str, &'static str)> {
    // (several can be on; one that installs is what counts)
    const TIMERS: [(&str, &str); 3] = [("dnf-automatic-install.timer", "yes"), ("dnf-automatic-download.timer", "no"), ("dnf-automatic-notifyonly.timer", "no")];
    let on = crate::security::unit_states(ctx, &TIMERS.map(|t| t.0));
    TIMERS.into_iter().find(|(t, _)| on.iter().any(|u| u.name == *t && crate::security::is_enabled(&u.enabled)))
}

/// A value, and the file that sets it.
type Set = Option<(String, String)>;

/// A value of PermitRootLogin has an old name and a new one.
fn named(v: &str) -> String {
    if v == "without-password" { "prohibit-password".into() } else { v.into() }
}

/// The Match blocks that give some connections another value than `v`, for a note.
fn for_some(ctx: &Ctx, i: &Item, v: &str) -> Option<String> {
    let all = crate::security::sshd_matched(ctx);
    let other: Vec<String> = all.iter().filter(|m| m.key.eq_ignore_ascii_case(i.key) && !named(&m.value).eq_ignore_ascii_case(v)).map(|m| format!("{}: Match {} sets it to {}", m.place, m.criteria, named(&m.value))).collect();
    let more = if other.len() > 3 { format!("; and {} more", other.len() - 3) } else { String::new() };
    (!other.is_empty()).then(|| format!("not for every connection: {}{more}", crate::util::sanitize(&other[..other.len().min(3)].join("; "))))
}

/// A setting of the SSH server: its value, where that comes from, and in `r` what decides over the files. Err:
/// why it can't be read.
fn read_sshd(ctx: &Ctx, i: &Item, r: &mut Row) -> Result<Set, String> {
    let s = ctx.sshd().as_ref().map_err(|e| format!("the SSH server's settings can't be read: {e}"))?;
    let v = named(s.values.get(&i.key.to_ascii_lowercase()).ok_or("this version of the SSH server doesn't have it")?);
    r.note = s.approximate.clone().unwrap_or_default();
    if let Some((_, why)) = crate::security::sshd_unit_decides(ctx, i.key) {
        r.held = why;
        return Ok(Some((v, format!("{} (its command line)", crate::security::ssh_unit(ctx)))));
    }
    if let Some(m) = crate::security::sshd_matched(ctx).iter().find(|m| m.key.eq_ignore_ascii_case(i.key) && m.everyone()) {
        r.held = format!("{}: Match {} sets it for every connection, which wins over the global value: change it there", m.place, m.criteria);
        return Ok(Some((named(&m.value), m.place.clone())));
    }
    if let Some(n) = for_some(ctx, i, &v) {
        r.note = n;
    }
    let (from, ours) = crate::security::sshd_set_in(ctx, i.key).unwrap_or_default();
    r.ours = ours;
    Ok(Some((v, from)))
}

/// A setting of one of systemd's services.
fn read_systemd(ctx: &Ctx, i: &Item, (name, section): (&str, &str), r: &mut Row) -> Set {
    let own_default = i.key != "HandleLidSwitchExternalPower";
    if let Some(d) = shown_default(ctx, name, i.key).filter(|_| own_default) {
        r.default = d;
    }
    let read = if adds_up(i) { checks::systemd_conf_list } else { systemd_conf_value };
    let set = read(ctx, &format!("systemd/{name}.conf"), section, i.key).filter(|(v, _)| !v.is_empty());
    let version = systemd_version(ctx);
    match (i.key, set) {
        // logind takes this one from the lid's until it is set, whatever its file shows as a comment
        ("HandleLidSwitchExternalPower", None) => r.note = "not set: it follows \"Lid closed\"".into(),
        ("RuntimeWatchdogSec", Some((v, f))) if !matches!(v.as_str(), "0" | "off") => {
            // before 246 a daemon-reload leaves it as it was
            if (1..246).contains(&version) && ctx.cmd(&["systemctl", "show", "-p", "RuntimeWatchdogUSec", "--value"]).out.trim() == "0" {
                r.note = format!("systemd {version} takes it over when it starts: in effect from the next start of the machine");
            } else if !["/dev/watchdog", "/dev/watchdog0"].iter().any(|d| ctx.exists(d)) {
                r.note = "there is no watchdog device here (/dev/watchdog0): nothing restarts the machine".into();
            }
            return Some((v, f));
        }
        // of a list it skips only the words it doesn't know
        ("DNS", Some((v, f))) if too_new(ctx, i, Some(&v)) => {
            let (known, lost): (Vec<&str>, Vec<&str>) = v.split_whitespace().partition(|w| bare(w));
            r.note = format!("systemd {version} here takes only bare addresses and ignores {}", lost.join(" "));
            return Some((if known.is_empty() { "not set".into() } else { known.join(" ") }, f));
        }
        (_, Some((v, f))) if too_new(ctx, i, Some(&spelled(i.takes, v.clone()))) => {
            r.note = format!("{f} says {v}, which systemd {version} doesn't know here and ignores");
            return Some((r.default.clone(), f));
        }
        (_, set) => return set,
    }
    None
}

/// A setting of pam_faillock or pam_pwquality. An option on the module's line wins over its settings file.
fn read_pam(ctx: &Ctx, i: &Item, r: &mut Row) -> Set {
    let faillock = i.place == Place::Faillock;
    let (typ, module) = if faillock { ("auth", "pam_faillock.so") } else { ("password", "pam_pwquality.so") };
    if let Some((v, at)) = pro::on_line(ctx, typ, module, i.key) {
        r.held = format!("set on {module}'s line ({at}), which wins over the settings file: change it there");
        return Some((v, at));
    }
    if !faillock {
        return pro::pwquality_set(ctx, i.key);
    }
    let conf = pro::on_line(ctx, typ, module, "conf").filter(|(f, _)| f != FAILLOCK_CONF);
    if let Some((f, at)) = &conf {
        r.held = format!("{module}'s line ({at}) names {f} as its settings file: change it there");
    }
    let file = conf.map_or(FAILLOCK_CONF.to_string(), |(f, _)| f);
    pro::conf_values(&ctx.file(&file).unwrap_or_default()).into_iter().find(|(k, _)| k == i.key).map(|(_, v)| (v, file))
}

/// Every setting that belongs to this family, as it is now.
pub fn read(ctx: &Ctx) -> Vec<Row> {
    let apt = if ctx.family == Family::Debian { ctx.cmd(&["apt-config", "dump"]).out } else { String::new() };
    let mut out: Vec<Row> = Vec::new();
    for (n, i) in ITEMS.iter().enumerate() {
        let family = match i.place {
            Place::Apt(_) => ctx.family == Family::Debian,
            Place::Dnf | Place::Crypto => ctx.family == Family::Rhel,
            _ => true,
        };
        if !family {
            continue;
        }
        let mut r = Row { item: n, id: id(i), value: None, from: String::new(), ours: false, default: i.default.to_string(), note: String::new(), held: String::new() };
        if let Some(why) = missing(ctx, i) {
            r.note = why.into();
            out.push(r);
            continue;
        }
        let set: Set = match i.place {
            Place::Sshd => match read_sshd(ctx, i, &mut r) {
                Ok(set) => set,
                Err(why) => {
                    r.note = crate::util::sanitize(&why);
                    out.push(r);
                    continue;
                }
            },
            Place::Systemd(name, section) => read_systemd(ctx, i, (name, section), &mut r),
            Place::LoginDefs if i.key == "UMASK" => {
                let u = pro::umask(ctx);
                // (the distribution's own, not somebody's change)
                if !u.note.is_empty() && u.from == "/etc/profile" {
                    r.default = u.value.clone();
                }
                if u.fixed { r.held = u.note } else { r.note = u.note }
                Some((u.value, u.from))
            }
            Place::LoginDefs => crate::security::login_defs_value(ctx, i.key).map(|v| (v, "/etc/login.defs".into())),
            Place::Faillock | Place::Pwquality => read_pam(ctx, i, &mut r),
            Place::Apt(prefix) => {
                let name = format!("{prefix}{}", i.key);
                let value = |k: &str| apt.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' ')).map(|v| v.trim().trim_end_matches(';').trim_matches('"').to_string()).filter(|v| !v.is_empty());
                r.held = checks::apt_steps(ctx, &[(&name, Some(""))]).err().unwrap_or_default();
                if prefix == "APT::Periodic::" && value("APT::Periodic::Enable").as_deref() == Some("0") {
                    r.note = "APT::Periodic::Enable is 0, which turns off every periodic job of apt: Security › Checks (automatic updates) turns them on".into();
                }
                value(&name).map(|v| (v, checks::apt_set_in(ctx, &name).unwrap_or_else(|| "apt's configuration".into())))
            }
            Place::Dnf => {
                let (new, timer) = (dnf5(ctx), if i.key == "apply_updates" && !dnf5(ctx) { dnf4_timer(ctx) } else { None });
                if new {
                    r.held = dnf5_steps(ctx, &[(i.key, Some(""))]).err().unwrap_or_default();
                }
                if let Some((t, _)) = timer {
                    r.held = format!("{t} is on, and it decides this whatever {DNF_CONF} says: turn it off and dnf-automatic.timer on, which goes by the file");
                } else if i.key == "apply_updates" {
                    let own = if new { "dnf5-automatic.timer" } else { "dnf-automatic.timer" };
                    if !crate::security::unit_states(ctx, &[own]).iter().any(|u| crate::security::is_enabled(&u.enabled)) {
                        r.note = format!("nothing goes by it now: {own} isn't on");
                    }
                }
                timer.map(|(t, does)| (does.to_string(), t.to_string())).or_else(|| dnf_value(ctx, i.key))
            }
            Place::Crypto => ctx.file("/etc/crypto-policies/state/current").map(|v| (v.trim().to_string(), "/etc/crypto-policies/config".into())),
        };
        let lid = || out.iter().find(|o| o.item().key == "HandleLidSwitch").and_then(|o| o.value.clone());
        match set {
            Some((v, f)) => (r.value, r.from) = (Some(spelled(i.takes, v)), f),
            None if i.key == "HandleLidSwitchExternalPower" => r.value = lid(),
            None => r.value = Some(if r.default.is_empty() { "not set".into() } else { r.default.clone() }),
        }
        r.default = spelled(i.takes, r.default);
        if i.place == Place::Crypto && let Some(v) = r.value.as_ref().filter(|v| fips(ctx, v)) {
            r.default = v.clone();
            r.held = "this machine is in FIPS mode, or its policy says so: any other policy makes it non-compliant and can break SSH logins to it. Leave FIPS mode first, the way it was set up (fips-mode-setup --disable on Red Hat 8 and 9)".into();
        }
        r.ours |= r.from.ends_with("-ctrlpanel.conf") || [checks::AUTO_UPGRADES_FILE, checks::AUTO_UPGRADES_LAST].contains(&r.from.as_str());
        if r.note.is_empty() {
            r.note = r.held.clone();
        }
        // (all of it can come out of a file)
        for s in [&mut r.from, &mut r.note, &mut r.held].into_iter().chain(&mut r.value) {
            *s = crate::util::sanitize(s);
        }
        out.push(r);
    }
    out
}

/// Whether the encryption policy is FIPS 140's, or the kernel runs in FIPS mode.
fn fips(ctx: &Ctx, policy: &str) -> bool {
    policy.starts_with("FIPS") || ctx.file("/proc/sys/crypto/fips_enabled").is_some_and(|v| v.trim() == "1")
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
        // nobody has typed a password by then, and a key takes its time on a slow line
        Takes::Number(..) if i.key == "LoginGraceTime" && matches!(v.parse(), Ok(1..=9u64)) => Err(format!("{}: nobody logs in within {v} s: 0 (no limit), or 10 and more", i.name)),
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

/// Whether a wrong value can lock everybody out: such a change has to be confirmed, or it is undone. Also
/// when it is taken back, as another file's value may count then.
fn risky(i: &Item) -> bool {
    matches!(i.place, Place::Crypto) || matches!(i.key, "PermitRootLogin" | "PasswordAuthentication" | "KbdInteractiveAuthentication" | "MaxAuthTries" | "LoginGraceTime" | "MaxSessions")
}

/// What a value does that keeps people out, for the preview.
fn keeps_out(i: &Item, v: &str) -> Option<&'static str> {
    let n = v.parse::<u64>().ok()?;
    match i.key {
        "MaxSessions" if n == 0 => Some("0 isn't \"no limit\": nobody gets a shell, a command or a file over SSH any more, and once the sessions of now are closed nobody can administer the machine that way"),
        "LoginGraceTime" if (1..30).contains(&n) => Some("whoever takes longer to log in is cut off: with a password typed by hand, a code from a phone, or a slow line"),
        "MaxAuthTries" if n < 3 => Some("each key a client offers counts as a try: somebody with several loaded is cut off before the right one, or before the password"),
        _ => None,
    }
}

/// Whether the syslog daemon here gets its messages through journald's forwarding, and from nowhere else: its
/// name.
fn needs_forwarding(ctx: &Ctx) -> Option<&'static str> {
    use crate::sys::logging;
    if ctx.exists("/etc/rsyslog.conf") {
        let c = logging::rsyslog(ctx);
        return (c.imuxsock && !c.imjournal).then_some("rsyslog");
    }
    let files = logging::syslog_ng(ctx).1;
    let reads_journal = |f: &String| ctx.file(f).is_some_and(|t| t.contains("systemd-journal(") || t.contains("system()"));
    (!files.is_empty() && !files.iter().any(reads_journal)).then_some("syslog-ng")
}

/// The safety timer's command that makes the SSH server read its old configuration again. The counter of quick
/// restarts is cleared first, that of a socket that starts it too: refused, the server would stay stopped. One
/// that doesn't run isn't started by `verb`, and keeps its failed mark.
fn read_again(unit: &str, verb: &str) -> String {
    format!("systemctl is-active --quiet {u} && systemctl reset-failed {u} $(systemctl show -p TriggeredBy --value {u}) 2>/dev/null; systemctl {verb} {u}", u = super::keep::word(unit))
}

/// The plan that sets a setting; `value` None goes back to the default.
pub fn plan(ctx: &Ctx, row: &Row, value: Option<&str>) -> Result<Plan, String> {
    let i = row.item();
    let Some(now) = &row.value else { return Err(format!("{}: {}", i.name, row.note)) };
    let new = value.map(|v| accept(i, v)).transpose()?;
    if !row.held.is_empty() {
        return Err(format!("{}: {}", i.name, row.held));
    }
    if let Some(v) = new.as_deref().filter(|v| too_new(ctx, i, Some(v))) {
        return Err(format!("{}: systemd {} here doesn't know {v} yet, and would ignore it", i.name, systemd_version(ctx)));
    }
    if new.is_none() && !row.ours && !matches!(i.place, Place::LoginDefs | Place::Faillock | Place::Pwquality | Place::Crypto) {
        return Err(if row.from.is_empty() { format!("{} is at its default already", i.name) } else { format!("{} is set by {}, which isn't the panel's: choose a value here (it wins over that file), or edit the file", i.name, row.from) });
    }
    // (one that follows another setting can be given the value that one has)
    let follows = i.key == "HandleLidSwitchExternalPower" && row.from.is_empty();
    if new.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(now)) && !follows {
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
            p.notes.extend(new.as_deref().and_then(|v| for_some(ctx, i, v)));
        }
        Place::Systemd(name, section) => {
            // taken back from the file it is in; set where it wins
            let path = if new.is_none() { row.from.clone() } else { checks::own_dropin(ctx, name, section, i.key)? };
            // a list starts with an empty line: without it the servers of other files stay, before these
            let sets: Vec<(&str, &str)> = adds_up(i).then_some("").into_iter().chain(new.as_deref()).map(|v| (i.key, v)).collect();
            let mut text = checks::systemd_dropin(ctx, &path, section, &sets);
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
            if i.key == "RuntimeWatchdogSec" && (1..246).contains(&systemd_version(ctx)) {
                p.notes.push(format!("systemd {} takes it over when it starts, not from a daemon-reload: in effect from the next start of the machine", systemd_version(ctx)));
            }
            if i.key == "ForwardToSyslog" && new.as_deref() == Some("no") && let Some(d) = needs_forwarding(ctx) {
                p.notes.push(format!("{d} here gets every message this way and no other: /var/log/syslog, /var/log/auth.log and what {d} forwards to other machines get nothing more, and what reads them, such as fail2ban, sees nothing"));
            }
            if i.key == "Storage" && name == "journald" && matches!(new.as_deref(), Some("volatile" | "none")) {
                p.notes.push("what is on disk now stays in /var/log/journal, but isn't added to: `journalctl --vacuum-time=1s` deletes it".into());
            }
        }
        Place::LoginDefs => {
            let made = match &new {
                Some(v) => crate::security::fix_login_defs(ctx, i.key, v)?,
                None => crate::security::login_defs_plan(ctx, i.key, i.default)?,
            };
            (p.steps, p.notes) = (made.steps, made.notes);
            // what the panel gave the shells goes as well: theirs is /etc/profile's again
            if i.key == "UMASK" && new.is_none() && ctx.exists(pro::UMASK_SHELLS) {
                write(&mut p, pro::UMASK_SHELLS, None);
            }
        }
        Place::Faillock | Place::Pwquality => {
            let path = if i.place == Place::Faillock { FAILLOCK_CONF } else { PWQUALITY_CONF };
            let text = ctx.file(path).unwrap_or_default();
            write(&mut p, path, Some(pro::set_conf_keys(&text, &[(i.key, new.as_deref().unwrap_or(i.default))], " = ")));
            p.notes.push(if i.place == Place::Faillock { "applies to the next login".into() } else { "applies to the next password that is set; root can still set any".to_string() });
        }
        Place::Apt(prefix) => {
            p.steps.extend(checks::apt_steps(ctx, &[(&format!("{prefix}{}", i.key), new.as_deref())])?);
            if i.key == "Automatic-Reboot" && new.as_deref() == Some("true") {
                p.notes.push("the machine restarts without asking when an update needs it, also with people logged in (Automatic-Reboot-WithUsers)".into());
            }
        }
        Place::Dnf => {
            if dnf5(ctx) {
                if !ctx.exists("/etc/dnf/automatic.conf.d") {
                    p.steps.push(Step::Mkdir { path: "/etc/dnf/automatic.conf.d".into(), mode: 0o755 });
                }
                p.steps.extend(dnf5_steps(ctx, &[(i.key, new.as_deref())])?);
            } else {
                write(&mut p, DNF_CONF, Some(ini_set(&ctx.file(DNF_CONF).unwrap_or_default(), "commands", i.key, new.as_deref())));
            }
            // a timer that isn't on
            p.notes.extend((!row.note.is_empty()).then(|| row.note.clone()));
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
            let unit = crate::security::ssh_unit(ctx);
            let verb = crate::security::ssh_apply_verb(ctx, &unit);
            super::keep::files(&mut p, i.key, &[touched], &[read_again(&unit, verb)], &title, systemd);
        }
        p.notes.extend(new.as_deref().and_then(|v| keeps_out(i, v)).map(str::to_string));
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

    const SSHD: &str = "PermitRootLogin yes\nPasswordAuthentication yes\nLogLevel INFO\nMaxSessions 10\nLoginGraceTime 120\nMaxAuthTries 6\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nAuthorizedKeysFile .ssh/authorized_keys\nUsePAM no\nStrictModes no\n";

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
        assert!(plan(&c, &row(&c, "sshd.LogLevel"), Some("VERBOSE")).unwrap().keep.is_none(), "this one can't lock anybody out");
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

    fn set(c: &Ctx, id: &str, v: &str) -> Result<Plan, String> {
        plan(c, &row(c, id), Some(v))
    }

    const SSHD_CONFIG: (&str, &str) = ("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n");

    /// MaxSessions 0 reads like "no limit" and gives nobody a shell; with a grace time of a second nobody gets
    /// in. Nothing undid either, and the preview said nothing.
    #[test]
    fn what_can_lock_everybody_out_of_ssh_has_to_be_confirmed() {
        let c = system("lockout", Family::Debian, &[SSHD_CONFIG], &[("sshd -T", SSHD)]);
        for (id, v, says) in [("sshd.MaxSessions", "0", "nobody gets a shell"), ("sshd.LoginGraceTime", "10", "is cut off"), ("sshd.MaxAuthTries", "1", "counts as a try"), ("sshd.MaxAuthTries", "4", "")] {
            let p = set(&c, id, v).unwrap();
            assert!(p.keep.as_ref().is_some_and(|k| k.secs == 180), "{id} {v}");
            assert_eq!(p.notes.iter().any(|n| !says.is_empty() && n.contains(says)), !says.is_empty(), "{id} {v}: {:?}", p.notes);
        }
        for v in ["1", "9"] {
            assert!(set(&c, "sshd.LoginGraceTime", v).unwrap_err().contains("nobody logs in within"));
        }
        assert!(set(&c, "sshd.LoginGraceTime", "0").is_ok());
        // the timer that undoes it: a server that had failed before stays among the failed units
        assert!(read_again("ssh.service", "try-restart").starts_with("systemctl is-active --quiet ssh.service && systemctl reset-failed ssh.service "));
        // taken back, another file's value applies, and that isn't known to be harmless
        c.root.write_atomic(crate::security::SSHD_DROPIN, b"MaxSessions 7\n", 0o600, None).unwrap();
        assert!(plan(&c, &row(&c, "sshd.MaxSessions"), None).unwrap().keep.is_some());
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    /// The options the SSH server's unit gives it win over every file, and a Match block over the global
    /// section: a value was shown, written and reported as applied that sshd didn't use.
    #[test]
    fn what_wins_over_the_ssh_server_s_files_is_shown_and_not_written_past() {
        const UNIT: &str = "[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n";
        let (cat, show) = (("systemctl cat -- ssh.service", UNIT), ("systemctl show -p LoadState --value ssh.service", "loaded"));
        let effective = format!("sshd -T {}", "-o LogLevel=DEBUG");
        let c = system("sshd-o", Family::Debian, &[SSHD_CONFIG, ("/etc/default/ssh", "SSHD_OPTS=\"-o LogLevel=DEBUG\"\n")], &[cat, show, ("sshd -T", SSHD), (&effective, "loglevel DEBUG\nmaxsessions 10\n")]);
        let r = row(&c, "sshd.LogLevel");
        assert_eq!((r.value.as_deref(), r.from.as_str()), (Some("DEBUG"), "ssh.service (its command line)"));
        assert!(r.note.contains("wins over every file") && plan(&c, &r, Some("INFO")).unwrap_err().contains("systemctl cat ssh.service"));
        // another keyword is asked for with those options, as the unit starts it
        let p = set(&c, "sshd.MaxSessions", "5").unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::Verify { argv, .. } if argv.join(" ") == effective)), "{:?}", p.steps);
        let _ = std::fs::remove_dir_all(&c.root.0);
        // started with a configuration of its own
        let c = system("sshd-f", Family::Debian, &[SSHD_CONFIG, ("/etc/default/ssh", "SSHD_OPTS=\"-f /etc/ssh/other\"\n")], &[cat, show, ("sshd -T", SSHD), ("sshd -T -f /etc/ssh/other", SSHD)]);
        assert!(set(&c, "sshd.LogLevel", "VERBOSE").unwrap_err().contains("starts it with /etc/ssh/other"));
        let _ = std::fs::remove_dir_all(&c.root.0);
        let block = |criteria: &str| {
            let conf = format!("{}LogLevel INFO\nMatch {criteria}\n  LogLevel \u{1b}[31mDEBUG\n", SSHD_CONFIG.1);
            system("sshd-match", Family::Debian, &[("/etc/ssh/sshd_config", &conf)], &[("sshd -T", SSHD)])
        };
        let c = block("Address 10.0.0.0/8");
        let r = row(&c, "sshd.LogLevel");
        assert!(r.value.as_deref() == Some("INFO") && r.note.starts_with("not for every connection: /etc/ssh/sshd_config:4: Match Address 10.0.0.0/8 sets it to ") && !r.note.contains('\u{1b}'), "{r:?}");
        assert!(plan(&c, &r, Some("VERBOSE")).unwrap().notes.iter().any(|n| n.contains("Match Address 10.0.0.0/8")));
        let c = block("all");
        assert!(set(&c, "sshd.LogLevel", "VERBOSE").unwrap_err().contains("for every connection"));
        let _ = std::fs::remove_dir_all(&c.root.0);
        // RHEL 8 has no drop-ins: the file named is the one that is there
        let c = system("sshd-block", Family::Rhel, &[("/etc/ssh/sshd_config", "# BEGIN ctrlpanel-hardening (x)\nLogLevel INFO\n# END ctrlpanel-hardening\nPort 22\n")], &[("sshd -T", SSHD)]);
        let r = row(&c, "sshd.LogLevel");
        assert_eq!((r.from.as_str(), r.ours), ("/etc/ssh/sshd_config", true));
        assert!(plan(&c, &r, None).is_ok() && !row(&c, "sshd.MaxSessions").ours);
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    /// apt reads its files in the order of their names, and apt.conf last. A value went into a file that another
    /// one won over, and the panel said "applied".
    #[test]
    fn an_apt_setting_goes_where_it_counts_and_is_read_back() {
        const UU: &str = "Unattended-Upgrade::Automatic-Reboot";
        let start = |tag: &str, files: &[(&str, &str)], dump: &str| {
            let list = "dpkg-query -W -f ${db:Status-Abbrev}\t${binary:Package}\t${Version}\n";
            system(tag, Family::Debian, files, &[(list, "ii \tunattended-upgrades\t2.9\n"), ("apt-config dump", dump)])
        };
        let on = format!("{UU} \"true\";\n");
        let c = start("apt-local", &[("/etc/apt/apt.conf.d/50unattended-upgrades", "Unattended-Upgrade::Automatic-Reboot-Time \"02:00\";\n"), ("/etc/apt/apt.conf.d/52unattended-upgrades-local", &on), ("/etc/apt/apt.conf.d/99x.dpkg-old", &on)], &on);
        let r = row(&c, "apt.Automatic-Reboot");
        assert_eq!((r.value.as_deref(), r.from.as_str(), r.ours), (Some("true"), "/etc/apt/apt.conf.d/52unattended-upgrades-local", false));
        let p = plan(&c, &r, Some("false")).unwrap();
        assert!(text(&p).starts_with("/etc/apt/apt.conf.d/zz-ctrlpanel\n") && text(&p).contains(&format!("{UU} \"false\";\n")), "{}", text(&p));
        assert!(matches!(p.steps.last(), Some(Step::Verify { argv, expect }) if argv.join(" ") == format!("apt-config dump {UU}") && *expect == format!("{UU} \"false\";")), "{:?}", p.steps);
        // no other file sets it: the usual place, and a value of the panel's own that would stay behind goes
        assert!(text(&set(&c, "apt.Remove-Unused-Dependencies", "true").unwrap()).starts_with("/etc/apt/apt.conf.d/52ctrlpanel-auto-upgrades\n"));
        c.root.write_atomic(checks::AUTO_UPGRADES_FILE, format!("// x\n{on}").as_bytes(), 0o644, None).unwrap();
        assert!(set(&c, "apt.Automatic-Reboot", "false").unwrap().steps.iter().any(|s| matches!(s, Step::Remove { path } if path == checks::AUTO_UPGRADES_FILE)));
        // apt.conf comes after all of them, written in braces or not
        for conf in [on.clone(), "Unattended-Upgrade {\n  Automatic-Reboot \"true\";\n};\n".into(), "Unattended-Upgrade { Automatic-Reboot \"true\"; };\n".into()] {
            c.root.write_atomic("/etc/apt/apt.conf", conf.as_bytes(), 0o644, None).unwrap();
            let r = row(&c, "apt.Automatic-Reboot");
            assert_eq!(r.from, "/etc/apt/apt.conf");
            assert!(plan(&c, &r, Some("false")).unwrap_err().contains("/etc/apt/apt.conf sets") && plan(&c, &r, None).is_err());
        }
        let _ = std::fs::remove_dir_all(&c.root.0);
        // another key that starts like it, in the panel's file, isn't it
        let c = start("apt-names", &[(checks::AUTO_UPGRADES_FILE, "Unattended-Upgrade::Automatic-Reboot-Time \"03:00\";\n"), ("/etc/apt/apt.conf.d/50unattended-upgrades", &on), ("/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"1\";\n")], &format!("{on}APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Enable \"0\";\n"));
        let r = row(&c, "apt.Automatic-Reboot");
        assert_eq!((r.from.as_str(), r.ours), ("/etc/apt/apt.conf.d/50unattended-upgrades", false));
        assert!(plan(&c, &r, None).unwrap_err().contains("50unattended-upgrades"));
        let r = row(&c, "apt.Unattended-Upgrade");
        assert!(r.from == "/etc/apt/apt.conf.d/20auto-upgrades" && r.note.contains("Enable is 0"), "{r:?}");
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    /// The servers of resolved.conf and timesyncd.conf add up across the files: a drop-in with new ones kept the
    /// old ones, first, and the panel showed only its own.
    #[test]
    fn a_list_of_servers_replaces_the_others_and_is_shown_whole() {
        let c = system("dns", Family::Debian, &[("/usr/lib/systemd/systemd-resolved", ""), ("/etc/systemd/resolved.conf", "[Resolve]\nDNS=192.168.1.1\n"), ("/etc/systemd/resolved.conf.d/10-vpn.conf", "[Resolve]\nDNS=10.0.0.1 10.0.0.2\n")], &[]);
        let r = row(&c, "resolved.DNS");
        assert_eq!((r.value.as_deref(), r.from.as_str()), (Some("192.168.1.1 10.0.0.1 10.0.0.2"), "/etc/systemd/resolved.conf.d/10-vpn.conf"));
        const F: &str = "/etc/systemd/resolved.conf.d/60-ctrlpanel.conf";
        let write = |p: Plan| c.root.write_atomic(F, text(&p).split_once('\n').unwrap().1.as_bytes(), 0o644, None).unwrap();
        write(plan(&c, &r, Some("9.9.9.9")).unwrap());
        assert!(c.root.read_string(F).unwrap().ends_with("[Resolve]\nDNS=\nDNS=9.9.9.9\n"));
        // another setting in the same file keeps the pair, and new servers replace it
        write(set(&c, "resolved.LLMNR", "no").unwrap());
        write(set(&c, "resolved.DNS", "1.1.1.1 1.0.0.1").unwrap());
        assert!(c.root.read_string(F).unwrap().ends_with("[Resolve]\nDNS=\nDNS=1.1.1.1 1.0.0.1\nLLMNR=no\n"), "{:?}", c.root.read_string(F));
        let r = row(&c, "resolved.DNS");
        assert_eq!((r.value.as_deref(), r.ours), (Some("1.1.1.1 1.0.0.1"), true));
        assert!(text(&plan(&c, &r, None).unwrap()).ends_with("[Resolve]\nLLMNR=no\n"));
        // a file that comes after every one of the panel's can't be won over
        c.root.write_atomic("/etc/systemd/resolved.conf.d/zzz.conf", b"[Resolve]\nLLMNR=yes\n", 0o644, None).unwrap();
        assert!(set(&c, "resolved.LLMNR", "resolve").unwrap_err().contains("zzz.conf sets LLMNR"));
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    /// An option on the module's line in PAM wins over its settings file, on whichever line and in whichever
    /// stack it stands: the panel showed the file's value and wrote there.
    #[test]
    fn an_option_on_a_pam_line_wins_over_the_settings_file() {
        let auth = "# pam_faillock.so deny=1\nauth required pam_env.so\nauth required pam_faillock.so preauth silent\nauth [default=die] pam_faillock.so authfail deny=10\n";
        let c = system("pam-line", Family::Rhel, &[("/etc/pam.d/system-auth", "auth required pam_faillock.so preauth\npassword requisite pam_pwquality.so retry=3\n"), ("/etc/pam.d/password-auth", &format!("{auth}password requisite pam_pwquality.so minlen=8\n")), (FAILLOCK_CONF, "deny = 5\nunlock_time = 900\n"), (PWQUALITY_CONF, "minlen = 14\ndifok = 2\n")], &[]);
        for (id, v, at) in [("faillock.deny", "10", "/etc/pam.d/password-auth:4"), ("pwquality.minlen", "8", "/etc/pam.d/password-auth:5")] {
            let r = row(&c, id);
            assert_eq!((r.value.as_deref(), r.from.as_str(), r.ours), (Some(v), at, false));
            let e = plan(&c, &r, Some("20")).unwrap_err();
            assert!(e.contains(at) && e.contains("change it there"), "{e}");
        }
        assert_eq!(row(&c, "faillock.unlock_time").value.as_deref(), Some("900"));
        assert!(set(&c, "faillock.unlock_time", "600").is_ok() && set(&c, "pwquality.difok", "4").is_ok());
        c.root.write_atomic("/etc/pam.d/system-auth", b"auth required pam_faillock.so preauth conf=/etc/lock.conf\n", 0o644, None).unwrap();
        c.root.write_atomic("/etc/lock.conf", b"unlock_time = 60\n", 0o644, None).unwrap();
        let r = row(&c, "faillock.unlock_time");
        assert!(r.value.as_deref() == Some("60") && plan(&c, &r, Some("600")).unwrap_err().contains("/etc/lock.conf"), "{r:?}");
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    /// RHEL 8 has systemd 239 and a dnf-automatic that can't restart the machine: what they don't know they
    /// ignore, and the panel showed it as in effect.
    #[test]
    fn what_this_version_does_not_have_is_said_and_refused() {
        const MAIN: &str = "/usr/lib/python3.6/site-packages/dnf/automatic/main.py";
        let files: &[(&str, &str)] = &[
            ("/usr/lib/systemd/systemd", ""), ("/usr/lib/systemd/systemd-sleep", ""), ("/usr/lib/systemd/systemd-resolved", ""), ("/dev/watchdog0", ""),
            ("/etc/systemd/resolved.conf", "[Resolve]\nDNSOverTLS=yes\n"), (DNF_CONF, "[commands]\nreboot = when-needed\n"), (MAIN, "self.add_option('apply_updates', x)\n"),
        ];
        let at = |tag: &str, version: &str| system(tag, Family::Rhel, files, &[("systemctl --version", version), ("systemctl show -p RuntimeWatchdogUSec --value", "0\n")]);
        let c = at("el8", "systemd 239 (239-82.el8_10.8)\n");
        for id in ["sleep.AllowSuspend", "sleep.AllowHibernation", "dnf.reboot"] {
            let r = row(&c, id);
            assert!(r.value.is_none() && r.note.contains("doesn't have it") && plan(&c, &r, Some("no")).is_err(), "{r:?}");
        }
        let r = row(&c, "resolved.DNSOverTLS");
        assert!(r.value.as_deref() == Some("no") && r.note.contains("ignores"), "{r:?}");
        assert!(plan(&c, &r, Some("yes")).unwrap_err().contains("systemd 239") && plan(&c, &r, Some("opportunistic")).is_ok());
        // a server with a name, a port or an interface was written after an empty DNS=, and no server was left
        for v in ["9.9.9.9#dns.quad9.net", "192.0.2.1 9.9.9.9:53", "fe80::1%eth0", "[fe80::1]:53"] {
            assert!(set(&c, "resolved.DNS", v).unwrap_err().contains("systemd 239"), "{v}");
        }
        assert!(set(&c, "resolved.DNS", "9.9.9.9 2620:fe::fe").is_ok());
        for (conf, value) in [("DNS=9.9.9.9#dns.quad9.net 192.0.2.1", "192.0.2.1"), ("DNS=9.9.9.9#dns.quad9.net", "not set")] {
            c.root.write_atomic("/etc/systemd/resolved.conf", format!("[Resolve]\n{conf}\n").as_bytes(), 0o644, None).unwrap();
            let r = row(&c, "resolved.DNS");
            assert!(r.value.as_deref() == Some(value) && r.note.ends_with("ignores 9.9.9.9#dns.quad9.net") && r.from.ends_with("resolved.conf"), "{r:?}");
        }
        // daemon-reload doesn't take this one over there
        assert!(set(&c, "system.RuntimeWatchdogSec", "30s").unwrap().notes.iter().any(|n| n.contains("next start of the machine")));
        c.root.write_atomic("/etc/systemd/system.conf", b"[Manager]\nRuntimeWatchdogSec=30s\n", 0o644, None).unwrap();
        let c = Ctx::fake(c.root.clone(), Family::Rhel, &[("systemctl --version", 0, "systemd 239\n"), ("systemctl show -p RuntimeWatchdogUSec --value", 0, "0\n")]);
        assert!(row(&c, "system.RuntimeWatchdogSec").note.contains("next start of the machine"));
        c.root.write_atomic(MAIN, b"self.add_option('reboot', x)\n", 0o644, None).unwrap();
        assert_eq!(row(&c, "dnf.reboot").value.as_deref(), Some("when-needed"));
        let c = at("el9", "systemd 252 (252-46.el9)\n");
        assert!(row(&c, "sleep.AllowSuspend").value.is_some() && row(&c, "resolved.DNSOverTLS").value.as_deref() == Some("yes"));
        assert!(set(&c, "resolved.DNS", "9.9.9.9#dns.quad9.net").is_ok());
        assert!(!set(&c, "system.RuntimeWatchdogSec", "30s").unwrap().notes.iter().any(|n| n.contains("next start")));
        let _ = std::fs::remove_dir_all(&at("el8", "").root.0);
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    /// dnf-automatic-install.timer installs whatever the file says, and it is the one the panel's own fix turns
    /// on: "Install updates by itself: no" was shown while every update was installed.
    #[test]
    fn the_timer_decides_about_dnf_s_updates() {
        const SHOW: &str = "systemctl show --property=Id,LoadState,UnitFileState,ActiveState";
        let unit = |n: &str, on: bool| format!("Id={n}\nLoadState=loaded\nUnitFileState={}\nActiveState=active\n", if on { "enabled" } else { "disabled" });
        let with = |tag: &str, on: [bool; 4]| {
            let [i, d, n, a] = ["dnf-automatic-install.timer", "dnf-automatic-download.timer", "dnf-automatic-notifyonly.timer", "dnf-automatic.timer"];
            let three = [unit(i, on[0]), unit(d, on[1]), unit(n, on[2])].join("\n");
            system(tag, Family::Rhel, &[(DNF_CONF, "[commands]\napply_updates = no\n")], &[(&format!("{SHOW} {i} {d} {n}"), &three), (&format!("{SHOW} {a}"), &unit(a, on[3]))])
        };
        let c = with("timer-install", [true, false, true, false]);
        let r = row(&c, "dnf.apply_updates");
        assert_eq!((r.value.as_deref(), r.from.as_str()), (Some("yes"), "dnf-automatic-install.timer"));
        assert!(plan(&c, &r, Some("no")).unwrap_err().contains("turn it off"));
        assert_eq!(row(&with("timer-notify", [false, false, true, true]), "dnf.apply_updates").value.as_deref(), Some("no"));
        let c = with("timer-file", [false, false, false, true]);
        let r = row(&c, "dnf.apply_updates");
        assert!(r.from == DNF_CONF && r.note.is_empty() && plan(&c, &r, Some("yes")).is_ok(), "{r:?}");
        let c = with("timer-none", [false; 4]);
        assert!(set(&c, "dnf.apply_updates", "yes").unwrap().notes.iter().any(|n| n.contains("dnf-automatic.timer isn't on")));
        for t in ["timer-install", "timer-notify", "timer-file", "timer-none"] {
            let _ = std::fs::remove_dir_all(&with(t, [false; 4]).root.0);
        }
    }

    /// Of the panel's drop-ins for dnf 5 the last one counts where somebody's file comes after the first.
    #[test]
    fn a_later_file_of_dnf_5_s_is_won_over() {
        const DIR: &str = "/etc/dnf/automatic.conf.d";
        let c = system("dnf5", Family::Rhel, &[("/usr/share/dnf5/dnf5-plugins/automatic.conf", ""), (&format!("{DIR}/90-site.conf"), "[commands]\nreboot = when-changed\n")], &[("dnf5 --version", "")]);
        assert!(text(&set(&c, "dnf.reboot", "never").unwrap()).starts_with(&format!("{DIR}/zz-ctrlpanel.conf\n")));
        assert!(text(&set(&c, "dnf.upgrade_type", "security").unwrap()).ends_with("/50-ctrlpanel.conf\n# Managed by ctrlpanel (automatic updates and system settings).\n[commands]\nupgrade_type = security\n"));
        c.root.write_atomic(&format!("{DIR}/zzz.conf"), b"[commands]\nreboot = when-needed\n", 0o644, None).unwrap();
        assert!(set(&c, "dnf.reboot", "never").unwrap_err().contains("zzz.conf"));
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    /// The lid on mains follows the lid until it is set, whatever logind.conf shows as a comment: `suspend` was
    /// shown where the lid was ignored, and couldn't be set, being "the default".
    #[test]
    fn the_lid_on_mains_follows_the_lid() {
        let files: &[(&str, &str)] = &[("/usr/lib/systemd/systemd-logind", ""), ("/usr/lib/systemd/logind.conf", "[Login]\n#HandleLidSwitch=suspend\n#HandleLidSwitchExternalPower=suspend\n"), ("/etc/systemd/logind.conf", "[Login]\nHandleLidSwitch=ignore\n")];
        let c = system("lid", Family::Debian, files, &[]);
        let r = row(&c, "logind.HandleLidSwitchExternalPower");
        assert_eq!((r.value.as_deref(), r.default.as_str(), r.changed()), (Some("ignore"), "as for the lid", false));
        assert!(plan(&c, &r, Some("suspend")).is_ok() && plan(&c, &r, Some("ignore")).is_ok() && plan(&c, &r, None).is_err());
        let _ = std::fs::remove_dir_all(&c.root.0);
    }

    /// On Debian and Ubuntu rsyslog gets every message through this forwarding: off, /var/log/syslog and what
    /// reads it go silent. Red Hat's rsyslog reads the journal.
    #[test]
    fn turning_off_the_forwarding_rsyslog_lives_on_is_said() {
        let with = |module: &str| system("rsyslog", Family::Debian, &[("/usr/lib/systemd/systemd-journald", ""), ("/usr/lib/systemd/journald.conf.d/syslog.conf", "[Journal]\nForwardToSyslog=yes\n"), ("/etc/rsyslog.conf", module)], &[]);
        for (conf, silent) in [("module(load=\"imuxsock\") # provides support for local system logging\n", true), ("module(load=\"imuxsock\" SysSock.Use=\"off\")\nmodule(load=\"imjournal\")\n", false)] {
            let c = with(conf);
            let p = set(&c, "journald.ForwardToSyslog", "no").unwrap();
            assert_eq!(p.notes.iter().any(|n| n.starts_with("rsyslog here gets every message this way")), silent, "{:?}", p.notes);
            assert!(text(&p).starts_with("/etc/systemd/journald.conf.d/zz-ctrlpanel.conf"));
            // taken back, the distribution's yes counts again
            c.root.write_atomic("/etc/systemd/journald.conf.d/zz-ctrlpanel.conf", b"[Journal]\nForwardToSyslog=no\n", 0o644, None).unwrap();
            assert!(plan(&c, &row(&c, "journald.ForwardToSyslog"), None).unwrap().notes.is_empty());
        }
        let _ = std::fs::remove_dir_all(&with("").root.0);
    }

    /// FIPS mode was left without a word, by "Remove the panel's value" too.
    #[test]
    fn a_machine_in_fips_mode_keeps_its_policy() {
        for (i, (policy, kernel, held)) in [("FIPS", "1", true), ("FIPS:OSPP", "0", true), ("DEFAULT", "1", true), ("DEFAULT", "0", false)].into_iter().enumerate() {
            let c = system(&format!("fips-{i}"), Family::Rhel, &[("/etc/crypto-policies/state/current", policy), ("/proc/sys/crypto/fips_enabled", kernel)], &[("update-crypto-policies --show", policy)]);
            let r = row(&c, "crypto.policy");
            assert_eq!((r.value.as_deref(), r.changed()), (Some(policy), false));
            for v in [Some("LEGACY"), None] {
                match plan(&c, &r, v) {
                    Err(e) => assert!(held && e.contains("FIPS mode") || v.is_none(), "{policy} {kernel}: {e}"),
                    Ok(p) => assert!(!held && p.keep.is_some(), "{policy} {kernel}"),
                }
            }
            let _ = std::fs::remove_dir_all(&c.root.0);
        }
    }

    /// UMASK of /etc/login.defs reaches a login through pam_umask, which Debian 12's sessions don't have, and
    /// RHEL 8's /etc/profile sets another one after it. The value goes where people get it from.
    #[test]
    fn the_umask_is_set_where_people_get_it() {
        let defs = ("/etc/login.defs", "UMASK\t\t022\n");
        let paths = |p: &Plan| p.steps.iter().map(|s| match s { Step::Write { path, .. } | Step::Remove { path } => path.clone(), s => s.describe() }).collect::<Vec<_>>();
        // Debian 13, Ubuntu, EL 9: the session applies it
        let c = system("umask-pam", Family::Debian, &[defs, ("/etc/pam.d/common-session", "session optional\tpam_umask.so\n")], &[]);
        let r = row(&c, "login.UMASK");
        assert_eq!((r.from.as_str(), r.value.as_deref()), ("/etc/login.defs", Some("022")));
        let p = plan(&c, &r, Some("027")).unwrap();
        assert_eq!(paths(&p), ["/etc/login.defs"]);
        assert!(r.note.contains("may get 002") && p.notes.iter().any(|n| n.contains("may get 007")), "{} {:?}", r.note, p.notes);
        // Debian 12: nothing does
        let c = system("umask-pam", Family::Debian, &[("/etc/login.defs", "UMASK 027\n"), ("/etc/pam.d/common-session", "session required pam_unix.so\n")], &[("pam-auth-update", "")]);
        let r = row(&c, "login.UMASK");
        assert!(r.value.as_deref() == Some("022") && r.note.contains("only useradd reads it"), "{r:?}");
        let p = plan(&c, &r, Some("027")).unwrap();
        assert_eq!(paths(&p), ["/etc/login.defs", "/usr/share/pam-configs/ctrlpanel-umask", "pam-auth-update --enable ctrlpanel-umask", "grep -q pam_umask.so /etc/pam.d/common-session"]);
        // Debian 11's has no --disable, skips it and says that all is well
        assert!(p.steps.iter().any(|s| matches!(s, Step::Run { undo: Some(u), .. } if u.join(" ").contains("--package --remove") && u.last().is_some_and(|p| p == "ctrlpanel-umask"))), "{:?}", p.steps);
        // no tool for it: refused, with what to do
        let c = system("umask-pam", Family::Arch, &[defs, ("/etc/pam.d/system-login", "session required pam_unix.so\n")], &[]);
        assert!(set(&c, "login.UMASK", "027").unwrap_err().contains("isn't in /etc/pam.d/system-login"));
        // set on the module's own line
        let c = system("umask-pam", Family::Rhel, &[defs, ("/etc/pam.d/postlogin", "session optional pam_umask.so umask=077\n")], &[]);
        assert!(row(&c, "login.UMASK").value.as_deref() == Some("077") && set(&c, "login.UMASK", "027").unwrap_err().contains("change it there"));
        // RHEL 8: the shell's start-up files have the last word, and EL 9's only where there is none yet
        const PROFILE: &str = "# /etc/profile.d/ is for changes\nif [ $UID -gt 199 ]; then\n    umask 002\nelse\n    umask 022\nfi\nfor i in /etc/profile.d/*.sh /etc/profile.d/sh.local ; do\n    . \"$i\"\ndone\n";
        let c = system("umask-pam", Family::Rhel, &[defs, ("/etc/pam.d/postlogin", "session optional pam_umask.so silent\n"), ("/etc/profile", PROFILE)], &[]);
        let r = row(&c, "login.UMASK");
        assert!(r.value.as_deref() == Some("002 or 022") && r.from == "/etc/profile" && !r.changed(), "{r:?}");
        let p = plan(&c, &r, Some("027")).unwrap();
        assert_eq!(paths(&p), ["/etc/login.defs", pro::UMASK_SHELLS]);
        assert!(text(&p).ends_with("\numask 027\n"));
        c.root.write_atomic(pro::UMASK_SHELLS, b"umask 027\n", 0o644, None).unwrap();
        let r = row(&c, "login.UMASK");
        assert_eq!((r.value.as_deref(), r.from.as_str()), (Some("027"), pro::UMASK_SHELLS));
        assert_eq!(paths(&plan(&c, &r, None).unwrap()), ["/etc/login.defs", pro::UMASK_SHELLS], "taken back, the file goes");
        // read after the panel's file, or by a profile that doesn't read it at all: people get that one
        let bashrc = "for i in /etc/profile.d/*.sh; do . \"$i\"; done\numask 022\n";
        for (file, text, at) in [
            ("/etc/profile", format!("{PROFILE}umask 022\n"), "/etc/profile:10"),
            ("/etc/profile.d/zz-site.sh", "# ours\numask 022 # yes\n".into(), "/etc/profile.d/zz-site.sh:2"),
            ("/etc/profile.d/sh.local", "umask 022\n".into(), "/etc/profile.d/sh.local:1"),
            ("/etc/bashrc", bashrc.into(), "/etc/bashrc:2"),
            ("/etc/profile", "umask 022\n".into(), "/etc/profile:1"),
        ] {
            let was = c.root.read_string(file);
            c.root.write_atomic(file, text.as_bytes(), 0o644, None).unwrap();
            let r = row(&c, "login.UMASK");
            assert_eq!((r.value.as_deref(), r.from.as_str()), (Some("022"), at));
            assert!(plan(&c, &r, Some("077")).unwrap_err().contains(&format!("{at} sets a umask of its own")), "{at}");
            match was {
                Some(t) => c.root.write_atomic(file, t.as_bytes(), 0o644, None).unwrap(),
                None => c.root.remove(file).unwrap(),
            }
        }
        // one that is read before it is won over
        c.root.write_atomic("/etc/profile.d/50-site.sh", b"umask 022\n", 0o644, None).unwrap();
        assert_eq!(row(&c, "login.UMASK").from, pro::UMASK_SHELLS);
        // root's own at the end, one in a function, and one in parentheses: people still get theirs, and it can be set
        let root = format!("{PROFILE}if [ \"$(id -u)\" = 0 ]; then\n    umask 077\nfi\n");
        for (file, text, value, at) in [
            ("/etc/profile", root.as_str(), "027 or 077", "/etc/profile:11"),
            ("/etc/profile.d/zz-site.sh", "f() { umask 022; }\n", "022 or 027", "/etc/profile.d/zz-site.sh:1"),
            ("/etc/profile.d/zz-site.sh", "(umask 077; mkdir -p ~/.x)\n", "027", pro::UMASK_SHELLS),
        ] {
            let was = c.root.read_string(file);
            c.root.write_atomic(file, text.as_bytes(), 0o644, None).unwrap();
            let r = row(&c, "login.UMASK");
            assert_eq!((r.value.as_deref(), r.from.as_str(), r.held.as_str()), (Some(value), at, ""));
            assert_eq!(r.note.starts_with(&format!("it depends: {at} sets ")), at != pro::UMASK_SHELLS, "{}", r.note);
            let p = plan(&c, &r, Some("0037")).unwrap();
            assert_eq!(paths(&p), ["/etc/login.defs", pro::UMASK_SHELLS]);
            assert_eq!(p.notes.iter().any(|n| n.starts_with(&format!("it depends: {at} sets 022 "))), value == "022 or 027", "{:?}", p.notes);
            match was {
                Some(t) => c.root.write_atomic(file, t.as_bytes(), 0o644, None).unwrap(),
                None => c.root.remove(file).unwrap(),
            }
        }
        // the panel's own file alone: whatever it was made for is gone, and it still has the last word
        let c = system("umask-pam", Family::Debian, &[defs, ("/etc/pam.d/common-session", "session optional pam_umask.so\n"), ("/etc/profile", "for i in /etc/profile.d/*.sh; do . $i; done\n"), (pro::UMASK_SHELLS, "umask 027\n")], &[]);
        let r = row(&c, "login.UMASK");
        assert!(r.value.as_deref() == Some("027") && r.from == pro::UMASK_SHELLS && r.note.contains("(UMASK 022)"), "{r:?}");
        let p = plan(&c, &r, Some("077")).unwrap();
        assert!(paths(&p) == ["/etc/login.defs", pro::UMASK_SHELLS] && text(&p).ends_with("\numask 077\n"), "{:?}", p.steps);
        assert_eq!(paths(&plan(&c, &r, None).unwrap()), ["/etc/login.defs", pro::UMASK_SHELLS], "taken back, the file goes");
        // a script for some only, before it: the others have the session's, and the panel's file is for both
        c.root.write_atomic(pro::UMASK_SHELLS, b"", 0o644, None).unwrap();
        c.root.write_atomic("/etc/profile.d/50-site.sh", b"[ $UID = 0 ] && umask 077\n", 0o644, None).unwrap();
        let r = row(&c, "login.UMASK");
        assert!(r.value.as_deref() == Some("022 or 077") && r.note.starts_with("it depends: /etc/profile.d/50-site.sh sets ") && r.held.is_empty(), "{r:?}");
        assert_eq!(paths(&plan(&c, &r, Some("077")).unwrap()), ["/etc/login.defs", pro::UMASK_SHELLS]);
        let c = system("umask-pam", Family::Rhel, &[defs, ("/etc/pam.d/postlogin", "session optional pam_umask.so silent\n"), ("/etc/bashrc", "    [ `umask` -eq 0 ] && umask 022\n")], &[]);
        let r = row(&c, "login.UMASK");
        assert_eq!((r.from.as_str(), r.note.as_str()), ("/etc/login.defs", ""));
        // the group's part, where the module's line says so
        c.root.write_atomic("/etc/pam.d/postlogin", b"session optional pam_umask.so silent usergroups\n", 0o644, None).unwrap();
        for (v, note) in [("027", "gets 007"), ("0022", "gets 0002"), ("007", ""), ("\u{fc}\u{fc}27", "")] {
            c.root.write_atomic("/etc/login.defs", format!("UMASK {v}\n").as_bytes(), 0o644, None).unwrap();
            let r = row(&c, "login.UMASK");
            assert!(if note.is_empty() { r.note.is_empty() } else { r.note.contains(note) }, "{v}: {}", r.note);
        }
        let _ = std::fs::remove_dir_all(&c.root.0);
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
