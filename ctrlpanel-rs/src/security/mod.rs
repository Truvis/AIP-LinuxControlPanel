// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Hardening audit and fixes.
//!
//! Every check is audit-first: it reports what it found, why it matters, what a fix could
//! break, and where the requirement comes from (CIS control numbers, DISA STIG IDs,
//! ComplianceAsCode rule IDs, KSPP). A fix is a [`Plan`] for the change engine, so it is
//! previewed with a diff, backed up, validated (`sshd -t`, `visudo -c`), verified
//! (`sshd -T`), recorded, and can be rolled back.
//!
//! Detection goes through [`Ctx`], which caches command output and reads files through a
//! root directory, so the test suite can run every check against a temporary tree with
//! scripted command output.

// The checks themselves: id, title, kind, references.
pub mod catalog;
/// What to read about each check.
pub mod learn;
// The detectors and fixes of the Custom checks.
pub mod checks;
/// The checks added from the professional-practice research: PAM lockout and password
/// quality, file integrity, auditd settings, more mounts, cron access, sudo and su, USBGuard.
pub mod pro;
// Checks from the CIS and STIG gap analysis, and from how intruders persist on Linux.
pub mod extra;
/// Baseline checks from the second CIS and STIG pass, and release support and pending reboots.
pub mod baseline;
/// Persistence and tampering checks grounded in real intrusions, with package ownership.
pub mod persist;
/// What a shell script runs, read as a shell reads it, and whether that looks like an intruder's.
pub mod script;
/// Sudoers as sudo reads it: includes followed, continued lines joined.
pub mod sudoers;
/// Who is certain to become root when root itself can't log in.
pub mod admins;
/// Whether a PAM stack refuses somebody without credentials, walked as libpam walks it.
pub mod pamstack;

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{owned, sysctl_path, Plan, Step};
use crate::fsys::{lookup_id, name_of, Root};
use crate::sys::packages;
use crate::util::{bin_path, run, run_reading, run_timeout, sanitize, which, Output};

/// How long a package manager query may take when it refreshes its metadata first (dnf with an
/// expired cache downloads each repository's, EPEL's tens of megabytes on a slow link): the
/// update check's limit.
pub const METADATA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

// ------------------------------------------------------------------------------- types

/// How much a failing check matters; it also weights the score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Minor; weight 1 in the score.
    Low,
    /// Moderate; weight 2 in the score.
    Medium,
    /// Serious; weight 3 in the score.
    High,
}

impl Severity {
    /// The name shown in tables and JSON.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    /// The check's weight in the score: low 1, medium 2, high 3.
    pub fn weight(self) -> u32 {
        match self {
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
        }
    }
}

/// The result of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// The system does what the check asks.
    Pass,
    /// It doesn't.
    Fail,
    /// Partly: right now but not at boot (or the reverse), or only some of the items.
    Warn,
    /// The check doesn't apply here (another family, not installed, a container's host setting).
    Na,
    /// Reported, not judged.
    Info,
    /// It couldn't be checked (it needs root, or a tool failed).
    Error,
}

impl Status {
    /// The label shown in the audit list.
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Warn => "WARN",
            Status::Na => "N/A",
            Status::Info => "INFO",
            Status::Error => "ERROR",
        }
    }

    /// How serious it is, for picking the worst of several results: fail, error, warn, info, pass,
    /// then N/A.
    pub fn rank(self) -> u8 {
        match self {
            Status::Fail => 5,
            Status::Error => 4,
            Status::Warn => 3,
            Status::Info => 2,
            Status::Pass => 1,
            Status::Na => 0,
        }
    }
}

/// The groups the audit list is divided into, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    /// Kernel self-protection: sysctls such as pointer hiding, ptrace and ASLR, core dumps, the
    /// MAC framework.
    Kernel,
    /// The network stack's sysctls (forwarding, redirects, reverse-path filtering).
    Network,
    /// The SSH server's configuration.
    Ssh,
    /// Owners and modes of sensitive files (/etc/shadow, crontabs, host keys).
    Files,
    /// Kernel modules: those that shouldn't load (rare file systems and protocols, USB storage),
    /// and signs of tampering with module loading.
    Modules,
    /// Services that should be off, and the firewall that should be on.
    Services,
    /// auditd, its rules, the journal and sudo's log.
    Logging,
    /// Accounts and login: passwords and their aging, umask, shell timeout, sudo.
    Accounts,
    /// Mount options of /tmp and /dev/shm; software RAID's health and monitoring.
    Mounts,
    /// The boot loader: its password and its configuration's permissions.
    Boot,
    /// Security updates and the crypto policy.
    Updates,
    /// Preload libraries, the library search path, and processes a preloaded library hides.
    Integrity,
}

impl Category {
    /// Short name for tables.
    pub fn label(self) -> &'static str {
        match self {
            Category::Kernel => "Kernel",
            Category::Network => "Network",
            Category::Ssh => "SSH",
            Category::Files => "Files",
            Category::Modules => "Modules",
            Category::Services => "Services",
            Category::Logging => "Logging",
            Category::Accounts => "Accounts",
            Category::Mounts => "Storage",
            Category::Boot => "Boot",
            Category::Updates => "Updates",
            Category::Integrity => "Integrity",
        }
    }

    /// The heading for the group.
    pub fn title(self) -> &'static str {
        match self {
            Category::Kernel => "Kernel",
            Category::Network => "Network stack",
            Category::Ssh => "SSH server",
            Category::Files => "File permissions",
            Category::Modules => "Kernel modules",
            Category::Services => "Services",
            Category::Logging => "Logging and audit",
            Category::Accounts => "Accounts and login",
            Category::Mounts => "Mounts and storage",
            Category::Boot => "Boot",
            Category::Updates => "Updates",
            Category::Integrity => "File integrity, loader and rootkit indicators",
        }
    }
}

/// Where a requirement comes from. Empty fields mean "no mapping".
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Refs {
    /// ComplianceAsCode rule ID(s).
    pub cac: &'static str,
    /// CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0 control number.
    pub cis_u24: &'static str,
    /// DISA Canonical Ubuntu 24.04 LTS STIG V1R6 ID.
    pub stig_u24: &'static str,
    /// CIS Red Hat Enterprise Linux 9 Benchmark v2.0.0 control number.
    pub cis_r9: &'static str,
    /// DISA Red Hat Enterprise Linux 9 STIG V2R10 ID.
    pub stig_r9: &'static str,
    /// CIS Debian Linux 12 Benchmark v1.1.0 control number.
    pub cis_d12: &'static str,
    /// Other sources: KSPP, vendor documentation.
    pub other: &'static str,
}

impl Refs {
    /// The references that are set, each with the name of its source, in display order.
    pub fn list(&self) -> Vec<(&'static str, &'static str)> {
        [
            ("CIS Ubuntu 24.04 v1.0.0", self.cis_u24),
            ("DISA STIG Ubuntu 24.04 V1R6", self.stig_u24),
            ("CIS Debian 12 v1.1.0", self.cis_d12),
            ("CIS RHEL 9 v2.0.0", self.cis_r9),
            ("DISA STIG RHEL 9 V2R10", self.stig_r9),
            ("ComplianceAsCode", self.cac),
            ("Also", self.other),
        ]
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .collect()
    }

    /// The same, with this system's own benchmarks first: Ubuntu's on Ubuntu and its
    /// derivatives, Debian's on the rest of the family, RHEL's on the RHEL family. The others
    /// follow in display order: a site may still audit against one of them.
    pub fn list_for(&self, d: &crate::distro::Distro) -> Vec<(&'static str, &'static str)> {
        use crate::distro::Family;
        let own: &[&str] = match d.family {
            Family::Rhel => &["CIS RHEL", "DISA STIG RHEL"],
            Family::Debian if d.ubuntu => &["CIS Ubuntu", "DISA STIG Ubuntu"],
            Family::Debian => &["CIS Debian"],
            _ => &[],
        };
        let mut v = self.list();
        // stable: each group keeps its order
        v.sort_by_key(|(k, _)| !own.iter().any(|o| k.starts_with(o)));
        v
    }
}

/// What value a setting must have.
#[derive(Clone, Copy, Debug)]
pub enum Want {
    /// Equal, ignoring case.
    Eq(&'static str),
    /// Equal to one of these, ignoring case.
    OneOf(&'static [&'static str]),
    /// A number (or sshd time) at least this.
    Ge(i64),
    /// At most this.
    Le(i64),
    /// Within this inclusive range.
    Between(i64, i64),
    /// A umask at least as restrictive as this one (all of its bits set).
    UmaskAtLeast(u32),
    /// sshd MaxStartups start:rate:full, at most this permissive.
    MaxStartups(u32, u32, u32),
}

impl Want {
    /// Whether a value satisfies the requirement. A value that doesn't parse never does.
    pub fn ok(&self, v: &str) -> bool {
        let v = v.trim();
        match *self {
            Want::Eq(w) => v.eq_ignore_ascii_case(w),
            Want::OneOf(ws) => ws.iter().any(|w| v.eq_ignore_ascii_case(w)),
            Want::Ge(n) => parse_num(v).is_some_and(|x| x >= n),
            Want::Le(n) => parse_num(v).is_some_and(|x| x <= n),
            Want::Between(a, b) => parse_num(v).is_some_and(|x| (a..=b).contains(&x)),
            // (`002 or 022`: each of them)
            Want::UmaskAtLeast(m) => v.split(" or ").all(|v| u32::from_str_radix(v, 8).is_ok_and(|x| x & m == m)),
            Want::MaxStartups(s, r, f) => {
                let p: Vec<u32> = v.split(':').filter_map(|x| x.parse().ok()).collect();
                match p.as_slice() {
                    // One number is a hard limit with no random early drop (sshd_config(5)): fine
                    // when it is no larger than both start and full.
                    [a] => *a <= s.min(f),
                    // start and full no higher, and rate (the percent of new connections dropped) no lower
                    [a, b, c] => *a <= s && *b >= r && *c <= f,
                    _ => false,
                }
            }
        }
    }

    /// The requirement in words, for "want ..." in the findings.
    pub fn describe(&self) -> String {
        match *self {
            Want::Eq(w) => w.to_string(),
            Want::OneOf(ws) => ws.join(" or "),
            Want::Ge(n) => format!(">= {n}"),
            Want::Le(n) => format!("<= {n}"),
            Want::Between(a, b) => format!("{a}..{b}"),
            Want::UmaskAtLeast(m) => format!("{m:03o} or stricter"),
            Want::MaxStartups(s, r, f) => format!("{s}:{r}:{f} or stricter"),
        }
    }
}

/// Integer, or an sshd time value such as `1m30s`.
pub fn parse_num(v: &str) -> Option<i64> {
    let v = v.trim();
    if let Ok(n) = v.parse::<i64>() {
        return Some(n);
    }
    // Otherwise sshd's time format (sshd_config(5), TIME FORMATS): numbers each followed by s, m,
    // h, d or w, added up; a number without a unit at the end is seconds.
    let (mut total, mut num) = (0i64, String::new());
    for c in v.chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else {
            let n: i64 = num.parse().ok()?;
            num.clear();
            total += n * match c.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86400,
                'w' => 604_800,
                _ => return None,
            };
        }
    }
    if !num.is_empty() {
        total += num.parse::<i64>().ok()?;
    }
    Some(total)
}

/// A Custom check's detector.
pub type DetectFn = fn(&Ctx, &Check) -> Finding;
/// A Custom check's fix: a plan, or why there is none.
pub type FixFn = fn(&Ctx, &Check, &Finding) -> Result<Plan, String>;
/// Returns a reason when the check doesn't apply to this machine.
pub type GuardFn = fn(&Ctx) -> Option<String>;

/// What a check looks at. Most checks are one of the common kinds, which share a detector
/// and a fix here; the rest are Custom, with their own in checks.rs.
#[derive(Clone, Copy)]
pub enum Kind {
    /// Kernel parameters: each key must satisfy `want` both now (/proc/sys) and at boot
    /// (sysctl.d); the fix sets `set`.
    Sysctl {
        /// The keys, dotted as /proc/sys names them (kernel.kptr_restrict).
        keys: &'static [&'static str],
        /// What each key's value must satisfy.
        want: Want,
        /// The value the fix sets.
        set: &'static str,
    },
    /// One sshd keyword's effective value; the fix sets `set`.
    Sshd {
        /// The sshd_config keyword (PermitRootLogin, X11Forwarding...).
        key: &'static str,
        /// What its effective value must satisfy.
        want: Want,
        /// The value the fix sets.
        set: &'static str,
    },
    /// An sshd algorithm list (Ciphers, MACs, KexAlgorithms...) with none of `weak` enabled; the
    /// fix removes them from the effective list.
    SshdAlgos {
        /// The keyword: Ciphers, MACs or KexAlgorithms.
        key: &'static str,
        /// The algorithms that must not be enabled.
        weak: &'static [&'static str],
    },
    /// Files (wildcards allowed in the last component): owned by root, no mode bits beyond `max`,
    /// group one of `groups` (any group when it is empty).
    Files {
        /// The files; the last component may hold wildcards (/etc/ssh/ssh_host_*_key).
        paths: &'static [&'static str],
        /// The most permissive mode allowed, in octal (0o600: no bits beyond rw-------).
        max: u32,
        /// The groups that may own them; empty: any group.
        groups: &'static [&'static str],
    },
    /// Kernel modules that must not be loadable.
    Modules {
        /// The module names (cramfs, usb-storage...).
        names: &'static [&'static str],
    },
    /// Units that must be disabled and stopped, if they are installed.
    ServiceOff {
        /// The unit names with their suffix (cups.socket, cups.service...).
        units: &'static [&'static str],
    },
    /// Packages that must not be installed, named per family.
    PkgAbsent {
        /// The package names on the Debian family.
        debian: &'static [&'static str],
        /// The package names on the RHEL family (Fedora too).
        rhel: &'static [&'static str],
        /// The package names on the Arch family.
        arch: &'static [&'static str],
    },
    /// A setting in /etc/login.defs; the fix sets `set`.
    LoginDefs {
        /// The login.defs key (PASS_MAX_DAYS...).
        key: &'static str,
        /// What its value must satisfy.
        want: Want,
        /// The value the fix sets.
        set: &'static str,
    },
    /// Anything else: its own detector, and a fix if it has one.
    Custom {
        /// Its detector.
        detect: DetectFn,
        /// Its fix; None when there is no automatic one.
        fix: Option<FixFn>,
    },
}

/// One hardening check, as listed in the catalog.
#[derive(Clone)]
pub struct Check {
    /// The stable name used on the command line (`ctrlpanel fix ID`) and in the change history.
    pub id: &'static str,
    /// What a passing system does, in a few words.
    pub title: &'static str,
    /// Its group in the audit list.
    pub category: Category,
    /// How much a failure matters.
    pub severity: Severity,
    /// What it looks at, and so how it is detected and fixed.
    pub kind: Kind,
    /// Why it matters, in a sentence or two.
    pub why: &'static str,
    /// What the fix could break; shown first in the preview. Empty when nothing is expected to.
    pub risk: &'static str,
    /// Where the requirement comes from.
    pub refs: Refs,
    /// Empty means every family.
    pub families: &'static [Family],
    /// Decides whether the check applies to this machine at all.
    pub guard: Option<GuardFn>,
    /// False for fixes with lockout or breakage risk: they are never part of a bulk selection.
    pub bulk: bool,
}

impl Check {
    /// A check with no risk note and no references, for every family, without a guard, and safe
    /// in bulk; the methods below change that, builder style.
    pub fn new(id: &'static str, title: &'static str, category: Category, severity: Severity, kind: Kind, why: &'static str) -> Check {
        Check { id, title, category, severity, kind, why, risk: "", refs: Refs::default(), families: &[], guard: None, bulk: true }
    }

    /// What the fix could break.
    pub fn risk(mut self, r: &'static str) -> Check {
        self.risk = r;
        self
    }

    /// Where the requirement comes from.
    pub fn refs(mut self, r: Refs) -> Check {
        self.refs = r;
        self
    }

    /// Only these families; the others report N/A.
    pub fn only(mut self, f: &'static [Family]) -> Check {
        self.families = f;
        self
    }

    /// A test that can say the check doesn't apply here.
    pub fn guard(mut self, g: GuardFn) -> Check {
        self.guard = Some(g);
        self
    }

    /// Keep the fix out of bulk selections (`fix --failed`, "fix all"): it has to be chosen alone.
    pub fn single(mut self) -> Check {
        self.bulk = false;
        self
    }

    /// Every kind has a fix except a Custom check without one.
    pub fn has_fix(&self) -> bool {
        !matches!(self.kind, Kind::Custom { fix: None, .. })
    }
}

/// What a check found.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// The verdict.
    pub status: Status,
    /// One line saying why.
    pub detail: String,
    /// The specific settings, files or units behind the verdict, one per line.
    pub items: Vec<String>,
}

impl Finding {
    /// A finding. Its text is sanitized: it often quotes file content or command output, and it
    /// is drawn on the terminal.
    pub fn new(status: Status, detail: impl Into<String>) -> Finding {
        Finding { status, detail: sanitize(&detail.into()), items: Vec::new() }
    }
    /// A Pass finding.
    pub fn pass(d: impl Into<String>) -> Finding {
        Finding::new(Status::Pass, d)
    }
    /// A Fail finding.
    pub fn fail(d: impl Into<String>) -> Finding {
        Finding::new(Status::Fail, d)
    }
    /// A Warn finding.
    pub fn warn(d: impl Into<String>) -> Finding {
        Finding::new(Status::Warn, d)
    }
    /// An N/A finding: the check doesn't apply here.
    pub fn na(d: impl Into<String>) -> Finding {
        Finding::new(Status::Na, d)
    }
    /// An Info finding: reported, not judged.
    pub fn info(d: impl Into<String>) -> Finding {
        Finding::new(Status::Info, d)
    }
    /// An Error finding: it couldn't be checked.
    pub fn error(d: impl Into<String>) -> Finding {
        Finding::new(Status::Error, d)
    }
    /// A pass that didn't see everything is unknown, not a pass: `blocked` names what the check
    /// couldn't read (see [`Ctx::blocked`]). What was found stands as it is.
    pub fn unless_blocked(self, blocked: Vec<String>) -> Finding {
        if self.status != Status::Pass || blocked.is_empty() {
            return self;
        }
        let more = if blocked.len() > 2 { format!(" and {} more", blocked.len() - 2) } else { String::new() };
        Finding::error(format!("can't read {}{more} (needs root); nothing found in the rest", blocked[..blocked.len().min(2)].join(", "))).items(blocked)
    }
    /// Attach the items (sanitized too).
    pub fn items(mut self, v: Vec<String>) -> Finding {
        self.items = v.iter().map(|s| sanitize(s)).collect();
        self
    }
}

/// Whether to offer a fix: the check fails or warns, and it has an automatic fix.
pub fn fixable(c: &Check, f: &Finding) -> bool {
    matches!(f.status, Status::Fail | Status::Warn) && c.has_fix()
}

// ------------------------------------------------------------------------------- context

/// What checks read: files under `root`, cached command output (or scripted output in
/// tests), and pending writes from earlier fixes in the same batch (`overlay`).
pub struct Ctx {
    /// Where files are read: `/`, or a temporary tree in the tests.
    pub root: Root,
    /// The distribution family, which picks package names, unit names and tools.
    pub family: Family,
    /// Running as root; scripted contexts claim to be.
    pub is_root: bool,
    /// Inside a container: kernel parameters, modules and the clock belong to the host.
    pub in_container: bool,
    /// What systemd-detect-virt reports ("none", "kvm", "lxc"...).
    pub virt: String,
    /// Scripted command output for the tests, by "argv joined by spaces".
    fake: Option<HashMap<String, Output>>,
    /// Command output by "argv joined by spaces": each command runs once per context.
    cache: RefCell<HashMap<String, Output>>,
    /// File contents written by the fixes planned so far in this batch; reads see these first.
    overlay: RefCell<HashMap<String, String>>,
    /// The installed package names, read on first use.
    installed: OnceCell<HashSet<String>>,
    /// The effective sshd settings, read on first use.
    sshd: OnceCell<Result<Sshd, String>>,
    /// The file system walk that several file checks share, done on first use.
    pub(crate) scan: OnceCell<checks::FsScan>,
    /// Which package owns each file the package manager installed (path -> package), read on
    /// first use; None where there is no package database to read.
    owners: OnceCell<Option<HashMap<String, String>>>,
    /// Files of regular accounts too large to be read (see [`Ctx::file`]), since they were last asked
    /// for.
    large: RefCell<BTreeSet<String>>,
}

/// The largest file read that a regular account put there. A file with a hole of 256 MB in it costs
/// nobody anything, and a home has room for any number of them; the checks read each again.
const THEIRS_LARGEST: u64 = 16 << 20;

impl Ctx {
    /// The context for the running system: real files and commands.
    pub fn system(family: Family) -> Ctx {
        let mut c = Ctx::blank(Root::default(), family, crate::util::is_root(), None);
        c.detect_virt();
        c
    }

    #[cfg(test)]
    /// For tests: files come from `root`, commands from `cmds` ("argv joined by spaces",
    /// exit code, stdout); anything else is "command not found".
    pub fn fake(root: Root, family: Family, cmds: &[(&str, i32, &str)]) -> Ctx {
        let map = cmds.iter().map(|(k, code, out)| (k.to_string(), Output { code: *code, out: out.to_string(), err: String::new() })).collect();
        let mut c = Ctx::blank(root, family, true, Some(map));
        c.detect_virt();
        c
    }

    /// A context with empty caches.
    fn blank(root: Root, family: Family, is_root: bool, fake: Option<HashMap<String, Output>>) -> Ctx {
        Ctx {
            root,
            family,
            is_root,
            in_container: false,
            virt: String::new(),
            fake,
            cache: RefCell::default(),
            overlay: RefCell::default(),
            installed: OnceCell::new(),
            sshd: OnceCell::new(),
            scan: OnceCell::new(),
            owners: OnceCell::new(),
            large: Default::default(),
        }
    }

    /// Fill in `virt` and `in_container`: from the system's own detection, or in tests from the
    /// scripted systemd-detect-virt output.
    fn detect_virt(&mut self) {
        if self.fake.is_none() {
            self.virt = crate::util::virt();
            self.in_container = crate::util::container_kind().is_some();
            return;
        }
        self.virt = self.cmd(&["systemd-detect-virt"]).out.trim().to_string();
        let c = self.cmd(&["systemd-detect-virt", "--container"]);
        let kind = c.out.trim();
        self.in_container = c.ok() && !kind.is_empty() && kind != "none";
    }

    /// Commands are scripted: this is a test.
    pub fn is_fake(&self) -> bool {
        self.fake.is_some()
    }

    /// Absolute path of a binary (scripted commands use bare names).
    pub fn bin(&self, name: &str) -> String {
        if self.fake.is_some() { name.to_string() } else { bin_path(name) }
    }

    /// Run a command once per context: the output is cached by the argument list, so checks that
    /// ask the same thing share one run. In tests the output comes from the script, and anything
    /// unscripted is "command not found" (exit 127, as from a shell).
    pub fn cmd(&self, argv: &[&str]) -> Output {
        self.cmd_within(argv, None)
    }

    /// [`Ctx::cmd`] for a package manager query that may refresh its metadata first: the time
    /// limit is [`METADATA_TIMEOUT`] rather than the usual 30 seconds, which a slow mirror
    /// passes, so that "couldn't be read" isn't said of repositories that were only slow.
    pub fn cmd_metadata(&self, argv: &[&str]) -> Output {
        self.cmd_within(argv, Some(METADATA_TIMEOUT))
    }

    /// [`Ctx::cmd_metadata`] for an answer that can be longer than memory and is needed once (the
    /// journal's): `read` gets it as it comes ([`run_reading`]), and nothing else keeps it.
    pub fn cmd_reading<T: Send + 'static>(&self, argv: &[&str], read: impl FnOnce(&mut dyn std::io::Read) -> T + Send + 'static) -> (Option<T>, Output) {
        if self.fake.is_none() {
            return run_reading(argv, METADATA_TIMEOUT, read);
        }
        let mut o = self.answer(&argv.join(" "), argv, None);
        (Some(read(&mut std::mem::take(&mut o.out).as_bytes())), o)
    }

    fn cmd_within(&self, argv: &[&str], timeout: Option<std::time::Duration>) -> Output {
        let key = argv.join(" ");
        if let Some(o) = self.cache.borrow().get(&key) {
            return o.clone();
        }
        let o = self.answer(&key, argv, timeout);
        self.cache.borrow_mut().insert(key, o.clone());
        o
    }

    fn answer(&self, key: &str, argv: &[&str], timeout: Option<std::time::Duration>) -> Output {
        match &self.fake {
            Some(f) => f.get(key).cloned().unwrap_or_else(|| Output { code: 127, out: String::new(), err: format!("{}: command not found", argv[0]) }),
            None => match timeout {
                Some(t) => run_timeout(argv, t),
                None => run(argv),
            },
        }
    }

    /// Whether a program is available (in tests: whether any scripted command runs it).
    pub fn have(&self, bin: &str) -> bool {
        match &self.fake {
            Some(f) => f.keys().any(|k| k.split(' ').next().is_some_and(|b| b == bin || b.ends_with(&format!("/{bin}")))),
            None => which(bin),
        }
    }

    /// A file's content as the fixes planned so far would leave it, else as it is on disk. One of a
    /// regular account's (its own, or a link in a folder of its) larger than [`THEIRS_LARGEST`] isn't
    /// read, and the check that asked for it is no pass then ([`evaluate`]).
    pub fn file(&self, path: &str) -> Option<String> {
        if let Some(c) = self.overlay.borrow().get(path) {
            return Some(c.clone());
        }
        if let Some(m) = self.root.stat(path).filter(|m| m.len > THEIRS_LARGEST) {
            let folder = path.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d });
            if m.uid != 0 || self.root.stat(folder).is_some_and(|d| d.uid != 0) {
                self.large.borrow_mut().insert(path.to_string());
                return None;
            }
        }
        self.root.read_string(path)
    }

    /// Whether a file exists, counting the files the planned fixes would create.
    pub fn exists(&self, path: &str) -> bool {
        self.overlay.borrow().contains_key(path) || self.root.exists(path)
    }

    /// The paths among `paths` this process isn't allowed to read (another account's home, the
    /// crontabs, sudoers without root). One that is missing isn't among them.
    pub fn blocked(&self, paths: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<String> {
        use std::os::unix::ffi::OsStrExt;
        let refused = |p: &str| {
            let Ok(c) = std::ffi::CString::new(self.root.p(p).as_os_str().as_bytes()) else { return false };
            // SAFETY: a NUL-terminated path; the call only asks.
            unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::R_OK, libc::AT_EACCESS) != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) }
        };
        paths.into_iter().filter(|p| refused(p.as_ref())).map(|p| p.as_ref().to_string()).collect()
    }

    /// [`Ctx::blocked`] for a check that looks into every process: other accounts' are root's to
    /// read.
    pub fn blocked_processes(&self) -> Vec<String> {
        if self.is_root || self.is_fake() { Vec::new() } else { vec!["other accounts' processes".into()] }
    }

    /// A directory's entries, sorted, plus files the planned fixes would create in it.
    pub fn list(&self, dir: &str) -> Vec<String> {
        let mut names: BTreeSet<String> = self.root.list(dir).into_iter().collect();
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        for p in self.overlay.borrow().keys() {
            if let Some(n) = p.strip_prefix(&prefix)
                && !n.contains('/')
            {
                names.insert(n.to_string());
            }
        }
        names.into_iter().collect()
    }

    /// Paths matching a pattern with `*`/`?` in the last component only.
    pub fn glob(&self, pattern: &str) -> Vec<String> {
        let (dir, pat) = pattern.rsplit_once('/').unwrap_or(("", pattern));
        // No wildcard in it: the pattern is a plain path.
        if !pat.contains(['*', '?']) {
            return if self.exists(pattern) { vec![pattern.to_string()] } else { vec![] };
        }
        let base = if dir.is_empty() { "/" } else { dir };
        self.list(base).into_iter().filter(|n| glob_match(pat, n)).map(|n| format!("{dir}/{n}")).collect()
    }

    /// Record a fix's writes in the overlay, so the checks and fixes after it in the same batch
    /// build on them.
    pub fn absorb(&self, plan: &Plan) {
        for s in &plan.steps {
            if let Step::Write { path, content, .. } = s {
                self.overlay.borrow_mut().insert(path.clone(), content.clone());
            }
        }
    }

    /// The installed package names, read once; architecture suffixes (`:amd64`) are dropped.
    pub fn installed(&self) -> &HashSet<String> {
        self.installed.get_or_init(|| {
            let Some(argv) = packages::installed_argv(self.family) else { return HashSet::new() };
            let o = self.cmd(&argv);
            packages::parse_installed(self.family, &o.out).into_iter().map(|(n, _)| n.split(':').next().unwrap_or("").to_string()).collect()
        })
    }

    /// Path -> the package that installed it, read once ([`crate::sys::pkgverify::owner_db`]).
    pub fn owners(&self) -> Option<&HashMap<String, String>> {
        self.owners.get_or_init(|| crate::sys::pkgverify::owner_db(self)).as_ref()
    }

    /// The package that installed PATH: Some(Some(pkg)), Some(None) when no package did, None
    /// when there's no package database to ask. Merged /usr is allowed for both ways (dpkg may
    /// record /lib/x for /usr/lib/x and the reverse), and so is a path reached through links.
    pub fn owner(&self, path: &str) -> Option<Option<String>> {
        let db = self.owners()?;
        let mut tries = crate::sys::pkgverify::aliases(path);
        if let Ok(c) = std::fs::canonicalize(self.root.p(path))
            && let Ok(rel) = c.strip_prefix(&self.root.0)
        {
            let c = format!("/{}", rel.to_string_lossy());
            if c != path {
                tries.extend(crate::sys::pkgverify::aliases(&c));
            }
        }
        Some(tries.iter().find_map(|t| db.get(t).cloned()))
    }

    /// The first uid of regular accounts: UID_MIN from /etc/login.defs, 1000 when it isn't set.
    pub fn uid_min(&self) -> u32 {
        self.file("/etc/login.defs")
            .and_then(|t| t.lines().rev().find_map(|l| l.trim().strip_prefix("UID_MIN")?.trim().parse().ok()))
            .unwrap_or(1000)
    }

    /// The effective sshd settings, read once (see `sshd_effective`).
    pub fn sshd(&self) -> &Result<Sshd, String> {
        self.sshd.get_or_init(|| sshd_effective(self))
    }
}

/// Shell-style match with `*` and `?`, which never match `/`.
pub fn glob_match(pattern: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pattern.chars().collect(), s.chars().collect());
    // The classic backtracking matcher: i walks the pattern, j the text. `star` is the last *
    // seen and `mark` the text position it is trying to cover; on a mismatch the * takes one more
    // character (never a /) and matching resumes after it.
    let (mut i, mut j, mut star, mut mark) = (0, 0, None::<usize>, 0);
    while j < s.len() {
        if i < p.len() && ((p[i] == '?' && s[j] != '/') || p[i] == s[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(st) = star {
            if s[mark] == '/' {
                return false;
            }
            i = st + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == '*' {
        i += 1;
    }
    i == p.len()
}

// ------------------------------------------------------------------------------- audit

/// Run one check: N/A when it isn't for this family or its guard says it doesn't apply here;
/// otherwise its kind's detector decides.
pub fn evaluate(ctx: &Ctx, c: &Check) -> Finding {
    if !c.families.is_empty() && !c.families.contains(&ctx.family) {
        return Finding::na(format!("not used on the {}", ctx.family.label()));
    }
    if let Some(g) = c.guard
        && let Some(why) = g(ctx)
    {
        return Finding::na(why);
    }
    ctx.large.borrow_mut().clear();
    let mut f = match c.kind {
        Kind::Sysctl { keys, want, .. } => detect_sysctl(ctx, keys, want),
        Kind::Sshd { key, want, .. } => detect_sshd(ctx, key, want),
        Kind::SshdAlgos { key, weak } => detect_algos(ctx, key, weak),
        Kind::Files { paths, max, groups } => detect_files(ctx, paths, max, groups),
        Kind::Modules { names } => detect_modules(ctx, names),
        Kind::ServiceOff { units } => detect_services_off(ctx, units),
        Kind::PkgAbsent { debian, rhel, arch } => detect_pkgs_absent(ctx, pkg_names(ctx.family, debian, rhel, arch)),
        Kind::LoginDefs { key, want, .. } => detect_login_defs(ctx, key, want),
        Kind::Custom { detect, .. } => detect(ctx, c),
    };
    let large = ctx.large.borrow();
    if !large.is_empty() {
        let what = format!("not read, larger than {} MB: {}{}", THEIRS_LARGEST >> 20, sanitize(&large.iter().take(3).cloned().collect::<Vec<_>>().join(", ")), if large.len() > 3 { format!(" and {} more", large.len() - 3) } else { String::new() });
        if f.status == Status::Pass {
            return Finding::error(format!("{what}; nothing found in the rest"));
        }
        f.items.push(what);
    }
    f
}

/// Run every check of the catalog, in order; the findings line up with the checks.
pub fn audit(ctx: &Ctx, catalog: &[Check]) -> Vec<Finding> {
    catalog.iter().map(|c| evaluate(ctx, c)).collect()
}

/// Weighted by severity; a warning counts half. None when nothing was scored.
pub fn score(catalog: &[Check], findings: &[Finding]) -> Option<u32> {
    let (mut got, mut max) = (0u32, 0u32);
    for (c, f) in catalog.iter().zip(findings) {
        // Doubled, so that half of a weight is still a whole number. N/A, info and error don't count
        // either way.
        let w = c.severity.weight() * 2;
        match f.status {
            Status::Pass => {
                got += w;
                max += w;
            }
            Status::Warn => {
                got += w / 2;
                max += w;
            }
            Status::Fail => max += w,
            _ => {}
        }
    }
    // A percentage, rounded to the nearest whole number.
    (max > 0).then(|| (got * 100 + max / 2) / max)
}

// ------------------------------------------------------------------------------- fixes

/// One plan for all selected checks that currently fail or warn. Each fix is built against
/// the files as the earlier fixes in the batch leave them, so fixes that touch the same
/// file (two sysctls, two sshd keywords) merge into a single write.
pub fn plan_fix(ctx: &Ctx, selected: &[&Check]) -> Result<Plan, String> {
    if !ctx.is_root {
        return Err("fixes need root, previews too (they read files only root can read, such as sshd -T and the sudoers files): run ctrlpanel with sudo".into());
    }
    let mut parts = Vec::new();
    // In a batch, a fix that can't be made here (/home isn't a separate file system, a PAM
    // stack to edit by hand) is left out and named, rather than stopping every other fix.
    let mut left_out: Vec<String> = Vec::new();
    let mut covered: Vec<&str> = Vec::new();
    for c in selected {
        // Evaluated now, after the fixes before it were absorbed: a check that an earlier fix in the
        // batch already satisfies is skipped.
        let f = evaluate(ctx, c);
        if !fixable(c, &f) {
            // One check chosen on its own gets a reason; in a batch, those with nothing to fix are
            // named in a note, so that the number in the title and the number selected add up.
            if selected.len() == 1 {
                return Err(match f.status {
                    Status::Fail | Status::Warn => "no automatic fix for this check: follow the guidance in its details".into(),
                    s => format!("nothing to fix: the check reports {}", s.label()),
                });
            }
            covered.push(c.id);
            continue;
        }
        let mut p = match fix_one(ctx, c, &f) {
            Ok(p) => p,
            Err(e) if selected.len() > 1 => {
                left_out.push(format!("{}: {e}", c.id));
                continue;
            }
            Err(e) => return Err(format!("{}: {e}", c.id)),
        };
        p.title = format!("Fix: {}", c.title);
        p.source = c.id.to_string();
        if !c.risk.is_empty() {
            p.notes.insert(0, format!("{}: {}", c.id, c.risk));
        }
        // The fixes after this one build on its files.
        ctx.absorb(&p);
        parts.push(p);
    }
    let left_out_note = |plan: &mut Plan| {
        for (i, l) in left_out.iter().enumerate() {
            plan.notes.insert(i, format!("left out, can't be fixed here: {l}"));
        }
        if !covered.is_empty() {
            plan.notes.insert(left_out.len(), format!("nothing left to do for {}: covered by the others, or passing already", covered.join(", ")));
        }
    };
    match parts.len() {
        0 if !left_out.is_empty() => Err(format!("none of these can be fixed here: {}", left_out.join("; "))),
        0 => Err("nothing to fix: the selected checks already pass".into()),
        1 => {
            let mut plan = coalesce(parts.remove(0));
            left_out_note(&mut plan);
            Ok(plan)
        }
        // Several fixes become one plan: their steps in order, each `after` command and note once,
        // and the lockout guard if any fix has one.
        n => {
            let mut plan = Plan::new(format!("Fix {n} hardening checks"), parts.iter().map(|p| p.source.clone()).collect::<Vec<_>>().join(","));
            for p in parts {
                plan.steps.extend(p.steps);
                for a in p.after {
                    if !plan.after.contains(&a) {
                        plan.after.push(a);
                    }
                }
                for n in p.notes {
                    if !plan.notes.contains(&n) {
                        plan.notes.push(n);
                    }
                }
                if p.keep.is_some() {
                    // a plan has one guard: the timer of a second one would undo its part unasked
                    if plan.keep.is_some() {
                        return Err(format!("{} waits to be kept, and so does another of these: fix them one at a time", p.source));
                    }
                    plan.keep = p.keep;
                }
            }
            left_out_note(&mut plan);
            Ok(coalesce(plan))
        }
    }
}

/// Several writes to one path become one write (the final content, at the first position),
/// and repeated validation steps run once.
pub fn coalesce(mut plan: Plan) -> Plan {
    let mut out: Vec<Step> = Vec::new();
    let mut first: HashMap<String, usize> = HashMap::new();
    for s in plan.steps.drain(..) {
        match &s {
            Step::Write { path, .. } => match first.get(path) {
                // A later write to a path replaces the earlier one in place: it was built on the overlay, so
                // its content already includes the earlier fix.
                Some(&i) => out[i] = s,
                None => {
                    first.insert(path.clone(), out.len());
                    out.push(s);
                }
            },
            // Identical checks, verifications and mkdirs run once.
            Step::Check { .. } | Step::Verify { .. } | Step::Mkdir { .. } if out.contains(&s) => {}
            _ => out.push(s),
        }
    }
    plan.steps = out;
    plan
}

/// The fix for one check, from its kind.
fn fix_one(ctx: &Ctx, c: &Check, f: &Finding) -> Result<Plan, String> {
    match c.kind {
        Kind::Sysctl { keys, want, set } => fix_sysctl(ctx, keys, want, set),
        Kind::Sshd { key, want, set } => {
            // written in the global section, a value changes nothing where a Match block sets another
            if let (true, Some(l)) = (ctx.sshd().as_ref().is_ok_and(|s| s.values.get(&key.to_ascii_lowercase()).is_some_and(|v| want.ok(v))), sshd_loosened(ctx, key, want).0.first()) {
                return Err(format!("{l}: change it there"));
            }
            fix_sshd(ctx, &[(key, set.to_string())])
        }
        Kind::SshdAlgos { key, weak } => fix_algos(ctx, key, weak),
        Kind::Files { paths, max, groups } => fix_files(ctx, paths, max, groups),
        Kind::Modules { names } => fix_modules(ctx, names),
        Kind::ServiceOff { units } => fix_services_off(ctx, units),
        Kind::PkgAbsent { debian, rhel, arch } => fix_pkgs_absent(ctx, pkg_names(ctx.family, debian, rhel, arch)),
        Kind::LoginDefs { key, set, .. } => fix_login_defs(ctx, key, set),
        Kind::Custom { fix: Some(fx), .. } => fx(ctx, c, f),
        Kind::Custom { fix: None, .. } => Err("no automatic fix".into()),
    }
}

/// The more serious of two statuses (see [`Status::rank`]).
fn worst(a: Status, b: Status) -> Status {
    if b.rank() > a.rank() { b } else { a }
}

// ------------------------------------------------------------------------------- sysctl

/// ctrlpanel's own sysctl.d file. systemd-sysctl applies every file in name order and the last
/// one to set a key wins, so the 99-zz- prefix puts these settings after the distribution's.
pub const SYSCTL_FILE: &str = "/etc/sysctl.d/99-zz-ctrlpanel-hardening.conf";
/// The directories systemd-sysctl reads, highest precedence first (sysctl.d(5)); /lib/sysctl.d
/// is for systems without a merged /usr.
const SYSCTL_DIRS: [&str; 5] = ["/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d"];
/// Settings the kernel won't switch back without a reboot.
const ONE_WAY: [&str; 3] = ["kernel.kexec_load_disabled", "kernel.unprivileged_bpf_disabled", "kernel.modules_disabled"];

/// Whether setting `key` to `value` is one the kernel won't switch back without a reboot
/// (unprivileged_bpf_disabled can go from 2 back to 0, admin-guide/sysctl/kernel).
fn one_way(key: &str, value: &str) -> bool {
    ONE_WAY.contains(&key) && (key, value) != ("kernel.unprivileged_bpf_disabled", "2")
}

/// Settings as the lines of a sysctl.d file, forwarding first: turning it off switches
/// accept_redirects back on, so a line for that has to come after (`sysctl --system` applies them in
/// order, one file after the other).
fn sysctl_lines(entries: &BTreeMap<String, String>) -> String {
    let forwarding = |k: &str| k.ends_with(".ip_forward") || k.ends_with(".forwarding");
    let (first, rest): (Vec<_>, Vec<_>) = entries.iter().partition(|(k, _)| forwarding(k));
    first.iter().chain(&rest).map(|(k, v)| format!("{k} = {v}\n")).collect()
}

/// The value in effect now, from /proc/sys, with runs of whitespace (the tabs between several
/// numbers) as single spaces; None when this kernel doesn't have the parameter.
pub fn sysctl_runtime(ctx: &Ctx, key: &str) -> Option<String> {
    ctx.root.read_string(&sysctl_path(key)).map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// sysctl.d files in the order systemd-sysctl applies them: one file per name (the first
/// directory wins), sorted by name. /etc/sysctl.conf counts where a symlink brings it in.
pub fn sysctl_files(ctx: &Ctx) -> Vec<String> {
    // One entry per file name, the first directory's copy winning, iterated in name order.
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in SYSCTL_DIRS {
        for n in ctx.list(dir).into_iter().filter(|n| n.ends_with(".conf")) {
            by_name.entry(n.clone()).or_insert_with(|| format!("{dir}/{n}"));
        }
    }
    by_name.into_values().collect()
}

/// sysctl.d(5) key: a leading '/' form is kept, a dotted form has '.' and '/' swapped.
fn sysctl_norm(k: &str) -> String {
    let k = k.trim();
    match k.find(['.', '/']) {
        Some(i) if k.as_bytes()[i] == b'/' => k.to_string(),
        _ => k.chars().map(|c| if c == '.' { '/' } else if c == '/' { '.' } else { c }).collect(),
    }
}

/// The value systemd-sysctl will apply at boot, and the file it comes from. Explicit
/// assignments beat glob patterns; otherwise the last assignment wins.
pub fn sysctl_persisted(ctx: &Ctx, key: &str) -> Option<(String, String)> {
    let target = sysctl_norm(key);
    let (mut explicit, mut globbed, mut excluded) = (None, None, false);
    for f in sysctl_files(ctx) {
        let Some(text) = ctx.file(&f) else { continue };
        for raw in text.lines() {
            let line = raw.trim();
            // Comments start with # or ; (sysctl.d(5)).
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            // A leading -: with a value, a failure to set it is ignored (it is still an assignment);
            // without one, it excludes the key from glob assignments.
            let (neg, line) = match line.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            match line.split_once('=') {
                None => {
                    if neg && sysctl_norm(line) == target {
                        excluded = true;
                    }
                }
                Some((k, v)) => {
                    let k = sysctl_norm(k);
                    let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
                    if k.contains(['*', '?']) {
                        if glob_match(&k, &target) {
                            globbed = Some((v, f.clone()));
                        }
                    } else if k == target {
                        explicit = Some((v, f.clone()));
                    }
                }
            }
        }
    }
    // The last explicit assignment beats any glob; a glob only counts when no -key line
    // excluded this key.
    explicit.or(if excluded { None } else { globbed })
}

/// Every sysctl.d assignment, read once (for looking up many keys): explicit ones by key, glob
/// patterns in order, keys a `-key` line excludes from globs. `vendor_only` keeps just the files
/// the distribution's packages ship (/usr/lib/sysctl.d, /lib/sysctl.d): its defaults.
#[derive(Default)]
pub struct SysctlBoot {
    /// Explicit assignments: key to (value, file); a later file's replaces an earlier one's.
    explicit: HashMap<String, (String, String)>,
    /// Glob assignments (pattern, value, file), in the order read; the last match wins.
    globs: Vec<(String, String, String)>,
    /// Keys a `-key` line keeps out of the globs.
    excluded: HashSet<String>,
}

impl SysctlBoot {
    /// Read the sysctl.d files (only the distribution's with `vendor_only`).
    pub fn read(ctx: &Ctx, vendor_only: bool) -> SysctlBoot {
        let mut b = SysctlBoot::default();
        // The distribution's files on their own: a same-named file in /etc (how an admin overrides
        // one) doesn't hide the default it overrides.
        let files = if vendor_only {
            let mut by_name: BTreeMap<String, String> = BTreeMap::new();
            for dir in ["/usr/lib/sysctl.d", "/lib/sysctl.d"] {
                for n in ctx.list(dir).into_iter().filter(|n| n.ends_with(".conf")) {
                    by_name.entry(n.clone()).or_insert_with(|| format!("{dir}/{n}"));
                }
            }
            by_name.into_values().collect()
        } else {
            sysctl_files(ctx)
        };
        for f in files {
            let Some(text) = ctx.file(&f) else { continue };
            for raw in text.lines() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                let (neg, line) = match line.strip_prefix('-') {
                    Some(rest) => (true, rest),
                    None => (false, line),
                };
                match line.split_once('=') {
                    None if neg => {
                        b.excluded.insert(sysctl_norm(line));
                    }
                    None => {}
                    Some((k, v)) => {
                        let k = sysctl_norm(k);
                        let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
                        if k.contains(['*', '?']) {
                            b.globs.push((k, v, f.clone()));
                        } else {
                            b.explicit.insert(k, (v, f.clone()));
                        }
                    }
                }
            }
        }
        b
    }

    /// The value set for `key` (dotted, as /proc/sys names it) and the file; as
    /// [`sysctl_persisted`] decides it.
    pub fn get(&self, key: &str) -> Option<(String, String)> {
        let k = sysctl_norm(key);
        if let Some(e) = self.explicit.get(&k) {
            return Some(e.clone());
        }
        if self.excluded.contains(&k) {
            return None;
        }
        self.globs.iter().rev().find(|(p, _, _)| glob_match(p, &k)).map(|(_, v, f)| (v.clone(), f.clone()))
    }
}

/// Whether /proc/sys is writable here. Containers usually mount it read-only, and then only
/// the host can change kernel parameters.
fn proc_sys_writable(ctx: &Ctx, key: &str) -> bool {
    if ctx.is_fake() {
        return true;
    }
    let p = ctx.root.p(&sysctl_path(key));
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else { return false };
    // SAFETY: zeroed statvfs is a valid out-parameter; c is NUL-terminated.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0) && st.f_flag & libc::ST_RDONLY == 0
}

/// The interfaces that still do what `key` (net.ipv6.conf.all.accept_redirects or accept_ra)
/// turns off, with the value each has. For these two the kernel reads only the interface's own
/// value: writing all or default changes no interface that exists already
/// (Documentation/networking/ip-sysctl.rst; rt6_do_redirect in net/ipv6/route.c, ipv6_accept_ra
/// in include/net/ipv6.h). One that forwards takes no redirects, and advertisements only at 2;
/// one with IPv6 off takes neither.
fn ipv6_interfaces_on(ctx: &Ctx, key: &str) -> Vec<(String, String)> {
    let Some(name) = key.strip_prefix("net.ipv6.conf.all.").filter(|n| matches!(*n, "accept_redirects" | "accept_ra")) else { return Vec::new() };
    let dir = "/proc/sys/net/ipv6/conf";
    let get = |i: &str, n: &str| ctx.root.read_string(&format!("{dir}/{i}/{n}")).map(|s| s.trim().to_string()).unwrap_or_default();
    ctx.root
        .list(dir)
        .into_iter()
        .filter(|i| !matches!(i.as_str(), "all" | "default" | "lo"))
        .map(|i| (get(&i, name), i))
        .filter(|(v, i)| !v.is_empty() && v != "0" && get(i, "disable_ipv6") != "1" && (get(i, "forwarding") != "1" || (name == "accept_ra" && v == "2")))
        .map(|(v, i)| (i, v))
        .collect()
}

/// One interface's own form of a net.ipv6.conf.all key, with slashes where the interface's name
/// has a dot (eth0.100): sysctl(8) and sysctl.d(5) both read it so.
fn interface_key(key: &str, iface: &str) -> String {
    if iface.contains('.') { key.replace('.', "/").replace("/conf/all/", &format!("/conf/{iface}/")) } else { key.replace(".conf.all.", &format!(".conf.{iface}.")) }
}

/// Each key now (/proc/sys) and at boot (sysctl.d): pass when both are right or the default is
/// right and nothing overrides it, warn when now and boot disagree, fail when the value in
/// effect is wrong and the boot configuration doesn't put it right either.
fn detect_sysctl(ctx: &Ctx, keys: &[&str], want: Want) -> Finding {
    let mut status = Status::Pass;
    let mut items = Vec::new();
    let (mut missing, mut hosted) = (0, 0);
    for key in keys {
        let Some(rt) = sysctl_runtime(ctx, key) else {
            missing += 1;
            continue;
        };
        // A read-only /proc/sys in a container: the host decides, so the key isn't judged here.
        if ctx.in_container && !proc_sys_writable(ctx, key) {
            hosted += 1;
            continue;
        }
        let pers = sysctl_persisted(ctx, key);
        let w = want.describe();
        // (is the value now right?, what sysctl.d sets at boot): a value set only at runtime is lost
        // at the next reboot, and a good boot value that isn't in effect was changed after boot.
        let (st, msg) = match (want.ok(&rt), &pers) {
            (true, None) => (Status::Pass, format!("{key} = {rt} (default, not pinned in sysctl.d)")),
            (true, Some((v, f))) if want.ok(v) => (Status::Pass, format!("{key} = {rt} (set in {f})")),
            (true, Some((v, f))) => (Status::Warn, format!("{key} = {rt} now, but {f} sets {v} at boot")),
            (false, Some((v, f))) if want.ok(v) => (Status::Warn, format!("{key} = {rt}, although {f} sets {v}: changed after boot")),
            (false, Some((v, f))) => (Status::Fail, format!("{key} = {rt}, want {w} ({f} sets {v})")),
            (false, None) => (Status::Fail, format!("{key} = {rt}, want {w}")),
        };
        status = worst(status, st);
        items.push(msg);
        for (i, v) in ipv6_interfaces_on(ctx, key) {
            status = worst(status, Status::Fail);
            items.push(format!("{} = {v}, want {w}: the kernel goes by each interface's own value", interface_key(key, &i)));
        }
    }
    if items.is_empty() {
        return if hosted > 0 {
            Finding::na("kernel parameters belong to the container host (read-only here)")
        } else {
            Finding::na(format!("{} not present in this kernel", if missing > 1 { "parameters" } else { "parameter" }))
        };
    }
    let detail = if items.len() == 1 {
        items[0].clone()
    } else {
        // Counted from the messages above: the ones that want something, or disagree with the boot
        // value.
        let bad = items.iter().filter(|i| i.contains("want") || i.contains(" now, but") || i.contains("changed after boot")).count();
        if bad == 0 { format!("all {} settings ok", items.len()) } else { format!("{bad} of {} settings need attention", items.len()) }
    };
    Finding::new(status, detail).items(items)
}

/// The KEY = VALUE lines of one sysctl.d file, without comments and blank lines.
fn parse_sysctl_file(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .collect()
}

/// Pin each key in ctrlpanel's sysctl.d file and set it now. A key that is right now and at
/// boot is left out. A ONE_WAY key is set with `sysctl -w`, which no rollback can undo; with a
/// read-only /proc/sys only the file changes. The file is rewritten whole, with every key it
/// held before.
fn fix_sysctl(ctx: &Ctx, keys: &[&str], want: Want, set: &str) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let before = parse_sysctl_file(&ctx.file(SYSCTL_FILE).unwrap_or_default());
    let mut entries = before.clone();
    for key in keys {
        let Some(rt) = sysctl_runtime(ctx, key) else { continue };
        let writable = proc_sys_writable(ctx, key);
        if ctx.in_container && !writable {
            continue;
        }
        for (i, v) in ipv6_interfaces_on(ctx, key) {
            let k = interface_key(key, &i);
            // an interface that is there before systemd-sysctl runs (from the initramfs) misses
            // `default`; its own line is applied when udev announces it (99-systemd.rules)
            if ctx.exists(&format!("/sys/class/net/{i}/device")) {
                entries.insert(k.clone(), set.to_string());
            }
            if !writable {
                continue;
            }
            plan.steps.push(if k.contains('/') {
                let sysctl = ctx.bin("sysctl");
                Step::run_undo(&[&sysctl, "-w", &format!("{k}={set}")], &[&sysctl, "-w", &format!("{k}={v}")])
            } else {
                Step::Sysctl { key: k, value: set.to_string() }
            });
        }
        // Nothing set at boot (so the default applies), or a good boot value.
        let pers_ok = sysctl_persisted(ctx, key).is_none_or(|(v, _)| want.ok(&v));
        if want.ok(&rt) && pers_ok {
            continue;
        }
        // Pinned in the file whenever now or boot is wrong; the running value changes only if it is
        // wrong too.
        entries.insert(key.to_string(), set.to_string());
        if want.ok(&rt) {
            continue;
        }
        if !writable {
            plan.notes.push(format!("{key}: /proc/sys is read-only here, so only the boot-time value changes"));
        } else if one_way(key, set) {
            plan.steps.push(Step::Run { argv: owned(&[&ctx.bin("sysctl"), "-w", &format!("{key}={set}")]), undo: None });
            plan.notes.push(format!("{key} = {set} can't be switched back until the next reboot; a rollback restores only the file"));
        } else {
            plan.steps.push(Step::Sysctl { key: key.to_string(), value: set.to_string() });
        }
    }
    if entries == before && plan.steps.is_empty() {
        return Err("nothing to change".into());
    }
    let mut content = String::from(
        "# Managed by ctrlpanel: kernel hardening settings from `ctrlpanel fix`.\n\
         # The name sorts after the distro defaults (99-zz-), so these values win at boot.\n\
         # Delete a line, or roll the change back in ctrlpanel, to return to the default.\n",
    );
    content.push_str(&sysctl_lines(&entries));
    plan.steps.insert(0, Step::Write { path: SYSCTL_FILE.into(), content: content.clone(), mode: 0o644 });
    // Make sure nothing applied later at boot overrides the new file.
    ctx.overlay.borrow_mut().insert(SYSCTL_FILE.into(), content);
    for key in keys {
        if let Some((v, f)) = sysctl_persisted(ctx, key)
            && f != SYSCTL_FILE
            && entries.contains_key(*key)
        {
            plan.notes.push(format!("{f} is applied later at boot and sets {key} = {v}; change it there too"));
        }
    }
    Ok(plan)
}

/// ctrlpanel's file for kernel parameters set by hand (Kernel › sysctl). It sorts after the
/// hardening file, so a value chosen by hand wins at boot.
pub const SYSCTL_CUSTOM: &str = "/etc/sysctl.d/99-zzz-ctrlpanel-custom.conf";

/// Set one kernel parameter now and, with `persist`, at boot too (in [`SYSCTL_CUSTOM`]).
/// The same rules as the hardening fixes: a ONE_WAY key can't be switched back until a reboot,
/// a read-only /proc/sys only gets the file, and a file applied later at boot is named.
pub fn set_sysctl_plan(ctx: &Ctx, key: &str, value: &str, persist: bool) -> Result<Plan, String> {
    let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err("give a value: what sysctl prints for it, several numbers separated by spaces".into());
    }
    let Some(now) = sysctl_runtime(ctx, key) else { return Err(format!("{key} isn't a kernel parameter here")) };
    let mut plan = Plan::new(format!("Set {key} = {value}{}", if persist { " (now and at boot)" } else { " (until reboot)" }), "kernel");
    if now.split_whitespace().collect::<Vec<_>>().join(" ") != value {
        if !proc_sys_writable(ctx, key) {
            plan.notes.push(format!("{key}: /proc/sys is read-only here, so only the boot-time value changes"));
        } else if one_way(key, &value) {
            plan.steps.push(Step::Run { argv: owned(&[&ctx.bin("sysctl"), "-w", &format!("{key}={value}")]), undo: None });
            plan.notes.push(format!("{key} = {value} can't be switched back until the next reboot; a rollback restores only the file"));
        } else {
            plan.steps.push(Step::Sysctl { key: key.to_string(), value: value.clone() });
        }
    }
    if persist {
        let mut entries = parse_sysctl_file(&ctx.file(SYSCTL_CUSTOM).unwrap_or_default());
        entries.insert(key.to_string(), value.clone());
        let mut content = String::from(
            "# Managed by ctrlpanel: kernel parameters set in Kernel > sysctl or Tuning.\n\
             # The name sorts last (99-zzz-), so these values win at boot.\n\
             # Delete a line, or roll the change back in ctrlpanel, to return to the default.\n",
        );
        content.push_str(&sysctl_lines(&entries));
        plan.steps.insert(0, Step::Write { path: SYSCTL_CUSTOM.into(), content, mode: 0o644 });
    } else if let Some((v, f)) = sysctl_persisted(ctx, key) {
        plan.notes.push(format!("{f} sets {key} = {v} at boot, so this lasts until the next reboot"));
    }
    if plan.steps.is_empty() {
        return Err(format!("{key} is {value} already"));
    }
    Ok(plan)
}

// ------------------------------------------------------------------------------- sshd

/// The effective sshd settings, keywords in lower case.
pub struct Sshd {
    /// Keyword to value. A keyword that `sshd -T` prints more than once (port, listenaddress,
    /// hostkey...) has its values joined with commas.
    pub values: HashMap<String, String>,
    /// Set when the values were read from the config files instead of `sshd -T`: they include
    /// OpenSSH defaults and may miss files only root can read. Says why.
    pub approximate: Option<String>,
}

/// OpenSSH's own defaults (sshd_config(5)) for the keywords the checks read. Used only when
/// `sshd -T` can't run and the files don't set the keyword.
const SSHD_DEFAULTS: [(&str, &str); 19] = [
    ("permitrootlogin", "prohibit-password"),
    ("permitemptypasswords", "no"),
    ("x11forwarding", "no"),
    ("maxauthtries", "6"),
    ("logingracetime", "120"),
    ("clientaliveinterval", "0"),
    ("clientalivecountmax", "3"),
    ("ignorerhosts", "yes"),
    ("hostbasedauthentication", "no"),
    ("loglevel", "INFO"),
    ("maxstartups", "10:30:100"),
    ("maxsessions", "10"),
    ("gssapiauthentication", "no"),
    ("permituserenvironment", "no"),
    ("passwordauthentication", "yes"),
    ("port", "22"),
    ("disableforwarding", "no"),
    ("usepam", "no"),
    ("banner", "none"),
];

/// The OpenSSH server is installed: its configuration or its binary is there.
fn sshd_installed(ctx: &Ctx) -> bool {
    ctx.exists("/etc/ssh/sshd_config") || ctx.exists("/usr/sbin/sshd")
}

/// A connection no Match block is likely to be about, for `sshd -T -C` (sshd(8)): addresses from
/// the documentation range, a user there isn't.
const NOBODY: &str = "user=ctrlpanel-nobody,host=ctrlpanel.invalid,addr=192.0.2.1,laddr=192.0.2.2,lport=1";

/// The command that prints the settings in effect. `sshd -T` alone answers for no connection at
/// all, and stops at a `Match LocalPort` or LocalAddress, which asks for one.
fn sshd_test(ctx: &Ctx) -> Vec<String> {
    let sshd = ctx.bin("sshd");
    let o = ctx.cmd(&[&sshd, "-T"]);
    if !o.ok() && o.err.contains("not in connection test specification") { owned(&[&sshd, "-T", "-C", NOBODY]) } else { owned(&[&sshd, "-T"]) }
}

/// The settings in `sshd -T`'s output, several lines of one keyword joined with commas.
fn sshd_output(out: &str) -> HashMap<String, String> {
    let mut values: HashMap<String, String> = HashMap::new();
    for (k, v) in out.lines().filter_map(|l| l.trim().split_once(' ')) {
        let add = |e: &mut String| {
            e.push(',');
            e.push_str(v.trim());
        };
        values.entry(k.to_ascii_lowercase()).and_modify(add).or_insert_with(|| v.trim().to_string());
    }
    values
}

/// The global section's settings read from the files, after the unit's -o options, which win.
fn sshd_from_files(ctx: &Ctx) -> HashMap<String, String> {
    let mut values = HashMap::new();
    for o in sshd_unit_options(ctx).iter().filter(|o| *o != "-o") {
        if let Some((k, v)) = sshd_setting(o) {
            values.entry(k).or_insert(v);
        }
    }
    parse_sshd_file(ctx, "/etc/ssh/sshd_config", &mut values, 0);
    values
}

/// Prefer `sshd -T` (root only): the effective configuration, after Includes, defaults and
/// compiled-in settings. Otherwise approximate it from the files plus SSHD_DEFAULTS, and say
/// why it is approximate.
fn sshd_effective(ctx: &Ctx) -> Result<Sshd, String> {
    if !sshd_installed(ctx) {
        return Err("not installed".into());
    }
    let mut why = "run as root for the effective value".to_string();
    if ctx.is_root {
        // sshd -T as root needs its privilege-separation directory, which systemd creates as
        // RuntimeDirectory= when the service starts. A socket-activated sshd that hasn't run
        // yet (Ubuntu 22.10+) lacks it, so create it the same way: empty, 0755, on tmpfs.
        if !ctx.is_fake() && !ctx.exists("/run/sshd") && std::fs::create_dir("/run/sshd").is_ok() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions("/run/sshd", std::fs::Permissions::from_mode(0o755));
        }
        // with the options its unit gives it: -o on the command line wins over every file
        let run = |argv: Vec<String>| ctx.cmd(&[argv, sshd_unit_options(ctx)].concat().iter().map(String::as_str).collect::<Vec<_>>());
        let test = sshd_test(ctx);
        let made_up = test.len() > 2;
        let mut o = run(test);
        // sshd -T loads the host keys and stops without them. Arch generates them when sshd
        // first starts (sshdgenkeys.service), so an sshd that hasn't run yet has none. sshd -G
        // (sshd(8): "Parse and print configuration file") prints the same configuration without
        // loading them, where this OpenSSH has it.
        let no_keys = |o: &Output| o.err.contains("no hostkeys available") || o.out.contains("no hostkeys available");
        if !o.ok() && no_keys(&o) {
            let g = run(vec![ctx.bin("sshd"), "-G".into()]);
            if g.ok() {
                o = g;
            }
        }
        if o.ok() {
            let mut values = sshd_output(&o.out);
            if made_up {
                // a block may be about the made-up connection after all (`Match User *,!root`):
                // what one sets is read from the global section
                let files = sshd_from_files(ctx);
                for m in sshd_matched(ctx) {
                    let default = SSHD_DEFAULTS.iter().find(|(k, _)| *k == m.key).map(|(_, v)| v.to_string());
                    match files.get(&m.key).cloned().or(default) {
                        Some(v) => values.insert(m.key, v),
                        None => values.remove(&m.key),
                    };
                }
            }
            return Ok(Sshd { values, approximate: None });
        }
        // Any other failure means the configuration itself is broken: report that rather than guess
        // from the files.
        if !o.err.contains("privilege separation") && !no_keys(&o) {
            return Err(format!("sshd -T failed: {}", o.reason()));
        }
        why = format!("sshd -T failed: {}", o.reason());
    }
    let mut values = sshd_from_files(ctx);
    for (k, v) in SSHD_DEFAULTS {
        values.entry(k.to_string()).or_insert_with(|| v.to_string());
    }
    Ok(Sshd { values, approximate: Some(why) })
}

/// The -o options the SSH server's unit starts it with (`-o`, `Keyword=value`, ...), with the
/// variables in ExecStart= taken from its Environment= and EnvironmentFile=: Debian's SSHD_OPTS in
/// /etc/default/ssh, the RHEL family's OPTIONS in /etc/sysconfig/sshd. -f (another configuration
/// file) is among them.
fn sshd_unit_options(ctx: &Ctx) -> Vec<String> {
    use crate::sys::firewall::shell_words;
    let text = ctx.cmd(&["systemctl", "cat", "--", &ssh_unit(ctx)]).out;
    let (mut exec, mut vars) = (String::new(), HashMap::new());
    for l in persist::unit_lines(&text) {
        let Some((k, v)) = l.trim().split_once('=') else { continue };
        match k.trim() {
            // an empty one takes back what came before it; otherwise the last file's counts
            "ExecStart" => exec = v.trim().to_string(),
            "Environment" => vars.extend(shell_words(v).iter().filter_map(|w| w.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string()))),
            "EnvironmentFile" => {
                for l in ctx.file(v.trim().trim_start_matches('-')).unwrap_or_default().lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])) {
                    if let Some((k, v)) = l.split_once('=') {
                        vars.insert(k.trim().to_string(), v.trim().trim_matches(['"', '\'']).to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let words = shell_words(&exec).into_iter().flat_map(|w| match w.strip_prefix('$') {
        Some(v) => shell_words(vars.get(v.trim_matches(['{', '}'])).map_or("", String::as_str)),
        None => vec![w],
    });
    let mut out: Vec<String> = Vec::new();
    let mut flag = None;
    for w in words {
        if let Some(f) = flag.take() {
            out.extend([f, w]);
        } else if w == "-o" || w == "-f" {
            flag = Some(w);
        } else if let Some(v) = w.strip_prefix("-o").or(w.strip_prefix("-f")) {
            out.extend([w[..2].to_string(), v.to_string()]);
        }
    }
    out
}

/// Why nothing written for `key` counts, whatever the value: the SSH server's unit sets it on its command
/// line, which wins over every file, or starts it with other files than /etc/ssh/sshd_config. With the
/// value it sets there.
pub(crate) fn sshd_unit_decides(ctx: &Ctx, key: &str) -> Option<(Option<String>, String)> {
    let options = sshd_unit_options(ctx);
    let cat = || format!("(systemctl cat {})", ssh_unit(ctx));
    let set = options.iter().filter_map(|o| sshd_setting(o)).find(|(k, _)| k.eq_ignore_ascii_case(key));
    if let Some((_, v)) = set {
        return Some((Some(v), format!("the SSH server's unit sets {key} on its command line {}, which wins over every file: change it there", cat())));
    }
    let file = options.chunks(2).find_map(|o| if let [f, v] = o { (f == "-f" && v != "/etc/ssh/sshd_config").then_some(v) } else { None })?;
    Some((None, format!("the SSH server's unit starts it with {} {}, so /etc/ssh/sshd_config doesn't count: change it there", crate::util::sanitize(file), cat())))
}

/// A keyword, in lower case, and its value: they are separated by whitespace or = (sshd_config(5)),
/// a comment may follow, and quotes around the value are dropped. None for a line with neither.
fn sshd_setting(l: &str) -> Option<(String, String)> {
    let l = l.trim();
    if l.starts_with('#') {
        return None;
    }
    let i = l.find(|c: char| c.is_whitespace() || c == '=')?;
    let v = l[i + 1..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    // a # starts a comment where a word would, outside quotes (argv_split in OpenSSH's misc.c)
    let (mut quoted, mut blank) = (false, true);
    let end = v.find(|c: char| {
        let comment = c == '#' && blank && !quoted;
        quoted ^= c == '"';
        blank = c.is_whitespace();
        comment
    });
    let v = v[..end.unwrap_or(v.len())].trim();
    Some((l[..i].to_ascii_lowercase(), v.trim_matches('"').to_string()))
}

/// The files an Include names, in the order sshd reads them: relative paths are under /etc/ssh,
/// matches in sorted order.
fn sshd_includes(ctx: &Ctx, v: &str) -> Vec<String> {
    v.split_whitespace()
        .flat_map(|pat| {
            let pat = pat.trim_matches('"');
            let mut files = ctx.glob(&if pat.starts_with('/') { pat.to_string() } else { format!("/etc/ssh/{pat}") });
            files.sort();
            files
        })
        .collect()
}

/// Read the global section the way sshd does: the first value of each keyword wins, Include is
/// followed in place, and a Match ends the global settings of its own file only: an included file
/// doesn't "clobber the containing file's Match state" (process_server_config_line in
/// <https://github.com/openssh/openssh-portable/blob/master/servconf.c>). Includes nest at most 4
/// deep here.
fn parse_sshd_file(ctx: &Ctx, path: &str, map: &mut HashMap<String, String>, depth: usize) {
    if depth > 4 {
        return;
    }
    for (k, v) in ctx.file(path).unwrap_or_default().lines().filter_map(sshd_setting) {
        match k.as_str() {
            // What follows a Match applies only to some connections.
            "match" => return,
            "include" => {
                for f in sshd_includes(ctx, &v) {
                    parse_sshd_file(ctx, &f, map, depth + 1);
                }
            }
            // The first value wins.
            _ => {
                map.entry(k).or_insert(v);
            }
        }
    }
}

/// A setting inside a Match block.
pub(crate) struct Matched {
    /// FILE:LINE of the setting.
    pub place: String,
    /// The Match line's criteria.
    pub criteria: String,
    /// The keyword, in lower case, and its value.
    pub key: String,
    pub value: String,
}

impl Matched {
    /// The block applies to every connection: `Match all`, `Match User *`, `Match Address
    /// 0.0.0.0/0`. Every criterion must (they are combined with and).
    pub(crate) fn everyone(&self) -> bool {
        let c = self.criteria.to_ascii_lowercase().replace('=', " ");
        let w: Vec<&str> = c.split_whitespace().collect();
        w == ["all"] || (!w.is_empty() && w.len().is_multiple_of(2) && w.chunks(2).all(|p| !p[1].contains('!') && p[1].split(',').any(|v| matches!(v, "*" | "0.0.0.0/0" | "*.*.*.*"))))
    }
}

/// Every setting inside a Match block, in the main file and the ones it includes. `sshd -T`
/// answers for a connection no block matches, so what they loosen has to be read here.
pub(crate) fn sshd_matched(ctx: &Ctx) -> Vec<Matched> {
    fn walk(ctx: &Ctx, path: &str, outer: &str, depth: usize, out: &mut Vec<Matched>) {
        if depth > 4 {
            return;
        }
        let mut criteria = outer.to_string();
        for (i, l) in ctx.file(path).unwrap_or_default().lines().enumerate() {
            let Some((k, v)) = sshd_setting(l) else { continue };
            match k.as_str() {
                "match" => criteria = v,
                "include" => {
                    for f in sshd_includes(ctx, &v) {
                        walk(ctx, &f, &criteria, depth + 1, out);
                    }
                }
                _ if !criteria.is_empty() => out.push(Matched { place: format!("{path}:{}", i + 1), criteria: criteria.clone(), key: k, value: v }),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(ctx, "/etc/ssh/sshd_config", "", 0, &mut out);
    out
}

/// Settings in Match blocks that don't satisfy `want`, as "FILE:LINE: Match CRITERIA sets KEY
/// VALUE", and whether one of them is for everyone.
fn sshd_loosened(ctx: &Ctx, key: &str, want: Want) -> (Vec<String>, bool) {
    let v: Vec<Matched> = sshd_matched(ctx).into_iter().filter(|m| m.key.eq_ignore_ascii_case(key) && !want.ok(&m.value)).collect();
    (v.iter().map(|m| format!("{}: Match {} sets {key} {}", m.place, m.criteria, m.value)).collect(), v.iter().any(Matched::everyone))
}

/// One keyword's effective value against what the check wants, and what Match blocks make of it:
/// one that loosens it for some connections is a warning, for all of them a failure. A value read
/// from the files is marked as approximate.
fn detect_sshd(ctx: &Ctx, key: &str, want: Want) -> Finding {
    let s = match ctx.sshd() {
        Ok(s) => s,
        Err(e) if e == "not installed" => return Finding::na("the OpenSSH server is not installed"),
        Err(e) => return Finding::error(e.clone()),
    };
    let lk = key.to_ascii_lowercase();
    let suffix = s.approximate.as_ref().map(|w| format!(" (from the config files; {w})")).unwrap_or_default();
    match s.values.get(&lk) {
        Some(v) if want.ok(v) => match sshd_loosened(ctx, key, want) {
            (l, _) if l.is_empty() => Finding::pass(format!("{key} {v}{suffix}")),
            (l, true) => Finding::fail(format!("{key} {v}, but a Match block changes it for every connection{suffix}")).items(l),
            (l, false) => Finding::warn(format!("{key} {v}, but a Match block changes it for some connections{suffix}")).items(l),
        },
        Some(v) => Finding::fail(format!("{key} {v}, want {}{suffix}", want.describe())),
        None => Finding::error(format!("sshd didn't report {key}")),
    }
}

/// No algorithm on the weak list may be enabled. The default lists depend on how OpenSSH was
/// built, so without `sshd -T` this can't be judged.
fn detect_algos(ctx: &Ctx, key: &str, weak: &[&str]) -> Finding {
    let s = match ctx.sshd() {
        Ok(s) => s,
        Err(e) if e == "not installed" => return Finding::na("the OpenSSH server is not installed"),
        Err(e) => return Finding::error(e.clone()),
    };
    let lk = key.to_ascii_lowercase();
    let Some(list) = s.values.get(&lk) else {
        return Finding::error(format!("needs root: the default {key} list depends on the OpenSSH build (sshd -T)"));
    };
    let algos: Vec<&str> = list.split(',').map(str::trim).filter(|a| !a.is_empty()).collect();
    let bad: Vec<String> = algos.iter().filter(|a| weak.contains(a)).map(|a| a.to_string()).collect();
    if bad.is_empty() {
        Finding::pass(format!("{} {key} enabled, none on the weak list", algos.len())).items(algos.iter().map(|a| a.to_string()).collect())
    } else {
        Finding::fail(format!("weak {key} enabled: {}", bad.join(", "))).items(bad)
    }
}

/// ctrlpanel's sshd drop-in. The 01- prefix makes it the first file sshd reads from
/// sshd_config.d, so its values win.
pub const SSHD_DROPIN: &str = "/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf";
/// The markers of the managed block at the top of sshd_config, for a main file that doesn't
/// include sshd_config.d.
const BLOCK_BEGIN: &str = "# BEGIN ctrlpanel-hardening";
/// The end marker of that block.
const BLOCK_END: &str = "# END ctrlpanel-hardening";

/// Does sshd_config include sshd_config.d before any Match block?
fn sshd_uses_dropins(main: &str) -> bool {
    for line in main.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut w = l.split_whitespace();
        let k = w.next().unwrap_or("").to_ascii_lowercase();
        // An Include after a Match would only apply within that Match block.
        if k == "match" {
            return false;
        }
        if k == "include" && w.any(|p| p.contains("sshd_config.d")) {
            return true;
        }
    }
    false
}

/// The managed settings as `Keyword value` lines: the existing ones kept, those given replaced
/// (keywords compared ignoring case) or appended.
fn merge_kv(existing: &str, settings: &[(&str, String)]) -> Vec<String> {
    let mut kv: Vec<(String, String)> = existing
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once(char::is_whitespace).map(|(k, v)| (k.to_string(), v.trim().to_string())))
        .collect();
    for (k, v) in settings {
        match kv.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
            Some(e) => e.1 = v.clone(),
            None => kv.push((k.to_string(), v.clone())),
        }
    }
    kv.into_iter().map(|(k, v)| format!("{k} {v}")).collect()
}

/// Split sshd_config into the managed block's lines and everything else.
fn split_block(main: &str) -> (String, String) {
    let mut inside = false;
    let (mut block, mut rest) = (String::new(), String::new());
    for line in main.lines() {
        if line.starts_with(BLOCK_BEGIN) {
            inside = true;
        } else if line.starts_with(BLOCK_END) {
            inside = false;
        } else if inside {
            block.push_str(line);
            block.push('\n');
        } else {
            rest.push_str(line);
            rest.push('\n');
        }
    }
    (block, rest)
}

/// Where the managed settings go: a drop-in that sorts first in sshd_config.d when the main
/// file includes that directory, otherwise a marked block at the very top of sshd_config
/// (sshd uses the first value it reads for each keyword).
fn sshd_managed_content(ctx: &Ctx, settings: &[(&str, String)]) -> Result<(String, String, u32), String> {
    let main = ctx.file("/etc/ssh/sshd_config").ok_or("can't read /etc/ssh/sshd_config")?;
    if sshd_uses_dropins(&main) {
        let body = merge_kv(&ctx.file(SSHD_DROPIN).unwrap_or_default(), settings);
        let content = format!(
            "# Managed by ctrlpanel (hardening fixes and system settings). sshd uses the first value it reads for each\n\
             # keyword and this file sorts first in sshd_config.d, so these settings win.\n{}\n",
            body.join("\n")
        );
        Ok((SSHD_DROPIN.into(), content, 0o600))
    } else {
        let (block, rest) = split_block(&main);
        let body = merge_kv(&block, settings);
        let content = format!("{BLOCK_BEGIN} (managed by ctrlpanel; keep it at the top: sshd uses the first value it reads)\n{}\n{BLOCK_END}\n{rest}", body.join("\n"));
        // The main file keeps its mode.
        let mode = ctx.root.stat("/etc/ssh/sshd_config").map_or(0o600, |m| m.mode);
        Ok(("/etc/ssh/sshd_config".into(), content, mode))
    }
}

/// How sshd is made to read a new configuration: `try-reload-or-restart`, or `try-restart`
/// while its socket listens (socket activation). There a reload takes sshd down: on SIGHUP it
/// re-executes, tries to bind the port the socket holds and exits (Debian 12's openssh-server
/// 9.2p1 with its ssh.socket). Restarted, it takes the socket's descriptor again, and open
/// sessions stay (the unit has KillMode=process). `try-` leaves an sshd that isn't running
/// alone: the next connection starts it with the new file.
pub fn ssh_apply_verb(ctx: &Ctx, unit: &str) -> &'static str {
    let sock = format!("{}.socket", unit.trim_end_matches(".service"));
    if ctx.cmd(&["systemctl", "is-active", "--", &sock]).out.trim() == "active" { "try-restart" } else { "try-reload-or-restart" }
}

/// The SSH server's unit: the family's usual name (ssh.service on Debian, sshd.service
/// elsewhere) if it is loaded, else the other name if that one is, else the usual name.
pub fn ssh_unit(ctx: &Ctx) -> String {
    let pref = format!("{}.service", ctx.family.ssh_unit());
    let other = if pref == "ssh.service" { "sshd.service" } else { "ssh.service" };
    for u in [pref.as_str(), other] {
        if ctx.cmd(&["systemctl", "show", "-p", "LoadState", "--value", u]).out.trim() == "loaded" {
            return u.to_string();
        }
    }
    pref
}

/// Settings are (canonical keyword, value). Validated with `sshd -t`, verified with `sshd -T`,
/// then sshd is reloaded; open sessions survive a reload.
pub fn fix_sshd(ctx: &Ctx, settings: &[(&str, String)]) -> Result<Plan, String> {
    if !sshd_installed(ctx) {
        return Err("the OpenSSH server is not installed".into());
    }
    // sshd -t loads the host keys, which some distributions (Arch) make when the server first starts
    if let Ok(s) = ctx.sshd()
        && let Some(keys) = s.values.get("hostkey").filter(|k| !k.is_empty())
        && !keys.split(',').any(|k| ctx.exists(k))
    {
        return Err("the SSH server has no host keys yet, so its configuration can't be checked: start it once (it makes them), then change its settings".into());
    }
    // (the value it has there already needs no file)
    if let Some(why) = settings.iter().find_map(|(k, v)| sshd_unit_decides(ctx, k).filter(|(set, _)| set.as_ref() != Some(v)).map(|(_, why)| why)) {
        return Err(why);
    }
    // Limiting root logins first makes sure that somebody can still log in and become root.
    if let Some((_, v)) = settings.iter().find(|(k, _)| k.eq_ignore_ascii_case("PermitRootLogin")) {
        admins::root_guard(ctx, v)?;
    }
    let (path, content, mode) = sshd_managed_content(ctx, settings)?;
    let mut plan = sshd_write_plan(ctx, Step::Write { path, content, mode });
    // Each setting must then be the effective one: an earlier file or a Match block could still
    // win, or an option the unit starts the server with, so it is asked with those.
    for (k, v) in settings {
        let mut argv = [sshd_test(ctx), sshd_unit_options(ctx)].concat();
        if v.eq_ignore_ascii_case("prohibit-password") {
            // most releases still print the old name of this value (servconf.c), some the new one
            argv.splice(0..0, owned(&["sh", "-c", "\"$@\" | sed s/without-password/prohibit-password/", "sh"]));
        }
        plan.steps.push(Step::Verify { argv, expect: format!("{} {v}", k.to_ascii_lowercase()) });
    }
    Ok(plan)
}

/// Write (or remove) the managed file, check it with `sshd -t` and have sshd read it.
fn sshd_write_plan(ctx: &Ctx, write: Step) -> Plan {
    let sshd = ctx.bin("sshd");
    let mut plan = Plan::default();
    // sshd -t and -T need the privilege separation directory (see sshd_effective).
    if !ctx.exists("/run/sshd") {
        plan.steps.push(Step::Mkdir { path: "/run/sshd".into(), mode: 0o755 });
    }
    plan.steps.push(write);
    plan.steps.push(Step::Check { argv: vec![sshd, "-t".into()] });
    let unit = ssh_unit(ctx);
    plan.after.push(vec!["systemctl".into(), ssh_apply_verb(ctx, &unit).into(), unit]);
    plan.notes.push("open SSH sessions stay connected through the reload; open a second session and log in before closing this one".into());
    plan
}

/// Take a keyword out of the managed settings again: another file's value or sshd's default applies.
pub fn unset_sshd(ctx: &Ctx, key: &str) -> Result<Plan, String> {
    let main = ctx.file("/etc/ssh/sshd_config").ok_or("can't read /etc/ssh/sshd_config")?;
    let without = |t: &str| t.lines().filter(|l| !l.split_whitespace().next().is_some_and(|k| k.eq_ignore_ascii_case(key))).map(|l| format!("{l}\n")).collect::<String>();
    let has = |t: &str| t.lines().any(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty());
    let write = if sshd_uses_dropins(&main) {
        let text = without(&ctx.file(SSHD_DROPIN).ok_or("the panel's own file doesn't set it")?);
        if has(&text) { Step::Write { path: SSHD_DROPIN.into(), content: text, mode: 0o600 } } else { Step::Remove { path: SSHD_DROPIN.into() } }
    } else {
        let (block, rest) = split_block(&main);
        let body = without(&block);
        let content = if has(&body) { format!("{BLOCK_BEGIN} (managed by ctrlpanel; keep it at the top: sshd uses the first value it reads)\n{body}{BLOCK_END}\n{rest}") } else { rest };
        Step::Write { path: "/etc/ssh/sshd_config".into(), content, mode: ctx.root.stat("/etc/ssh/sshd_config").map_or(0o600, |m| m.mode) }
    };
    Ok(sshd_write_plan(ctx, write))
}

/// The file whose value for `key` sshd uses, and whether it is the panel's own setting, in its drop-in or
/// its block at the top of sshd_config: the first that has it, before any Match block. None for a default.
pub fn sshd_set_in(ctx: &Ctx, key: &str) -> Option<(String, bool)> {
    fn first(ctx: &Ctx, path: &str, key: &str, depth: usize) -> Option<String> {
        for l in ctx.file(path)?.lines() {
            let Some((k, v)) = sshd_setting(l) else { continue };
            if k == "match" {
                return None;
            } else if k == "include" && depth < 5 {
                if let Some(f) = sshd_includes(ctx, &v).iter().find_map(|f| first(ctx, f, key, depth + 1)) {
                    return Some(f);
                }
            } else if k == key {
                return Some(path.to_string());
            }
        }
        None
    }
    let key = key.to_ascii_lowercase();
    if ctx.file("/etc/ssh/sshd_config").is_some_and(|m| split_block(&m).0.lines().filter_map(sshd_setting).any(|(k, _)| k == key)) {
        return Some(("/etc/ssh/sshd_config".into(), true));
    }
    first(ctx, "/etc/ssh/sshd_config", &key, 0).map(|f| (f.clone(), f == SSHD_DROPIN))
}

/// Refuse to take passwords away from SSH unless somebody who can become root has a key that works.
pub(crate) fn keys_guard(ctx: &Ctx) -> Result<(), String> {
    admins::keys_guard(ctx)
}

/// The groups sudo or doas lets become root, read from sudoers (with sudoers.d) and doas.conf.
pub(crate) struct RootGrants {
    /// Groups that a sudoers rule lets run any command (`%name`), or that a doas permit rule names
    /// (`:name`).
    pub groups: HashSet<String>,
    /// A `%group` line in sudoers is commented out (Arch ships `# %wheel ALL=(ALL:ALL) ALL`).
    pub commented: bool,
    /// /etc/sudoers or /etc/doas.conf could be read: without either (sudo not installed, or not
    /// root), the groups say nothing.
    pub known: bool,
}

/// The groups sudo or doas lets become root, for a note about an account that joins one (a rough
/// reading; what a fix may rely on is [`admins`]' to say). Being in wheel or sudo alone grants
/// nothing: Arch's sudoers ships its %wheel line commented out.
pub(crate) fn root_grants(ctx: &Ctx) -> RootGrants {
    let main = ctx.file(sudoers::main_file(ctx));
    let doas = ctx.file("/etc/doas.conf");
    let known = main.is_some() || doas.is_some();
    let read = sudoers::Sudoers::of(ctx).unwrap_or_default();
    let mut text = read.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n");
    // the lines commented out are looked for in the files as they are
    let mut raw = main.unwrap_or_default();
    for n in ctx.list("/etc/sudoers.d") {
        // sudo skips files in sudoers.d whose name has a dot or ends in ~ (sudoers(5), #includedir)
        let f = format!("/etc/sudoers.d/{n}");
        if !n.contains('.') && !n.ends_with('~') {
            let t = ctx.file(&f).unwrap_or_default();
            if !read.files.contains(&f) {
                text.push('\n');
                text.push_str(&t);
            }
            raw.push('\n');
            raw.push_str(&t);
        }
    }
    let mut groups = sudo_grants(&text).1;
    groups.extend(admins::doas_grants(&doas.unwrap_or_default()).1);
    let commented = raw.lines().map(str::trim).any(|l| l.strip_prefix('#').is_some_and(|r| r.trim_start().starts_with('%')));
    RootGrants { groups, commented, known }
}

/// Users and groups (from `%name`) that sudoers rules let run any command as root; comments,
/// Defaults, aliases, %#gid and non-Unix groups (%:name) are skipped.
fn sudo_grants(text: &str) -> (HashSet<String>, HashSet<String>) {
    let (mut users, mut groups) = (HashSet::new(), HashSet::new());
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let line = sudoers::Line { file: String::new(), no: 0, text: l.to_string() };
        for who in line.root_rule(true).filter(sudoers::RootRule::gives_all).map(|r| r.who).unwrap_or_default() {
            match who.strip_prefix('%') {
                Some(g) if g.starts_with(['#', ':']) => {}
                Some(g) => drop(groups.insert(g.to_string())),
                None if who.starts_with('!') => {}
                None => drop(users.insert(who)),
            }
        }
    }
    (users, groups)
}

/// Remove the weak algorithms from the effective list, refusing if nothing strong is left.
fn fix_algos(ctx: &Ctx, key: &str, weak: &[&str]) -> Result<Plan, String> {
    let s = ctx.sshd().as_ref().map_err(|e| e.clone())?;
    let list = s.values.get(&key.to_ascii_lowercase()).ok_or("needs root to read the effective list (sshd -T)")?;
    let keep: Vec<&str> = list.split(',').map(str::trim).filter(|a| !a.is_empty() && !weak.contains(a)).collect();
    if keep.is_empty() {
        return Err(format!("no strong {key} would be left; set the list by hand"));
    }
    let mut plan = fix_sshd(ctx, &[(key, keep.join(","))])?;
    plan.notes.push(format!("clients that only offer the removed {key} can no longer connect (anything from the last decade supports the remaining ones)"));
    Ok(plan)
}

// ------------------------------------------------------------------------------- files

/// A group's name from /etc/group (or the number, when no entry has it).
pub(crate) fn group_name(ctx: &Ctx, gid: u32) -> String {
    name_of(&ctx.root, "/etc/group", gid)
}

/// The widest mode allowed for this file: `max`, plus group read for a host key that belongs to
/// the ssh_keys group.
fn max_mode(ctx: &Ctx, path: &str, max: u32, groups: &[&str]) -> u32 {
    // RHEL-family host keys are root:ssh_keys 0640 (CIS RHEL 9 5.1.2 allows it).
    match ctx.root.stat(path) {
        Some(m) if groups.contains(&"ssh_keys") && group_name(ctx, m.gid) == "ssh_keys" => max | 0o040,
        _ => max,
    }
}

/// Each file (wildcards expanded) must be owned by root, have no mode bits beyond its limit,
/// and belong to one of `groups` when any are given.
fn detect_files(ctx: &Ctx, paths: &[&str], max: u32, groups: &[&str]) -> Finding {
    let files: Vec<String> = paths.iter().flat_map(|p| ctx.glob(p)).collect();
    if files.is_empty() {
        return Finding::na("not present on this system");
    }
    let mut problems = Vec::new();
    for f in &files {
        let Some(m) = ctx.root.stat(f) else { continue };
        let limit = max_mode(ctx, f, max, groups);
        let mut p = Vec::new();
        if m.mode & !limit != 0 {
            p.push(format!("mode {:04o} (max {limit:04o})", m.mode));
        }
        if m.uid != 0 {
            p.push(format!("owner {}", name_of(&ctx.root, "/etc/passwd", m.uid)));
        }
        let g = group_name(ctx, m.gid);
        if !groups.is_empty() && !groups.contains(&g.as_str()) {
            p.push(format!("group {g}"));
        }
        if !p.is_empty() {
            problems.push(format!("{f}: {}", p.join(", ")));
        }
    }
    if problems.is_empty() {
        Finding::pass(format!("{} file{} ok", files.len(), if files.len() == 1 { "" } else { "s" })).items(files)
    } else {
        Finding::fail(format!("{} of {} need tighter permissions or ownership", problems.len(), files.len())).items(problems)
    }
}

/// chown to root and chmod away the extra bits; the bits within the limit stay as they are.
fn fix_files(ctx: &Ctx, paths: &[&str], max: u32, groups: &[&str]) -> Result<Plan, String> {
    let mut plan = Plan::default();
    for f in paths.iter().flat_map(|p| ctx.glob(p)) {
        let Some(m) = ctx.root.stat(&f) else { continue };
        let limit = max_mode(ctx, &f, max, groups);
        let g = group_name(ctx, m.gid);
        if m.uid != 0 || (!groups.is_empty() && !groups.contains(&g.as_str())) {
            // Keep an allowed group, else use the first allowed one, else root.
            let want_group = if groups.contains(&g.as_str()) { g } else { groups.first().copied().unwrap_or("root").to_string() };
            let gid = lookup_id(&ctx.root, "/etc/group", &want_group).unwrap_or(0);
            plan.steps.push(Step::Chown { path: f.clone(), uid: 0, gid });
        }
        if m.mode & !limit != 0 {
            plan.steps.push(Step::Chmod { path: f.clone(), mode: m.mode & limit });
        }
    }
    if plan.steps.is_empty() { Err("nothing to change".into()) } else { Ok(plan) }
}

// ------------------------------------------------------------------------------- modules

/// ctrlpanel's own modprobe.d file for the modules it blocks.
pub const MODPROBE_FILE: &str = "/etc/modprobe.d/60-ctrlpanel-hardening.conf";

/// Module names treat - and _ as the same character (the kernel lists them with _).
fn mod_norm(n: &str) -> String {
    n.replace('-', "_")
}

/// Whether a module can be loaded. Loaded now: fail. Not in this kernel: pass. Built in: warn,
/// as modprobe can't stop it. Otherwise its modprobe configuration decides: it passes with both
/// `install NAME /bin/false` (stops explicit loads) and `blacklist NAME` (stops loads through
/// its aliases, the automatic way); see modprobe.d(5).
pub(crate) fn module_state(ctx: &Ctx, name: &str) -> (Status, String) {
    let n = mod_norm(name);
    let loaded = ctx.file("/proc/modules").unwrap_or_default().lines().any(|l| l.split_whitespace().next() == Some(n.as_str()));
    let cfg = ctx.cmd(&["modprobe", "--showconfig"]).out;
    let mut install_blocked = false;
    let mut blacklisted = false;
    for l in cfg.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w.as_slice() {
            // `install NAME /bin/true` is the older spelling of the same block.
            ["install", m, cmd, ..] if mod_norm(m) == n && (cmd.ends_with("/false") || cmd.ends_with("/true")) => install_blocked = true,
            ["blacklist", m] if mod_norm(m) == n => blacklisted = true,
            _ => {}
        }
    }
    let info = ctx.cmd(&["modinfo", "-n", name]);
    if loaded {
        return (Status::Fail, format!("{name}: loaded right now"));
    }
    if !info.ok() {
        return (Status::Pass, format!("{name}: not available in this kernel"));
    }
    if info.out.contains("(builtin)") {
        return (Status::Warn, format!("{name}: built into the kernel, so modprobe can't block it"));
    }
    match (install_blocked, blacklisted) {
        (true, true) => (Status::Pass, format!("{name}: blocked")),
        (true, false) => (Status::Warn, format!("{name}: install is blocked but it isn't blacklisted")),
        (false, true) => (Status::Fail, format!("{name}: blacklisted, but an explicit modprobe still loads it")),
        (false, false) => (Status::Fail, format!("{name}: loadable on demand")),
    }
}

/// Every listed module must be blocked or absent. In a container, modules are the host's.
fn detect_modules(ctx: &Ctx, names: &[&str]) -> Finding {
    if ctx.in_container {
        return Finding::na("kernel modules belong to the container host");
    }
    let mut status = Status::Pass;
    let mut items = Vec::new();
    for n in names {
        let (s, msg) = module_state(ctx, n);
        status = worst(status, s);
        items.push(msg);
    }
    let detail = if items.len() == 1 {
        items[0].clone()
    } else {
        let bad = items.iter().filter(|i| !i.ends_with("blocked") && !i.ends_with("not available in this kernel")).count();
        if bad == 0 { "all blocked or unavailable".to_string() } else { format!("{bad} of {} can still be loaded", items.len()) }
    };
    Finding::new(status, detail).items(items)
}

/// Add the install and blacklist lines for each loadable module to ctrlpanel's modprobe.d
/// file, keeping the lines it already had.
fn fix_modules(ctx: &Ctx, names: &[&str]) -> Result<Plan, String> {
    // /bin/false where it exists (a merged /usr has both), else /usr/bin/false.
    let false_bin = if ctx.exists("/bin/false") { "/bin/false" } else { "/usr/bin/false" };
    let existing = ctx.file(MODPROBE_FILE).unwrap_or_default();
    let mut lines: Vec<String> = existing.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).map(str::to_string).collect();
    let mut plan = Plan::default();
    for n in names {
        let (s, msg) = module_state(ctx, n);
        // Nothing to do for a blocked or missing module; a built-in one can't be blocked this way.
        if !matches!(s, Status::Fail | Status::Warn) || msg.contains("built into") {
            continue;
        }
        for l in [format!("install {n} {false_bin}"), format!("blacklist {n}")] {
            if !lines.contains(&l) {
                lines.push(l);
            }
        }
        if msg.contains("loaded right now") {
            plan.notes.push(format!("{n} stays loaded until it is unloaded (modprobe -r {n}) or the machine reboots"));
        }
    }
    if lines.is_empty() {
        return Err("nothing to change".into());
    }
    let content = format!(
        "# Managed by ctrlpanel: kernel modules disabled by hardening fixes.\n\
         # `install X {false_bin}` stops explicit loads; `blacklist X` stops automatic ones.\n{}\n",
        lines.join("\n")
    );
    plan.steps.push(Step::Write { path: MODPROBE_FILE.into(), content, mode: 0o644 });
    plan.notes.push("if a blocked module is in the initramfs, rebuild it (update-initramfs -u, dracut -f or mkinitcpio -P) to block it at early boot too".into());
    Ok(plan)
}

/// Block modules from loading (install NAME /bin/false + blacklist NAME in ctrlpanel's own
/// modprobe.d file), as a plan for the Kernel section.
pub fn block_modules_plan(ctx: &Ctx, names: &[&str]) -> Result<Plan, String> {
    let mut plan = fix_modules(ctx, names)?;
    plan.title = format!("Block kernel module{} {}", if names.len() == 1 { "" } else { "s" }, names.join(", "));
    plan.source = "kernel".into();
    // the install line makes modprobe fail for the module, also when another module asks for
    // it as a dependency: those can't load either
    let release = crate::sys::modules::release(&ctx.root);
    if let Some(dir) = crate::sys::modules::module_dir(&ctx.root, &release) {
        let mut needs: Vec<String> = names.iter().flat_map(|n| crate::sys::modules::needed_by(&ctx.root, &dir, n)).filter(|m| !names.iter().any(|n| mod_norm(n) == *m)).collect();
        needs.sort();
        needs.dedup();
        if !needs.is_empty() {
            // the loaded ones first: they are the ones in use on this machine (blocking doesn't
            // unload them, but they won't load again)
            let loaded = crate::sys::modules::proc_modules(&ctx.root);
            let (now, rest): (Vec<&String>, Vec<&String>) = needs.iter().partition(|m| loaded.contains(*m));
            let mut parts = Vec::new();
            if !now.is_empty() {
                parts.push(format!("loaded now (they keep running until unloaded): {}", now.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
            }
            if !rest.is_empty() {
                let shown: Vec<&str> = rest.iter().take(12).map(|s| s.as_str()).collect();
                parts.push(format!("{}{}", shown.join(", "), if rest.len() > 12 { format!(" and {} more", rest.len() - 12) } else { String::new() }));
            }
            plan.notes.push(format!("{} module{} need{} {} and won't load either; {}", needs.len(), if needs.len() == 1 { "" } else { "s" }, if needs.len() == 1 { "s" } else { "" }, if names.len() == 1 { "it" } else { "them" }, parts.join("; ")));
        }
    }
    Ok(plan)
}

/// Take modules out of ctrlpanel's modprobe.d file, several in one edit. Lines in other files
/// are left alone and named in the error, since they belong to a package or to whoever wrote
/// them; one blocked elsewhere (or not at all) refuses the whole change.
pub fn unblock_modules_plan(ctx: &Ctx, names: &[&str]) -> Result<Plan, String> {
    if names.is_empty() {
        return Err("no module named".into());
    }
    let wanted: Vec<String> = names.iter().map(|n| mod_norm(n)).collect();
    let ours = ctx.file(MODPROBE_FILE).unwrap_or_default();
    let line_for = |l: &str| -> Option<String> {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w.as_slice() {
            ["install", m, ..] | ["blacklist", m] => Some(mod_norm(m)),
            _ => None,
        }
    };
    for (name, n) in names.iter().zip(&wanted) {
        if !ours.lines().any(|l| line_for(l).as_deref() == Some(n.as_str())) {
            let elsewhere: Vec<String> = crate::sys::modules::directives(&ctx.root)
                .into_iter()
                .filter(|d| d.shadowed_by.is_none() && mod_norm(&d.module) == *n && matches!(d.cmd.as_str(), "install" | "blacklist" | "mask"))
                .map(|d| d.place())
                .collect();
            return Err(if elsewhere.is_empty() { format!("{name} isn't blocked in modprobe.d") } else { format!("{name} is blocked by {}, not by ctrlpanel; edit that file", elsewhere.join(", ")) });
        }
    }
    let kept: Vec<&str> = ours.lines().filter(|l| !line_for(l).is_some_and(|m| wanted.contains(&m))).collect();
    let mut plan = Plan::new(format!("Unblock kernel module{} {}", if names.len() == 1 { "" } else { "s" }, names.join(", ")), "kernel");
    // Only comments would be left: remove the file rather than keep an empty one.
    if kept.iter().all(|l| l.starts_with('#') || l.trim().is_empty()) {
        plan.steps.push(Step::Remove { path: MODPROBE_FILE.into() });
    } else {
        plan.steps.push(Step::Write { path: MODPROBE_FILE.into(), content: format!("{}\n", kept.join("\n")), mode: 0o644 });
    }
    plan.notes.push(if names.len() == 1 { format!("{} can be loaded again (modprobe {}, or automatically when something asks for it)", names[0], names[0]) } else { format!("{} can be loaded again (with modprobe, or automatically when something asks for them)", names.join(", ")) });
    Ok(plan)
}

// ------------------------------------------------------------------------------- services

/// A unit's identity and state, from `systemctl show`.
pub struct UnitState {
    /// The name as asked for.
    pub name: String,
    /// The unit's own name, after aliases.
    pub id: String,
    /// UnitFileState: enabled, disabled, static, masked...
    pub enabled: String,
    /// ActiveState: active, inactive, failed...
    pub active: String,
}

/// The unit file states this treats as turned on (see `systemctl is-enabled` in systemctl(1)).
pub fn is_enabled(state: &str) -> bool {
    matches!(state, "enabled" | "enabled-runtime" | "linked" | "linked-runtime")
}

/// Load, enablement and activity of units that exist (not-found units are left out).
pub fn unit_states(ctx: &Ctx, units: &[&str]) -> Vec<UnitState> {
    let mut argv = vec!["systemctl", "show", "--property=Id,LoadState,UnitFileState,ActiveState"];
    argv.extend_from_slice(units);
    let o = ctx.cmd(&argv);
    // systemctl show prints one block per unit, in the order given, separated by blank lines.
    o.out
        .split("\n\n")
        .zip(units)
        .filter_map(|(block, name)| {
            let get = |k: &str| block.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).unwrap_or("").to_string();
            (get("LoadState") == "loaded").then(|| UnitState { name: name.to_string(), id: get("Id"), enabled: get("UnitFileState"), active: get("ActiveState") })
        })
        .collect()
}

/// Each installed unit must be disabled and not running; none installed is a pass.
fn detect_services_off(ctx: &Ctx, units: &[&str]) -> Finding {
    let st = unit_states(ctx, units);
    if st.is_empty() {
        return Finding::pass("not installed");
    }
    let bad: Vec<String> = st
        .iter()
        .filter(|u| is_enabled(&u.enabled) || matches!(u.active.as_str(), "active" | "activating" | "reloading"))
        .map(|u| format!("{}: {}, {}", u.name, u.enabled, u.active))
        .collect();
    if bad.is_empty() {
        Finding::pass("installed, but disabled and stopped").items(st.iter().map(|u| format!("{}: {}, {}", u.name, u.enabled, u.active)).collect())
    } else {
        Finding::fail(format!("{} running or enabled", bad.len())).items(bad)
    }
}

/// Disable and stop each enabled unit, or just stop a running one; each with its inverse as
/// the undo.
fn fix_services_off(ctx: &Ctx, units: &[&str]) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let mut st = unit_states(ctx, units);
    // sockets and paths first, so they can't start the service again
    st.sort_by_key(|u| !(u.name.ends_with(".socket") || u.name.ends_with(".path")));
    for u in st {
        let active = matches!(u.active.as_str(), "active" | "activating" | "reloading");
        if is_enabled(&u.enabled) {
            plan.steps.push(crate::sys::systemd::stop_step(&u.name, crate::sys::systemd::Now { enabled: true, active }));
        } else if active {
            plan.steps.push(Step::run_undo(&["systemctl", "stop", &u.name], &["systemctl", "start", &u.name]));
        }
    }
    if plan.steps.is_empty() { Err("nothing to change".into()) } else { Ok(plan) }
}

// ------------------------------------------------------------------------------- packages

/// The package names for this family.
fn pkg_names(f: Family, debian: &'static [&'static str], rhel: &'static [&'static str], arch: &'static [&'static str]) -> &'static [&'static str] {
    match f {
        Family::Debian => debian,
        Family::Rhel => rhel,
        Family::Arch => arch,
        Family::Other => &[],
    }
}

/// None of the packages may be installed.
fn detect_pkgs_absent(ctx: &Ctx, names: &[&str]) -> Finding {
    if names.is_empty() {
        return Finding::na("no package of this kind on this family");
    }
    if packages::installed_argv(ctx.family).is_none() {
        return Finding::error("no supported package manager");
    }
    let present: Vec<String> = names.iter().filter(|n| ctx.installed().contains(**n)).map(|n| n.to_string()).collect();
    if present.is_empty() {
        Finding::pass(format!("not installed ({})", names.join(", ")))
    } else {
        Finding::fail(format!("installed: {}", present.join(", "))).items(present)
    }
}

/// Remove the installed ones (the undo installs them again). On Debian, apt's simulation says
/// what else would go with them, for the preview.
fn fix_pkgs_absent(ctx: &Ctx, names: &[&str]) -> Result<Plan, String> {
    let present: Vec<&str> = names.iter().copied().filter(|n| ctx.installed().contains(*n)).collect();
    if present.is_empty() {
        return Err("nothing to change".into());
    }
    let rm = packages::remove_argv(ctx.family, &present).ok_or("no supported package manager")?;
    let inst = packages::install_argv(ctx.family, &present).ok_or("no supported package manager")?;
    let mut plan = Plan::default().step(Step::Run { argv: rm, undo: Some(inst) });
    // apt-get -s prints a "Remv NAME ..." line for each package it would remove, dependents
    // included.
    if ctx.family == Family::Debian {
        let mut argv = vec!["apt-get", "-s", "remove"];
        argv.extend(present.iter().copied());
        let sim = ctx.cmd(&argv);
        let gone: Vec<&str> = sim.out.lines().filter_map(|l| l.strip_prefix("Remv ")).filter_map(|l| l.split_whitespace().next()).collect();
        if !gone.is_empty() {
            plan.notes.push(format!("apt will remove: {}", gone.join(", ")));
        }
    }
    Ok(plan)
}

// ------------------------------------------------------------------------------- login.defs

/// A key's value in /etc/login.defs, from the last line that sets it: each line shadow reads
/// replaces the value of the one before
/// (<https://github.com/shadow-maint/shadow/blob/master/lib/getdef.c>).
pub fn login_defs_value(ctx: &Ctx, key: &str) -> Option<String> {
    ctx.file("/etc/login.defs")?.lines().rev().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some(key)).then(|| w.next().unwrap_or("").to_string())
    })
}

/// The value to assume when /etc/login.defs doesn't set a key. login.defs(5) assumes -1 (no
/// limit) for PASS_MAX_DAYS, which 99999 also means and fails the check the same way; 0 for
/// PASS_MIN_DAYS; 022 for UMASK; -1, no warning at all, for PASS_WARN_AGE.
fn login_defs_default(key: &str) -> &'static str {
    match key {
        "PASS_MAX_DAYS" => "99999",
        "PASS_MIN_DAYS" => "0",
        "PASS_WARN_AGE" => "-1",
        "UMASK" => "022",
        _ => "",
    }
}

/// A login.defs key against what the check wants, the default standing in when it isn't set.
fn detect_login_defs(ctx: &Ctx, key: &str, want: Want) -> Finding {
    if !ctx.exists("/etc/login.defs") {
        return Finding::na("/etc/login.defs not found");
    }
    // the value in the file isn't the one people get where no session applies it, or their shell sets another
    if key == "UMASK" && login_defs_value(ctx, key).is_some_and(|v| want.ok(&v)) {
        let u = pro::umask(ctx);
        if !want.ok(&u.value) {
            return Finding::fail(format!("{key} in /etc/login.defs is right, but people get {} when they log in", u.value)).items(vec![u.note]);
        }
    }
    match login_defs_value(ctx, key) {
        Some(v) if want.ok(&v) => Finding::pass(format!("{key} {v}")),
        Some(v) => Finding::fail(format!("{key} {v}, want {}", want.describe())),
        None => {
            let d = login_defs_default(key);
            if want.ok(d) {
                Finding::pass(format!("{key} not set (default {d})"))
            } else {
                Finding::fail(format!("{key} not set (default {d}), want {}", want.describe()))
            }
        }
    }
}

/// Set the key in /etc/login.defs, and for UMASK whatever makes sessions apply it.
pub(crate) fn fix_login_defs(ctx: &Ctx, key: &str, set: &str) -> Result<Plan, String> {
    let mut plan = login_defs_plan(ctx, key, set)?;
    if key == "UMASK" {
        pro::umask_steps(ctx, set, &mut plan)?;
    }
    Ok(plan)
}

/// Set the key on the first line that has it and take out any later one, which would win, or
/// append it; the file keeps its mode.
pub(crate) fn login_defs_plan(ctx: &Ctx, key: &str, set: &str) -> Result<Plan, String> {
    let text = ctx.file("/etc/login.defs").ok_or("/etc/login.defs not found")?;
    let mut done = false;
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| {
            if l.split_whitespace().next() != Some(key) {
                Some(l.to_string())
            } else {
                // (the blanks between them stay as they are: set back, the line is the one it was)
                let blanks: String = l.trim_start()[key.len()..].chars().take_while(|c| c.is_whitespace()).collect();
                (!std::mem::replace(&mut done, true)).then(|| format!("{key}{}{set}", if blanks.is_empty() { "\t" } else { &blanks }))
            }
        })
        .collect();
    if !done {
        out.push(format!("{key}\t{set}"));
    }
    let mode = ctx.root.stat("/etc/login.defs").map_or(0o644, |m| m.mode);
    let mut plan = Plan::default().step(Step::Write { path: "/etc/login.defs".into(), content: out.join("\n") + "\n", mode });
    if key.starts_with("PASS_") {
        plan.notes.push("login.defs applies to accounts created from now on; existing accounts keep their settings until changed with chage".into());
    }
    Ok(plan)
}

// Every check run against temporary trees with scripted command output.
#[cfg(test)]
mod tests;
