// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT
//! Baseline checks from the CIS Benchmarks and DISA STIGs that the rest of the catalog didn't
//! cover yet (control numbers checked against ComplianceAsCode's control files), and two that no
//! benchmark has but an auditor would ask about: whether the release still gets security
//! updates, and whether installed fixes are running.

use super::extra::{items, items_of, verdict};
use super::persist::login_accounts;
use super::{Check, Ctx, Finding};
use crate::distro::Family;
use crate::engine::{Plan, Step};

// --------------------------------------------------------------------------------- support

/// Debian's releases, from distro-info-data 2026.10.12 (debian.csv): the end of regular
/// security support, of Debian LTS and of Freexian's paid ELTS. Used when the system has no
/// /usr/share/distro-info, whose copy (updated with the package) wins.
const DEBIAN_CSV: &str = "version,codename,series,created,release,eol,eol-lts,eol-elts
8,Jessie,jessie,2013-05-04,2015-04-26,2018-06-17,2020-06-30,2025-06-30
9,Stretch,stretch,2015-04-26,2017-06-17,2020-07-18,2022-06-30,2027-06-30
10,Buster,buster,2017-06-17,2019-07-06,2022-09-10,2024-06-30,2029-06-30
11,Bullseye,bullseye,2019-07-06,2021-08-14,2024-08-14,2026-08-31,2031-06-30
12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-06-30,2033-06-30
13,Trixie,trixie,2023-06-10,2025-08-09,2028-08-09,2030-06-30,2035-06-30
";
/// Ubuntu's releases, from the same package (ubuntu.csv): the end of standard support, of the
/// server's, and of ESM (Ubuntu Pro).
const UBUNTU_CSV: &str = "version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy
14.04 LTS,Trusty Tahr,trusty,2013-10-17,2014-04-17,2019-04-25,2019-04-25,2024-04-25,2029-04-26
16.04 LTS,Xenial Xerus,xenial,2015-10-22,2016-04-21,2021-04-30,2021-04-30,2026-04-23,2031-04-30
18.04 LTS,Bionic Beaver,bionic,2017-10-19,2018-04-26,2023-05-31,2023-05-31,2028-04-26,2033-04-28
20.04 LTS,Focal Fossa,focal,2019-10-17,2020-04-23,2025-05-29,2025-05-29,2030-04-23,2035-04-26
20.10,Groovy Gorilla,groovy,2020-04-23,2020-10-22,2021-07-22
21.04,Hirsute Hippo,hirsute,2020-10-22,2021-04-22,2022-01-20
21.10,Impish Indri,impish,2021-04-22,2021-10-14,2022-07-14
22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,2027-06-01,2027-06-01,2032-04-21,2037-04-30
22.10,Kinetic Kudu,kinetic,2022-04-21,2022-10-20,2023-07-20
23.04,Lunar Lobster,lunar,2022-10-20,2023-04-20,2024-01-25
23.10,Mantic Minotaur,mantic,2023-04-20,2023-10-12,2024-07-11
24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31,2029-05-31,2034-04-25,2039-04-28
24.10,Oracular Oriole,oracular,2024-04-25,2024-10-10,2025-07-10
25.04,Plucky Puffin,plucky,2024-10-10,2025-04-17,2026-01-15
25.10,Questing Quokka,questing,2025-04-17,2025-10-09,2026-07-09
26.04 LTS,Resolute Raccoon,resolute,2025-10-09,2026-04-23,2031-05-29,2031-05-29,2036-04-23,2041-04-30
26.10,Stonking Stingray,stonking,2026-04-24,2026-10-15,2027-07-15
27.04,Tenacious T-Rex,tenacious,2026-10-16,2027-04-22,2028-01-20
";
/// The end of Maintenance Support for RHEL's major releases (Red Hat's product life cycle API,
/// access.redhat.com/product-life-cycles/api/v1/products?name=Red Hat Enterprise Linux,
/// 2026-12-11), which RHEL's os-release doesn't carry; the paid ELS add-on goes beyond it.
const RHEL_END: [(&str, &str); 3] = [("8", "2029-05-31"), ("9", "2032-05-31"), ("10", "2035-05-31")];
/// Warn this many days before support ends.
const SOON: i64 = 180;

/// Days since 1970-01-01 of a YYYY-MM-DD date (Howard Hinnant's days_from_civil).
pub fn days(date: &str) -> Option<i64> {
    let mut it = date.get(..10)?.split('-');
    let (y, m, d): (i64, i64, i64) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// The row of a distro-info CSV whose version starts with VERSION (12, 24.04): column -> value.
pub fn distro_row(csv: &str, version: &str) -> Option<std::collections::HashMap<String, String>> {
    let mut lines = csv.lines();
    let head: Vec<&str> = lines.next()?.split(',').collect();
    lines.map(|l| l.split(',').collect::<Vec<_>>()).find(|f| f.first().is_some_and(|v| v.split_whitespace().next() == Some(version))).map(|f| head.iter().zip(f).map(|(k, v)| (k.to_string(), v.to_string())).collect())
}

/// What os-release says about the release.
#[derive(Default)]
pub struct Release {
    pub id: String,
    pub version: String,
    pub name: String,
    pub support_end: String,
}

/// os-release's fields that matter here.
pub fn release(text: &str) -> Release {
    let mut r = Release::default();
    for l in text.lines() {
        let Some((k, v)) = l.split_once('=') else { continue };
        let v = v.trim().trim_matches(['"', '\'']).to_string();
        match k.trim() {
            "ID" => r.id = v,
            "VERSION_ID" => r.version = v,
            "PRETTY_NAME" => r.name = v,
            "SUPPORT_END" => r.support_end = v,
            _ => {}
        }
    }
    r
}

/// The verdict for a release on day TODAY: from SUPPORT_END when os-release has it, else
/// distro-info's dates (CSV: the system's copy or the one built in) for Debian and Ubuntu, else
/// Red Hat's for RHEL. ESM: Ubuntu Pro's infra repository is set up.
pub fn support_verdict(r: &Release, csv: Option<&str>, today: i64, esm: bool) -> Finding {
    let name = if r.name.is_empty() { format!("{} {}", r.id, r.version) } else { r.name.clone() };
    let end_verdict = |end: &str, what: &str| -> Finding {
        match days(end) {
            Some(e) if today > e => Finding::fail(format!("{name}: {what} ended on {end}: no more security updates")),
            Some(e) if today > e - SOON => Finding::warn(format!("{name}: {what} ends on {end}, in {} days", e - today)),
            Some(_) => Finding::pass(format!("{name}: {what} until {end}")),
            None => Finding::info(format!("{name}: the end of support ({end}) isn't a date")),
        }
    };
    if r.id == "arch" || r.id == "gentoo" || r.id.contains("tumbleweed") || (r.version.is_empty() && r.id == "debian") {
        return Finding::na(format!("{name} is a rolling release: it's supported while it's kept updated"));
    }
    if !r.support_end.is_empty() {
        return end_verdict(&r.support_end, "support");
    }
    match r.id.as_str() {
        "debian" => {
            let Some(row) = distro_row(csv.unwrap_or(DEBIAN_CSV), r.version.split('.').next().unwrap_or("")) else {
                return Finding::info(format!("{name}: no end-of-support date known (distro-info has no row for it)"));
            };
            let (eol, lts) = (row.get("eol").cloned().unwrap_or_default(), row.get("eol-lts").cloned().unwrap_or_default());
            match (days(&eol), days(&lts)) {
                (Some(e), Some(l)) if today > e => {
                    if today > l {
                        Finding::fail(format!("{name}: Debian LTS ended on {lts} (regular support on {eol}): no more security updates, unless from Freexian's paid ELTS"))
                    } else {
                        Finding::warn(format!("{name}: regular security support ended on {eol}; Debian LTS covers it until {lts} (amd64, arm64, armhf, i386; not every package)"))
                    }
                }
                (Some(_), _) => end_verdict(&eol, "security support"),
                _ => Finding::info(format!("{name}: distro-info has no end date for it yet")),
            }
        }
        "ubuntu" => {
            let Some(row) = distro_row(csv.unwrap_or(UBUNTU_CSV), &r.version) else {
                return Finding::info(format!("{name}: no end-of-support date known (distro-info has no row for it)"));
            };
            let std_end = row.get("eol-server").filter(|v| !v.is_empty()).or(row.get("eol")).cloned().unwrap_or_default();
            let esm_end = row.get("eol-esm").cloned().unwrap_or_default();
            match days(&std_end) {
                Some(e) if today > e => match days(&esm_end) {
                    Some(x) if esm && today <= x => Finding::pass(format!("{name}: standard support ended on {std_end}; Ubuntu Pro (ESM) covers it until {esm_end}")),
                    Some(x) if today <= x => Finding::fail(format!("{name}: standard support ended on {std_end}; security updates continue only with Ubuntu Pro (ESM, until {esm_end}), which isn't set up")),
                    _ => Finding::fail(format!("{name}: support ended on {std_end}: no more security updates")),
                },
                Some(_) => end_verdict(&std_end, "standard support"),
                None => Finding::info(format!("{name}: distro-info has no end date for it")),
            }
        }
        "rhel" => match RHEL_END.iter().find(|(v, _)| r.version.split('.').next() == Some(v)) {
            Some((_, end)) => end_verdict(end, "Maintenance Support"),
            None => Finding::info(format!("{name}: no end-of-support date known")),
        },
        _ => Finding::info(format!("{name}: no end-of-support date known (os-release has no SUPPORT_END)")),
    }
}

/// The release still receives security updates (RHEL-09-211010, UBTU-22-211000).
pub fn os_supported_detect(ctx: &Ctx, _: &Check) -> Finding {
    let Some(text) = ctx.file("/etc/os-release").or_else(|| ctx.file("/usr/lib/os-release")) else {
        return Finding::error("no os-release to say what release this is");
    };
    let r = release(&text);
    let csv = match r.id.as_str() {
        "debian" | "ubuntu" => ctx.file(&format!("/usr/share/distro-info/{}.csv", r.id)),
        _ => None,
    };
    let esm = ["/etc/apt/sources.list.d/ubuntu-esm-infra.sources", "/etc/apt/sources.list.d/ubuntu-esm-infra.list"].iter().any(|f| ctx.exists(f));
    let today = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64 / 86_400).unwrap_or(0);
    support_verdict(&r, csv.as_deref(), today, esm)
}

// --------------------------------------------------------------------------------- reboot

/// Installed kernel and library fixes are running: no reboot is waiting for them.
pub fn reboot_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("a container runs its host's kernel: the host's reboot counts");
    }
    let mut why = Vec::new();
    if ctx.exists("/run/reboot-required") {
        let pkgs = ctx.file("/run/reboot-required.pkgs").unwrap_or_default();
        let list: Vec<&str> = pkgs.split_whitespace().collect();
        why.push(if list.is_empty() { "/run/reboot-required: the package manager asked for a reboot".to_string() } else { format!("/run/reboot-required: updated {}", list.join(", ")) });
    }
    if ctx.family == Family::Rhel && ctx.have("dnf") && crate::sys::power::dnf_wants_reboot(&ctx.cmd(&["dnf", "-q", "needs-restarting", "-r"])) {
        why.push("dnf needs-restarting -r: the kernel or core libraries were updated".into());
    }
    let release = ctx.file("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let dirs = ["/usr/lib/modules", "/lib/modules"];
    // a machine given its kernel from outside (some VMs) has no modules directory at all
    if !release.is_empty() && dirs.iter().any(|d| !ctx.list(d).is_empty()) && !dirs.iter().any(|d| ctx.exists(&format!("{d}/{release}"))) {
        why.push(format!("the running kernel {release} is no longer installed: a newer one waits for a reboot"));
    }
    if why.is_empty() {
        Finding::pass("no installed update waits for a reboot")
    } else {
        Finding::warn(format!("installed fixes aren't running until a reboot ({})", why.len())).items(why)
    }
}

// --------------------------------------------------------------------------------- system binaries

/// System commands, libraries and their directories: only root can change them (no group or
/// other write, not owned by a regular account).
pub fn sysbin_detect(ctx: &Ctx, _: &Check) -> Finding {
    let s = super::checks::fs_scan(ctx);
    let note = if s.truncated { " (the scan stopped early; results are partial)" } else { "" };
    if s.sysbin.is_empty() {
        return s.clean("only root can change the system's commands and libraries");
    }
    let v: Vec<String> = s.sysbin.iter().map(|(p, why)| format!("{p} ({why})")).collect();
    Finding::fail(format!("{} system command(s), libraries or directories someone other than root can change{note}", s.count.sysbin)).items(items_of(v, s.count.sysbin))
}

/// Take group and other write off them; owners are left for the admin (a chown could break what
/// installed them).
pub fn sysbin_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    for (p, why) in &super::checks::fs_scan(ctx).sysbin {
        if why.contains("writable")
            && let Some(m) = ctx.root.stat(p)
        {
            plan.steps.push(Step::Chmod { path: p.clone(), mode: m.mode & !0o022 });
        }
    }
    if plan.steps.is_empty() {
        return Err("nothing is writable: what's left is ownership, which needs a person to judge (chown root)".into());
    }
    plan.notes.push("takes group and other write off; files owned by a regular account keep their owner (change it with chown root once you know why)".into());
    Ok(plan)
}

// --------------------------------------------------------------------------------- homes

/// History and credential files: the owner's alone.
const PRIVATE_DOT: [&str; 5] = [".bash_history", ".zsh_history", ".netrc", ".histfile", ".sh_history"];

/// What's wrong with a login account's home and its dot files: (path, why, the mode a fix
/// would set, if a mode fix is enough).
fn home_problems(ctx: &Ctx) -> Vec<(String, String, Option<u32>)> {
    use std::os::unix::fs::MetadataExt;
    let mut v = Vec::new();
    for (user, uid, home) in login_accounts(ctx) {
        let Ok(m) = std::fs::metadata(ctx.root.p(&home)) else {
            v.push((home.clone(), format!("{user}'s home doesn't exist"), None));
            continue;
        };
        if m.uid() != uid {
            v.push((home.clone(), format!("{user}'s home belongs to uid {}", m.uid()), None));
        }
        let mode = m.mode() & 0o7777;
        if mode & 0o027 != 0 {
            v.push((home.clone(), format!("{user}'s home is mode {mode:04o}: others can read or write it (0750 or tighter)"), Some(mode & !0o027)));
        }
        for n in ctx.list(&home) {
            if !n.starts_with('.') {
                continue;
            }
            let p = format!("{}/{n}", home.trim_end_matches('/'));
            let Ok(dm) = std::fs::symlink_metadata(ctx.root.p(&p)) else { continue };
            if !dm.file_type().is_file() {
                continue;
            }
            let mode = dm.mode() & 0o7777;
            if dm.uid() != uid {
                v.push((p.clone(), format!("belongs to uid {}, not {user}", dm.uid()), None));
            }
            if PRIVATE_DOT.contains(&n.as_str()) {
                if mode & 0o077 != 0 {
                    v.push((p, format!("mode {mode:04o}: others can read it (0600)"), Some(mode & 0o700)));
                }
            } else if mode & 0o022 != 0 {
                v.push((p, format!("mode {mode:04o}: others can change it, and the shell runs some of these"), Some(mode & !0o022)));
            }
        }
    }
    v
}

/// Login accounts' homes are 0750 or tighter and theirs; their dot files are writable only by
/// them, history and .netrc readable only by them.
pub fn homes_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !ctx.is_root {
        return Finding::info("other accounts' homes need root to read");
    }
    let p = home_problems(ctx);
    if p.is_empty() {
        return Finding::pass("every login account's home and dot files are its own");
    }
    Finding::fail(format!("homes or dot files others can read or change ({})", p.len())).items(items(p.into_iter().map(|(path, why, _)| format!("{path}: {why}")).collect()))
}

/// The modes; ownership and missing homes are left to the admin.
pub fn homes_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    for (path, _, mode) in home_problems(ctx) {
        if let Some(m) = mode {
            plan.steps.push(Step::Chmod { path, mode: m });
        }
    }
    if plan.steps.is_empty() {
        return Err("what's left is ownership or missing homes, which need a person to judge".into());
    }
    Ok(plan)
}

// --------------------------------------------------------------------------------- inactive

/// The days a password may stay expired before the account locks: CIS asks for 45 or fewer,
/// the STIGs for 35; the fix sets 35, which meets both.
const INACTIVE: i64 = 35;
/// CIS's limit.
const INACTIVE_MAX: i64 = 45;

/// useradd's default INACTIVE (-1, never, when unset).
fn useradd_inactive(ctx: &Ctx) -> i64 {
    ctx.file("/etc/default/useradd").unwrap_or_default().lines().find_map(|l| l.trim().strip_prefix("INACTIVE=").and_then(|v| v.trim().parse().ok())).unwrap_or(-1)
}

/// Accounts with a usable password whose inactivity lock is off or longer than 45 days:
/// (name, their INACTIVE now or -1, would the fix lock them at once).
fn inactive_accounts(shadow: &str, today: i64) -> Vec<(String, i64, bool)> {
    let mut v = Vec::new();
    for l in shadow.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 8 || f[1].is_empty() || f[1].starts_with('!') || f[1].starts_with('*') {
            continue;
        }
        let inactive: i64 = f[6].parse().unwrap_or(-1);
        if (0..=INACTIVE_MAX).contains(&inactive) {
            continue;
        }
        // expired long enough ago that the new limit would lock it straight away
        let lock_now = match (f[2].parse::<i64>(), f[4].parse::<i64>()) {
            (Ok(last), Ok(max)) if max < 99_999 => last + max + INACTIVE < today,
            _ => false,
        };
        v.push((f[0].to_string(), inactive, lock_now));
    }
    v
}

/// Dormant passwords lock: useradd's default and every account with a password lock 45 days or
/// fewer after the password expires.
pub fn inactive_detect(ctx: &Ctx, _: &Check) -> Finding {
    let Some(shadow) = ctx.file("/etc/shadow") else {
        return Finding::info("/etc/shadow needs root to read");
    };
    let mut bad = Vec::new();
    let d = useradd_inactive(ctx);
    if !(0..=INACTIVE_MAX).contains(&d) {
        bad.push(format!("/etc/default/useradd: INACTIVE={d} (new accounts never lock after their password expires)"));
    }
    let today = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64 / 86_400).unwrap_or(0);
    for (u, i, _) in inactive_accounts(&shadow, today) {
        bad.push(format!("{u}: {}", if i < 0 { "never locks after its password expires".to_string() } else { format!("locks {i} days after its password expires") }));
    }
    verdict(bad, Vec::new(), "passwords that expire never lock the account", "", "accounts lock 45 days or fewer after their password expires")
}

/// useradd -D -f 35 and chage --inactive 35 for each account, except those it would lock at once.
pub fn inactive_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let shadow = ctx.file("/etc/shadow").ok_or("/etc/shadow needs root to read")?;
    let mut plan = Plan::default();
    let d = useradd_inactive(ctx);
    let n = INACTIVE.to_string();
    if !(0..=INACTIVE_MAX).contains(&d) {
        plan.steps.push(Step::run_undo(&["useradd", "-D", "-f", &n], &["useradd", "-D", "-f", &d.to_string()]));
    }
    let today = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64 / 86_400).unwrap_or(0);
    for (u, i, lock_now) in inactive_accounts(&shadow, today) {
        if lock_now {
            plan.notes.push(format!("{u} is left alone: its password expired long ago, so it would lock at once; set a new password first"));
            continue;
        }
        plan.steps.push(Step::run_undo(&["chage", "--inactive", &n, &u], &["chage", "--inactive", &i.to_string(), &u]));
    }
    if plan.steps.is_empty() {
        return Err("nothing to change that wouldn't lock an account at once".into());
    }
    Ok(plan)
}

// --------------------------------------------------------------------------------- shadow group

/// The shadow group has no members and is nobody's primary group (Debian family; the RHEL
/// family has none), and every account's primary group exists.
pub fn shadow_group_detect(ctx: &Ctx, _: &Check) -> Finding {
    let groups = ctx.file("/etc/group").unwrap_or_default();
    let passwd = ctx.file("/etc/passwd").unwrap_or_default();
    let gids: Vec<(String, String, String)> = groups.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 4).then(|| (f[0].to_string(), f[2].to_string(), f[3].to_string()))
    }).collect();
    let mut bad = Vec::new();
    if let Some((_, gid, members)) = gids.iter().find(|(n, _, _)| n == "shadow") {
        if !members.trim().is_empty() {
            bad.push(format!("the shadow group has members ({members}): they can read every password hash (gpasswd -d USER shadow)"));
        }
        for l in passwd.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 4 && f[3] == gid {
                bad.push(format!("{}'s primary group is shadow: it can read every password hash", f[0]));
            }
        }
    }
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4 && !gids.iter().any(|(_, g, _)| g == f[3]) {
            bad.push(format!("{}'s primary group {} isn't in /etc/group", f[0], f[3]));
        }
    }
    verdict(bad, Vec::new(), "password hashes readable through the shadow group, or groups missing", "", "the shadow group is empty and every account's group exists")
}

// --------------------------------------------------------------------------------- mail

/// The mail submission ports a local-only MTA keeps on loopback.
const MAIL_PORTS: [u16; 3] = [25, 465, 587];

/// TCP sockets listening on PORTS beyond loopback, from /proc/net/tcp and tcp6 text.
pub fn outside_listeners(tcp: &str, tcp6: &str, ports: &[u16]) -> Vec<String> {
    let mut v = Vec::new();
    for (text, six) in [(tcp, false), (tcp6, true)] {
        for l in text.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 || f[3] != "0A" {
                continue;
            }
            let (ep, port) = crate::sys::proc::endpoint(f[1], six);
            let host = ep.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']'])).unwrap_or("");
            if ports.contains(&port) && !host.starts_with("127.") && host != "::1" && !v.contains(&ep) {
                v.push(ep);
            }
        }
    }
    v
}

/// The mail server listens only on loopback (CIS 2.1.21): mail from this machine still goes
/// out, but nobody can use it as a relay or attack it from the network.
pub fn mta_detect(ctx: &Ctx, _: &Check) -> Finding {
    let tcp = ctx.file("/proc/net/tcp").unwrap_or_default();
    let tcp6 = ctx.file("/proc/net/tcp6").unwrap_or_default();
    let ext = outside_listeners(&tcp, &tcp6, &MAIL_PORTS);
    if ext.is_empty() {
        return Finding::pass("nothing listens for mail beyond loopback");
    }
    let mut f = Finding::fail(format!("a mail server listens on the network ({})", ext.join(", "))).items(ext);
    if ctx.have("postconf") {
        let now = ctx.cmd(&["postconf", "-h", "inet_interfaces"]).out.trim().to_string();
        f.items.push(format!("Postfix: inet_interfaces = {now} (the fix sets loopback-only)"));
    }
    f
}

/// Postfix: inet_interfaces = loopback-only, then a restart. Other MTAs are left to the admin.
pub fn mta_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    if !ctx.have("postconf") {
        return Err("only Postfix can be changed here (exim4: dpkg-reconfigure exim4-config, local delivery only; sendmail: DaemonPortOptions Addr=127.0.0.1)".into());
    }
    let now = ctx.cmd(&["postconf", "-h", "inet_interfaces"]).out.trim().to_string();
    let old = format!("inet_interfaces={}", if now.is_empty() { "all" } else { &now });
    let mut plan = Plan::default().step(Step::run_undo(&["postconf", "-e", "inet_interfaces=loopback-only"], &["postconf", "-e", &old]));
    plan.after.push(vec!["systemctl".into(), "restart".into(), "postfix".into()]);
    Ok(plan)
}

// --------------------------------------------------------------------------------- audit

/// What the fix writes: login UIDs that can't change once set, then the rules locked until boot.
pub const FINALIZE: &str = "/etc/audit/rules.d/99-ctrlpanel-finalize.rules";

/// The last -e line of audit rules (the mode they leave auditing in), and whether login UIDs are
/// made immutable.
pub fn audit_final(rules: &str) -> (Option<String>, bool) {
    let mut e = None;
    let mut immutable = false;
    for l in rules.lines() {
        let w: Vec<&str> = l.split('#').next().unwrap_or("").split_whitespace().collect();
        match w.as_slice() {
            ["-e", v, ..] => e = Some(v.to_string()),
            ["--loginuid-immutable", ..] => immutable = true,
            _ => {}
        }
    }
    (e, immutable)
}

/// The audit rules are locked (-e 2) and login UIDs immutable, at boot and now.
pub fn audit_immutable_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("a container can't run its own audit rules");
    }
    if !ctx.have("auditctl") {
        return Finding::na("auditd isn't installed");
    }
    if !ctx.blocked(["/etc/audit/rules.d", "/etc/audit/audit.rules"]).is_empty() {
        return Finding::error("can't read the audit rules (needs root)");
    }
    // what the next boot loads: augenrules (auditd.service on audit 3, audit-rules.service on
    // audit 4) rebuilds audit.rules from rules.d at every boot, in name order; while the rules
    // are locked it refuses to rebuild, so audit.rules can lag behind until then
    let mut parts = ctx.list("/etc/audit/rules.d");
    parts.retain(|n| n.ends_with(".rules"));
    parts.sort();
    let (src, rules) = if parts.is_empty() {
        ("/etc/audit/audit.rules", ctx.file("/etc/audit/audit.rules").unwrap_or_default())
    } else {
        ("/etc/audit/rules.d", parts.iter().filter_map(|n| ctx.file(&format!("/etc/audit/rules.d/{n}"))).collect::<Vec<_>>().join("\n"))
    };
    let (e, immutable) = audit_final(&rules);
    let mut bad = Vec::new();
    let mut warn = Vec::new();
    if e.as_deref() != Some("2") {
        bad.push(format!("{src} ends with {} at boot: anyone with root can change or stop auditing quietly", e.map(|v| format!("-e {v}")).unwrap_or_else(|| "no -e line".into())));
    }
    if !immutable {
        bad.push("no --loginuid-immutable: a root process can change its login UID and pass as someone else in the audit trail".into());
    }
    let s = ctx.cmd(&["auditctl", "-s"]);
    if bad.is_empty() && s.ok() && !s.out.lines().any(|l| l.trim() == "enabled 2") {
        warn.push("the rules lock auditing at the next boot; it isn't locked yet".into());
    }
    verdict(bad, warn, "the audit rules can be changed while the system runs", "the audit rules lock at the next boot", "the audit rules are locked until reboot, and login UIDs can't change")
}

/// A rules.d file with --loginuid-immutable and -e 2, then augenrules: it takes effect at the
/// next boot (loading it now would lock the rules this minute).
pub fn audit_immutable_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    if !ctx.have("augenrules") {
        return Err("augenrules isn't installed: add --loginuid-immutable and -e 2 at the end of /etc/audit/audit.rules by hand".into());
    }
    let mut plan = Plan::default().step(Step::Write {
        path: FINALIZE.into(),
        content: "# written by ctrlpanel: login UIDs can't change once set, and the rules lock until the next boot\n--loginuid-immutable\n-e 2\n".into(),
        mode: 0o640,
    });
    plan.after.push(vec!["augenrules".into()]);
    plan.notes.push("takes effect at the next boot; after that, audit rules change only with a reboot".into());
    Ok(plan)
}

// --------------------------------------------------------------------------------- modules

/// The kernel loads only signed modules, or none: lockdown, sig_enforce or modules_disabled.
pub fn lockdown_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("a container's kernel is its host's");
    }
    let lockdown = ctx.file("/sys/kernel/security/lockdown").unwrap_or_default();
    let mode = lockdown.split_whitespace().find(|w| w.starts_with('[')).map(|w| w.trim_matches(['[', ']']).to_string());
    let sig = ctx.file("/sys/module/module/parameters/sig_enforce").unwrap_or_default().trim() == "Y";
    let off = ctx.file("/proc/sys/kernel/modules_disabled").unwrap_or_default().trim() == "1";
    let mut on = Vec::new();
    if let Some(m) = mode.as_deref().filter(|m| *m != "none") {
        on.push(format!("lockdown is {m}"));
    }
    if sig {
        on.push("module.sig_enforce is on".into());
    }
    if off {
        on.push("kernel.modules_disabled is 1".into());
    }
    if on.is_empty() {
        let mut f = Finding::warn("any root process can load an unsigned kernel module (a kernel rootkit's way in)");
        f.items = vec![
            format!("lockdown: {}", if lockdown.trim().is_empty() { "not available".into() } else { lockdown.trim().to_string() }),
            "module.sig_enforce: off (module.sig_enforce=1 on the kernel command line, or lockdown=integrity)".into(),
            "kernel.modules_disabled: 0".into(),
        ];
        f
    } else {
        Finding::pass(format!("only signed modules load: {}", on.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(id: &str, version: &str, end: &str) -> Release {
        Release { id: id.into(), version: version.into(), name: format!("{id} {version}"), support_end: end.into() }
    }

    /// Dates, and each family's verdicts on the day this was written (2026-12-11) and around it.
    #[test]
    fn support() {
        assert_eq!(days("1970-01-01"), Some(0));
        assert_eq!(days("2026-12-11"), Some(20_798));
        assert_eq!(days("2000-03-01"), Some(11_017));
        assert_eq!(days("2026-13-01"), None);
        let today = days("2026-12-11").unwrap();
        let st = |r: &Release, esm: bool| support_verdict(r, None, today, esm).status;
        use crate::security::Status::*;
        // SUPPORT_END: Fedora, AlmaLinux, Rocky
        assert_eq!(st(&rel("fedora", "44", "2027-05-19"), false), Warn, "within 180 days");
        assert_eq!(st(&rel("almalinux", "9.9", "2032-06-01"), false), Pass);
        assert_eq!(st(&rel("fedora", "42", "2026-05-13"), false), Fail);
        // Debian: 13 supported; 12 on LTS since 2026-07-11; 10 past LTS
        assert_eq!(st(&rel("debian", "13", ""), false), Pass);
        let d12 = support_verdict(&rel("debian", "12", ""), None, today, false);
        assert!(d12.status == Warn && d12.detail.contains("2028-06-30"), "{}", d12.detail);
        assert_eq!(st(&rel("debian", "10", ""), false), Fail);
        assert_eq!(st(&rel("debian", "", ""), false), Na, "testing or sid");
        // Ubuntu: 24.04 standard; 20.04 only with ESM; 25.10 interim, ended
        assert_eq!(st(&rel("ubuntu", "24.04", ""), false), Pass);
        assert_eq!(st(&rel("ubuntu", "20.04", ""), false), Fail);
        assert_eq!(st(&rel("ubuntu", "20.04", ""), true), Pass);
        assert_eq!(st(&rel("ubuntu", "25.10", ""), false), Fail);
        assert_eq!(st(&rel("ubuntu", "26.10", ""), false), Pass);
        // RHEL from Red Hat's dates; CentOS Stream and others unknown
        assert_eq!(st(&rel("rhel", "9.9", ""), false), Pass);
        assert_eq!(support_verdict(&rel("rhel", "8.10", ""), None, days("2029-06-01").unwrap(), false).status, Fail);
        assert_eq!(st(&rel("centos", "9", ""), false), Info);
        assert_eq!(st(&rel("arch", "", ""), false), Na);
        // the system's own distro-info wins over the copy built in
        let csv = "version,codename,series,created,release,eol,eol-lts,eol-elts\n12,Bookworm,bookworm,2021-08-14,2023-06-10,2027-07-11,2029-06-30,2033-06-30\n";
        assert_eq!(support_verdict(&rel("debian", "12", ""), Some(csv), today, false).status, Pass);
    }

    /// Accounts with usable passwords and no inactivity lock, and the one the fix would lock now.
    #[test]
    fn inactive() {
        let today = days("2026-12-11").unwrap();
        let shadow = format!("root:$6$x:20000:0:99999:7:::\nalice:$y$x:20400:1:365:7:::\nbob:$y$x:20400:1:365:7:30::\nold:$y$x:19000:1:90:7:::\nlocked:!$y$x:20000:0:99999:7:::\nsvc:*:20000:0:99999:7:::\ncarol:$y$x:{}:1:365:7:60::\n", today - 10);
        let v = inactive_accounts(&shadow, today);
        assert_eq!(v, [("root".to_string(), -1, false), ("alice".to_string(), -1, false), ("old".to_string(), -1, true), ("carol".to_string(), 60, false)]);
    }

    /// Listeners on mail ports beyond loopback: 0.0.0.0:25 and [::]:587 count, 127.0.0.1:25 and
    /// [::1]:25 don't, nor a connection (01) or another port.
    #[test]
    fn mail_listeners() {
        let tcp = "  sl  local_address rem_address   st\n   0: 00000000:0019 00000000:0000 0A\n   1: 0100007F:0019 00000000:0000 0A\n   2: 00000000:0016 00000000:0000 0A\n   3: 0200000A:0019 0300000A:C000 01\n";
        let tcp6 = "  sl  local_address rem_address st\n   0: 00000000000000000000000000000000:024B 00000000000000000000000000000000:0000 0A\n   1: 00000000000000000000000001000000:0019 00000000000000000000000000000000:0000 0A\n";
        assert_eq!(outside_listeners(tcp, tcp6, &MAIL_PORTS), ["0.0.0.0:25", "[::]:587"]);
    }

    /// The last -e wins; --loginuid-immutable anywhere; comments ignored.
    #[test]
    fn audit_rules() {
        assert_eq!(audit_final("-D\n-e 2 # lock\n--loginuid-immutable\n"), (Some("2".into()), true));
        assert_eq!(audit_final("-e 2\n-a always,exit\n-e 1\n"), (Some("1".into()), false));
        assert_eq!(audit_final("# -e 2\n"), (None, false));
    }

    /// distro-info rows by version: Ubuntu's "24.04 LTS" matches 24.04, not 24.10.
    #[test]
    fn rows() {
        assert_eq!(distro_row(UBUNTU_CSV, "24.04").unwrap()["eol-esm"], "2034-04-25");
        assert_eq!(distro_row(UBUNTU_CSV, "24.10").unwrap()["eol"], "2025-07-10");
        assert_eq!(distro_row(DEBIAN_CSV, "12").unwrap()["eol-lts"], "2028-06-30");
        assert!(distro_row(DEBIAN_CSV, "1").is_none());
    }
}
