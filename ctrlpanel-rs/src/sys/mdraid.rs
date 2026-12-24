// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Software RAID: Linux md arrays managed with mdadm. Their state, members, rebuilds and
//! checks; a check or repair started and stopped; a member failed and removed; a disk added (a
//! spare when the array is whole); the arrays recorded in mdadm.conf; and what watches them
//! (mdadm's monitor) and checks them on a schedule.
//!
//! | What | Read from | Change with | Reference |
//! |---|---|---|---|
//! | arrays and members | /proc/mdstat; /sys/block/mdN/md/ (level, array_state, raid_disks, degraded, sync_action, sync_completed, sync_speed, mismatch_cnt, uuid, dev-*/state and slot) | | the kernel's md documentation (Documentation/admin-guide/md.rst) |
//! | name and UUID | `mdadm --detail --export` (MD_NAME, MD_DEVNAME, MD_UUID) | | mdadm(8) |
//! | a check or repair | | `mdadm --action=check`, `repair`, `idle` | mdadm(8) --action; md.rst sync_action |
//! | a member out | | `mdadm --manage MD --fail DEV --remove DEV` (undone with `--re-add`) | mdadm(8) MANAGE MODE |
//! | a disk in | | `mdadm --manage MD --add DEV` (undone by failing and removing it, then `--zero-superblock`) | mdadm(8) |
//! | mdadm.conf | /etc/mdadm.conf, else /etc/mdadm/mdadm.conf, and the .d folder next to it | ARRAY lines from `mdadm --detail --scan`; Debian copies the file into the initramfs (its initramfs-tools hook), so `update-initramfs -u` follows | mdadm.conf(5) |
//! | monitoring | a running `mdadm --monitor` (mdmonitor.service); MAILADDR or PROGRAM, or --syslog | `systemctl start mdmonitor.service` (on the RHEL family it starts only once /etc/mdadm.conf exists) | mdadm(8) MONITOR MODE |
//! | a periodic check | Debian: /etc/cron.d/mdadm (checkarray, unless AUTOCHECK=false in /etc/default/mdadm) or mdcheck_start.timer; RHEL family: raid-check.timer with ENABLED=yes in /etc/sysconfig/raid-check | | the distributions' mdadm packages |
//!
//! A member is the kernel's word for it (dev-NAME's state): `in_sync` is active, `faulty` has
//! failed, `spare` with a slot is being rebuilt into that slot, `spare` without one waits.
//! mdadm's own export calls a faulty member a spare, so roles come from sysfs.

use serde::Serialize;

use crate::engine::{Plan, Step};
use crate::distro::Family;
use crate::security::Ctx;

/// One member device of an array.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Member {
    /// The kernel's name for it (sdb1, vdc, nvme0n1p2).
    pub name: String,
    /// Its device path.
    pub dev: String,
    /// Its position in the array; None for a spare or a failed member.
    pub slot: Option<u32>,
    /// The kernel's state words (in_sync, faulty, spare, writemostly, write_error...).
    pub state: String,
    /// Read errors corrected on it.
    pub errors: u64,
}

impl Member {
    /// Its role: active, faulty, rebuilding (a spare given a slot), spare, or the state as the
    /// kernel gives it.
    pub fn role(&self) -> String {
        let has = |w: &str| self.state.split(',').any(|s| s.trim() == w);
        if has("faulty") {
            "faulty".into()
        } else if has("in_sync") {
            "active".into()
        } else if has("spare") && self.slot.is_some() {
            "rebuilding".into()
        } else if has("spare") {
            "spare".into()
        } else if has("journal") {
            "journal".into()
        } else {
            self.state.clone()
        }
    }
}

/// One md array.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Array {
    /// The kernel's name (md0, md127).
    pub name: String,
    /// Its device path (/dev/md0).
    pub dev: String,
    /// The name it was created with (MD_NAME: host:name), empty when unknown.
    pub label: String,
    /// raid0, raid1, raid4, raid5, raid6, raid10, linear...
    pub level: String,
    /// The kernel's array_state (clean, active, inactive, readonly...).
    pub state: String,
    /// How many members it is made of.
    pub raid_disks: u32,
    /// How many of them are missing or failed.
    pub degraded: u32,
    /// What it is doing: idle, check, repair, resync, recover, reshape, frozen; empty for
    /// levels without redundancy.
    pub action: String,
    /// How far that is, in percent.
    pub progress: Option<f64>,
    /// How fast, KiB/s.
    pub speed_kib: Option<u64>,
    /// When it should finish, as /proc/mdstat says (`3.4min`).
    pub finish: String,
    /// Sectors a check found different (or a repair rewrote).
    pub mismatch: u64,
    /// Its size, bytes.
    pub size: u64,
    /// How much of each member it uses, KiB.
    pub component_kib: u64,
    /// The superblock format (1.2, 0.90, external:imsm).
    pub metadata: String,
    /// Its UUID as mdadm writes it (8 hex digits, 4 times, with colons).
    pub uuid: String,
    /// Whether mdadm.conf names it (by UUID).
    pub in_conf: bool,
    /// Its members.
    pub members: Vec<Member>,
}

impl Array {
    /// Whether the level keeps redundant copies (and so can lose a member, rebuild and check).
    pub fn redundant(&self) -> bool {
        matches!(self.level.as_str(), "raid1" | "raid4" | "raid5" | "raid6" | "raid10")
    }

    /// How many members it can lose and keep working: every copy but one for raid1, two for
    /// raid6, one for raid4, raid5 and raid10 (which may survive more, depending on which).
    pub fn tolerates(&self) -> u32 {
        match self.level.as_str() {
            "raid1" => self.raid_disks.saturating_sub(1),
            "raid6" => 2,
            "raid4" | "raid5" | "raid10" => 1,
            _ => 0,
        }
    }

    /// A short word for its health: inactive, failed, degraded, rebuilding, checking, ok...
    pub fn health(&self) -> String {
        let pct = self.progress.map(|p| format!(" {p:.1}%")).unwrap_or_default();
        if self.state == "inactive" || self.state == "clear" {
            return "inactive".into();
        }
        if self.redundant() && self.degraded > self.tolerates() {
            return "failed".into();
        }
        match self.action.as_str() {
            "recover" => format!("rebuilding{pct}"),
            "resync" => format!("resyncing{pct}"),
            "reshape" => format!("reshaping{pct}"),
            "check" => format!("checking{pct}"),
            "repair" => format!("repairing{pct}"),
            _ if self.degraded > 0 => format!("degraded ({} missing)", self.degraded),
            _ if self.members.iter().any(|m| m.role() == "faulty") => "failed member".into(),
            _ => "ok".into(),
        }
    }

    /// Whether it needs attention: missing or failed members, inactive, or mismatches found.
    pub fn trouble(&self) -> bool {
        self.state == "inactive" || self.degraded > 0 || self.members.iter().any(|m| m.role() == "faulty")
    }
}

/// Software RAID here.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// mdadm is installed.
    pub installed: bool,
    /// The arrays.
    pub arrays: Vec<Array>,
    /// The configuration file mdadm reads (or would create).
    pub conf: String,
    /// Whether it exists.
    pub conf_exists: bool,
    /// MAILADDR: where the monitor mails alerts.
    pub mailaddr: String,
    /// PROGRAM: what the monitor runs on an event.
    pub program: String,
    /// The running monitor's command line (`mdadm --monitor --scan`), if one runs.
    pub monitor: Option<String>,
    /// What checks the arrays on a schedule (Debian's checkarray cron job, mdcheck_start.timer,
    /// raid-check.timer); None when nothing does.
    pub scrub: Option<String>,
}

impl State {
    /// Whether the monitor sends its alerts anywhere: by mail (with a mail program to send it),
    /// through a program, or to syslog.
    pub fn alerts_go(&self, have_sendmail: bool) -> bool {
        let syslog = self.monitor.as_deref().is_some_and(|m| m.split_whitespace().any(|w| w == "--syslog" || w == "-y"));
        syslog || !self.program.is_empty() || (!self.mailaddr.is_empty() && have_sendmail)
    }
}

/// One array as /proc/mdstat gives it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stat {
    /// md0.
    pub name: String,
    /// active or inactive.
    pub active: bool,
    /// raid1... (empty for an inactive array).
    pub level: String,
    /// Members with their flags: (name, index, flags such as F, S, W, R, J).
    pub members: Vec<(String, u32, String)>,
    /// What runs (check, resync, recovery, reshape, repair), its percent, finish, speed (KiB/s).
    pub progress: Option<(String, f64, String, u64)>,
}

/// The arrays /proc/mdstat lists.
pub fn parse_mdstat(text: &str) -> Vec<Stat> {
    let mut out: Vec<Stat> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some((name, rest)) = line.split_once(" : ")
            && name.starts_with("md")
            && !name.contains(' ')
        {
            let mut w = rest.split_whitespace();
            let active = w.next() == Some("active");
            let mut s = Stat { name: name.to_string(), active, ..Default::default() };
            for x in w {
                if x.starts_with('(') {
                    // (auto-read-only) and the like
                    continue;
                }
                match x.split_once('[') {
                    Some((dev, tail)) => {
                        let (idx, flags) = tail.split_once(']').unwrap_or((tail, ""));
                        s.members.push((dev.to_string(), idx.parse().unwrap_or(0), flags.trim_matches(|c| c == '(' || c == ')').to_string()));
                    }
                    None if s.level.is_empty() && s.members.is_empty() => s.level = x.to_string(),
                    None => {}
                }
            }
            out.push(s);
        } else if let Some(s) = out.last_mut()
            && t.contains('%')
            && t.contains(" = ")
        {
            // [=>....]  recovery = 12.6% (33024/261120) finish=0.5min speed=33024K/sec
            let what = t.split(" = ").next().unwrap_or("").split_whitespace().last().unwrap_or("").to_string();
            let pct = t.split(" = ").nth(1).and_then(|r| r.split('%').next()).and_then(|p| p.trim().parse::<f64>().ok()).unwrap_or(0.0);
            let field = |k: &str| t.split_whitespace().find_map(|w| w.strip_prefix(k)).unwrap_or("").to_string();
            let speed = field("speed=").trim_end_matches("K/sec").parse().unwrap_or(0);
            s.progress = Some((what, pct, field("finish="), speed));
        }
    }
    out
}

/// The UUID in a comparable form: its hex digits, lower case (mdadm writes 8:8:8:8, sysfs
/// 8-4-4-4-12).
pub fn uuid_key(u: &str) -> String {
    u.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase()
}

/// KEY=value lines (mdadm --export) as pairs.
fn export(text: &str) -> Vec<(String, String)> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect()
}

/// The configuration file mdadm reads: /etc/mdadm.conf, else /etc/mdadm/mdadm.conf (mdadm's
/// CONFFILE and CONFFILE2); where neither exists, the one the family's package uses.
pub fn conf_path(ctx: &Ctx) -> String {
    for p in ["/etc/mdadm.conf", "/etc/mdadm/mdadm.conf"] {
        if ctx.exists(p) {
            return p.into();
        }
    }
    if ctx.family == Family::Debian { "/etc/mdadm/mdadm.conf".into() } else { "/etc/mdadm.conf".into() }
}

/// mdadm.conf's text and that of the .conf files in the .d folder next to it, joined.
fn conf_text(ctx: &Ctx, path: &str) -> String {
    let mut text = ctx.file(path).unwrap_or_default();
    let dir = format!("{path}.d");
    for n in ctx.list(&dir) {
        if n.ends_with(".conf") {
            text.push('\n');
            text.push_str(&ctx.file(&format!("{dir}/{n}")).unwrap_or_default());
        }
    }
    text
}

/// The UUIDs mdadm.conf's ARRAY lines name (comparable form), and its MAILADDR and PROGRAM.
/// A line that starts with white space continues the one before (mdadm.conf(5)).
pub fn parse_conf(text: &str) -> (Vec<String>, String, String) {
    let mut lines: Vec<String> = Vec::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("");
        if l.trim().is_empty() {
            continue;
        }
        if l.starts_with(char::is_whitespace) && !lines.is_empty() {
            let last = lines.len() - 1;
            lines[last].push(' ');
            lines[last].push_str(l.trim());
        } else {
            lines.push(l.trim().to_string());
        }
    }
    let (mut uuids, mut mail, mut program) = (Vec::new(), String::new(), String::new());
    for l in &lines {
        let mut w = l.split_whitespace();
        let kw = w.next().unwrap_or("").to_ascii_uppercase();
        // keywords may be shortened to their first three letters (mdadm.conf(5))
        if "ARRAY".starts_with(&kw) && kw.len() >= 3 {
            for x in w {
                if let Some(u) = x.strip_prefix("UUID=").or_else(|| x.strip_prefix("uuid=")) {
                    uuids.push(uuid_key(u));
                }
            }
        } else if "MAILADDR".starts_with(&kw) && kw.len() >= 3 && mail.is_empty() {
            mail = w.next().unwrap_or("").to_string();
        } else if "PROGRAM".starts_with(&kw) && kw.len() >= 3 && program.is_empty() {
            program = w.collect::<Vec<_>>().join(" ");
        }
    }
    (uuids, mail, program)
}

/// A sysfs value, trimmed.
fn attr(ctx: &Ctx, path: &str) -> String {
    ctx.file(path).map(|t| t.trim().to_string()).unwrap_or_default()
}

/// The running mdadm monitor's command line, from /proc/PID/cmdline.
fn monitor(ctx: &Ctx) -> Option<String> {
    ctx.list("/proc").into_iter().filter(|p| p.chars().all(|c| c.is_ascii_digit())).find_map(|pid| {
        let (raw, _) = crate::sys::proc::strings(ctx.root.p(&format!("/proc/{pid}/cmdline")), crate::sys::proc::ARGS_MAX).ok()?;
        let argv: Vec<String> = raw.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        let prog = argv.first()?.rsplit('/').next()?.to_string();
        (prog == "mdadm" && argv.iter().any(|a| a == "--monitor" || a == "--follow" || a == "-F")).then(|| argv.join(" "))
    })
}

/// What checks the arrays on a schedule, if anything.
fn scrub(ctx: &Ctx) -> Option<String> {
    let enabled = |unit: &str| {
        let o = ctx.cmd(&["systemctl", "is-enabled", unit]);
        o.code == 0 && o.out.trim() == "enabled"
    };
    if ctx.family == Family::Debian {
        let cron = ctx.file("/etc/cron.d/mdadm").is_some_and(|t| t.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("checkarray")));
        let auto = !ctx.file("/etc/default/mdadm").is_some_and(|t| t.lines().any(|l| l.trim().trim_matches('"') == "AUTOCHECK=false" || l.trim() == "AUTOCHECK=\"false\""));
        if cron && auto {
            return Some("checkarray, the first Sunday of the month (/etc/cron.d/mdadm)".into());
        }
    }
    if ctx.exists("/etc/systemd/system/mdmonitor.service.wants/mdcheck_start.timer") || enabled("mdcheck_start.timer") {
        return Some("mdcheck_start.timer, the first Sunday of the month".into());
    }
    if enabled("raid-check.timer") {
        let on = !ctx.file("/etc/sysconfig/raid-check").is_some_and(|t| t.lines().any(|l| l.trim().replace('"', "") == "ENABLED=no"));
        if on {
            return Some("raid-check.timer, every Sunday (/etc/sysconfig/raid-check)".into());
        }
    }
    None
}

/// Software RAID here.
pub fn read(ctx: &Ctx) -> State {
    let conf = conf_path(ctx);
    let (uuids, mailaddr, program) = parse_conf(&conf_text(ctx, &conf));
    let stats = parse_mdstat(&ctx.file("/proc/mdstat").unwrap_or_default());
    let mut arrays = Vec::new();
    for s in &stats {
        let base = format!("/sys/block/{}/md", s.name);
        let a_ = |n: &str| attr(ctx, &format!("{base}/{n}"));
        let num = |n: &str| a_(n).parse::<u64>().ok();
        let mut members: Vec<Member> = ctx
            .list(&base)
            .into_iter()
            .filter_map(|n| n.strip_prefix("dev-").map(str::to_string))
            .map(|n| {
                let d = format!("{base}/dev-{n}");
                Member { dev: format!("/dev/{n}"), slot: attr(ctx, &format!("{d}/slot")).parse().ok(), state: attr(ctx, &format!("{d}/state")), errors: attr(ctx, &format!("{d}/errors")).parse().unwrap_or(0), name: n }
            })
            .collect();
        if members.is_empty() {
            // no sysfs (or not readable): /proc/mdstat's flags
            members = s
                .members
                .iter()
                .map(|(n, i, f)| {
                    let state = if f.contains('F') { "faulty" } else if f.contains('S') { "spare" } else { "in_sync" };
                    Member { name: n.clone(), dev: format!("/dev/{n}"), slot: (state == "in_sync").then_some(*i), state: state.into(), errors: 0 }
                })
                .collect();
        }
        members.sort_by_key(|m| (m.slot.is_none(), m.slot, m.name.clone()));
        let ex = export(&ctx.cmd(&["mdadm", "--detail", "--export", &format!("/dev/{}", s.name)]).out);
        let get = |k: &str| ex.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
        let mut uuid = get("MD_UUID");
        if uuid.is_empty() {
            uuid = a_("uuid");
        }
        let completed = a_("sync_completed");
        let sys_pct = completed.split_once('/').and_then(|(d, t)| Some((d.trim().parse::<f64>().ok()?, t.trim().parse::<f64>().ok()?))).filter(|(_, t)| *t > 0.0).map(|(d, t)| 100.0 * d / t);
        let action = a_("sync_action");
        let progress = if action.is_empty() || action == "idle" || action == "frozen" { None } else { s.progress.as_ref().map(|p| p.1).or(sys_pct) };
        let level = if a_("level").is_empty() { s.level.clone() } else { a_("level") };
        let state = if a_("array_state").is_empty() { if s.active { "active".into() } else { "inactive".into() } } else { a_("array_state") };
        arrays.push(Array {
            name: s.name.clone(),
            dev: format!("/dev/{}", s.name),
            label: get("MD_NAME"),
            level,
            state,
            raid_disks: num("raid_disks").unwrap_or(s.members.len() as u64) as u32,
            degraded: num("degraded").unwrap_or(0) as u32,
            speed_kib: if progress.is_some() { num("sync_speed").or(s.progress.as_ref().map(|p| p.3)) } else { None },
            finish: if progress.is_some() { s.progress.as_ref().map(|p| p.2.clone()).unwrap_or_default() } else { String::new() },
            progress,
            action,
            mismatch: num("mismatch_cnt").unwrap_or(0),
            size: attr(ctx, &format!("/sys/block/{}/size", s.name)).parse::<u64>().unwrap_or(0) * 512,
            component_kib: num("component_size").unwrap_or(0),
            metadata: if get("MD_METADATA").is_empty() { a_("metadata_version") } else { get("MD_METADATA") },
            in_conf: !uuid.is_empty() && uuids.contains(&uuid_key(&uuid)),
            uuid,
            members,
        });
    }
    State { installed: ctx.have("mdadm"), arrays, conf_exists: ctx.exists(&conf), conf, mailaddr, program, monitor: monitor(ctx), scrub: scrub(ctx) }
}

/// The array named `name` (md0 or /dev/md0).
pub fn find<'a>(st: &'a State, name: &str) -> Result<&'a Array, String> {
    let n = name.trim_start_matches("/dev/");
    st.arrays.iter().find(|a| a.name == n || a.dev == name).ok_or_else(|| format!("no md array {name} here ({})", if st.arrays.is_empty() { "there are none".to_string() } else { st.arrays.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ") }))
}

/// The plan that starts a check or a repair of array `a`, or stops one (`idle`).
pub fn action_plan(a: &Array, act: &str) -> Result<Plan, String> {
    if !a.redundant() {
        return Err(format!("{} is {}: without redundant copies there is nothing to check", a.name, a.level));
    }
    let set = format!("--action={act}");
    match act {
        "check" | "repair" => {
            if a.action != "idle" {
                return Err(format!("{} is busy ({}): a {act} starts once it is idle", a.name, a.action));
            }
            if a.degraded > 0 {
                return Err(format!("{} is degraded: rebuild it first (a {act} compares copies it doesn't have)", a.name));
            }
            let mut p = Plan::new(format!("{} {}", if act == "check" { "Check" } else { "Repair" }, a.dev), "storage").step(Step::run_undo(&["mdadm", &set, &a.dev], &["mdadm", "--action=idle", &a.dev]));
            p.notes.push("reads every block of every member; other I/O slows meanwhile (the kernel's limits: /proc/sys/dev/raid/speed_limit_min and _max)".into());
            if act == "check" {
                p.notes.push("finds blocks whose copies differ and counts them (mismatch_cnt) without changing them".into());
            } else {
                p.notes.push("rewrites the blocks whose copies differ: on raid1 and raid10 one copy wins, chosen by md, not by which is right".into());
            }
            p.notes.push("a rollback stops it; started again, it begins from the start".into());
            Ok(p)
        }
        "idle" => {
            if a.action != "check" && a.action != "repair" {
                return Err(format!("{} isn't checking ({}): only a check or a repair is stopped here", a.name, if a.action.is_empty() { "idle" } else { &a.action }));
            }
            let back = format!("--action={}", a.action);
            Ok(Plan::new(format!("Stop the {} of {}", a.action, a.dev), "storage").step(Step::run_undo(&["mdadm", "--action=idle", &a.dev], &["mdadm", &back, &a.dev])).note("a rollback starts it again, from the start"))
        }
        _ => Err(format!("unknown action {act}: check, repair or idle")),
    }
}

/// The command that puts former member `dev` back into array `md`: `--re-add` (only what changed
/// is copied, with a write-intent bitmap), else, when mdadm refuses that, its old superblock
/// cleared and the disk added afresh (all of it copied): mdadm won't `--add` a disk whose
/// superblock says it was an active member. The names go to sh as arguments, not into the script.
pub fn readd(md: &str, dev: &str) -> Vec<String> {
    crate::engine::owned(&["sh", "-c", "mdadm --manage \"$1\" --re-add \"$2\" || { mdadm --zero-superblock \"$2\" && mdadm --manage \"$1\" --add \"$2\"; }", "sh", md, dev])
}

/// The plan that takes member `member` (sdb1 or /dev/sdb1) out of array `a`: an active one is
/// failed first. Refused when the array would be left with less than it needs to keep working.
pub fn remove_plan(a: &Array, member: &str) -> Result<Plan, String> {
    let n = member.trim_start_matches("/dev/");
    let m = a.members.iter().find(|m| m.name == n).ok_or_else(|| format!("{member} isn't a member of {} ({})", a.name, a.members.iter().map(|m| m.name.as_str()).collect::<Vec<_>>().join(", ")))?;
    let role = m.role();
    let mut p = Plan::new(format!("Take {} out of {}", m.dev, a.dev), "storage");
    match role.as_str() {
        "faulty" => {
            p.steps.push(Step::Run { argv: crate::engine::owned(&["mdadm", "--manage", &a.dev, "--remove", &m.dev]), undo: Some(readd(&a.dev, &m.dev)) });
            p.notes.push("it had failed already; add a new disk (a) to rebuild".into());
        }
        "spare" => {
            p.steps.push(Step::run_undo(&["mdadm", "--manage", &a.dev, "--remove", &m.dev], &["mdadm", "--manage", &a.dev, "--add", &m.dev]));
            p.notes.push("a spare holds no data: the array is as it was, without a disk to rebuild onto".into());
        }
        "rebuilding" => {
            // not counted as working yet: taking it out leaves the array as degraded as it is
            p.steps.push(Step::Run { argv: crate::engine::owned(&["mdadm", "--manage", &a.dev, "--fail", &m.dev, "--remove", &m.dev]), undo: Some(readd(&a.dev, &m.dev)) });
            p.notes.push(format!("{} is being rebuilt: its copy isn't complete, and taking it out stops the rebuild ({} stays degraded)", m.name, a.name));
        }
        _ => {
            if !a.redundant() {
                return Err(format!("{} is {}: every member holds part of the data, so none can come out", a.name, a.level));
            }
            if a.degraded + 1 > a.tolerates() {
                return Err(format!("{} can lose {} member{} and has lost {}: taking {} out would stop it", a.name, a.tolerates(), if a.tolerates() == 1 { "" } else { "s" }, a.degraded, m.name));
            }
            p.steps.push(Step::Run { argv: crate::engine::owned(&["mdadm", "--manage", &a.dev, "--fail", &m.dev, "--remove", &m.dev]), undo: Some(readd(&a.dev, &m.dev)) });
            let spare = a.members.iter().any(|x| x.role() == "spare");
            p.notes.push(if spare { "a spare takes its place and is rebuilt at once".to_string() } else { format!("{} runs degraded until a disk is added (a)", a.name) });
            p.notes.push("a rollback adds it back: with a write-intent bitmap only what changed is copied (--re-add), otherwise all of it".into());
        }
    }
    Ok(p)
}

/// A block device path as this module accepts it: /dev/ and a name of letters, digits and _ - .
/// (and / for /dev/disk/by-id/...).
pub fn valid_dev(s: &str) -> bool {
    s.len() > 5 && s.starts_with("/dev/") && !s.contains("..") && s[5..].chars().all(|c| c.is_ascii_alphanumeric() || "/_-.:".contains(c))
}

/// What is on a device now, from `lsblk -dnbP -o SIZE,FSTYPE,PTTYPE,MOUNTPOINT`: its size in
/// bytes, its signature (file system, partition table, linux_raid_member...), where it is
/// mounted. None when lsblk doesn't know it.
pub fn device_use(ctx: &Ctx, dev: &str) -> Option<(u64, String, String)> {
    let o = ctx.cmd(&["lsblk", "-dnbP", "-o", "SIZE,FSTYPE,PTTYPE,MOUNTPOINT", "--", dev]);
    if o.code != 0 || o.out.trim().is_empty() {
        return None;
    }
    let line = o.out.lines().next().unwrap_or("");
    let get = |k: &str| line.split(&format!("{k}=\"")).nth(1).and_then(|r| r.split('"').next()).unwrap_or("").to_string();
    let sig = [get("FSTYPE"), get("PTTYPE")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    Some((get("SIZE").parse().unwrap_or(0), sig, get("MOUNTPOINT")))
}

/// The plan that adds disk `dev` to array `a`: rebuilt into a missing slot at once, or kept as a
/// spare when nothing is missing. The disk must be unmounted and hold nothing, unless it is a
/// former member of this same array coming back; and big enough.
pub fn add_plan(ctx: &Ctx, st: &State, a: &Array, dev: &str) -> Result<Plan, String> {
    if !valid_dev(dev) {
        return Err("Device: a path such as /dev/sdc or /dev/sdc1".into());
    }
    if !a.redundant() {
        return Err(format!("{} is {}: a disk is added to it by growing it (mdadm --grow), which ctrlpanel leaves to you", a.name, a.level));
    }
    let name = dev.trim_start_matches("/dev/");
    for x in &st.arrays {
        if x.members.iter().any(|m| m.dev == dev || m.name == name) {
            return Err(format!("{dev} is in {} already", x.name));
        }
    }
    let (size, sig, mounted) = device_use(ctx, dev).ok_or_else(|| format!("{dev} isn't a block device lsblk knows"))?;
    if !mounted.is_empty() {
        return Err(format!("{dev} is mounted at {mounted}: unmount it first"));
    }
    let base = name.rsplit('/').next().unwrap_or(name);
    let holders: Vec<String> = ctx.list(&format!("/sys/class/block/{base}/holders")).into_iter().filter(|h| !h.is_empty()).collect();
    if !holders.is_empty() {
        // dm-N by device-mapper's own name (vgdemo-home), as lsblk shows it
        let named: Vec<String> = holders.iter().map(|h| ctx.file(&format!("/sys/class/block/{h}/dm/name")).map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| h.clone())).collect();
        return Err(format!("{dev} is in use (by {}): it can't join an array", named.join(", ")));
    }
    let mut p = Plan::new(format!("Add {dev} to {}", a.dev), "storage");
    let mut former = false;
    if !sig.is_empty() {
        // a former member of this array may come back; anything else is someone's data
        let ex = export(&ctx.cmd(&["mdadm", "--examine", "--export", dev]).out);
        let its = ex.iter().find(|(k, _)| k == "MD_UUID").map(|(_, v)| uuid_key(v));
        if sig == "linux_raid_member" && its.as_deref() == Some(uuid_key(&a.uuid).as_str()) {
            former = true;
            p.notes.push(format!("{dev} was a member of {} before: it comes back (re-added; if mdadm refuses, its old superblock is cleared and it is added afresh)", a.name));
        } else {
            return Err(format!("{dev} holds {sig}: adding it would overwrite that (wipe it in Disks first if it is meant to go)"));
        }
    }
    if a.component_kib > 0 && size < a.component_kib * 1024 {
        return Err(format!("{dev} is {} and {} needs {} on each member", crate::util::fmt_bytes(size), a.name, crate::util::fmt_bytes(a.component_kib * 1024)));
    }
    // a rollback takes it out, then clears the md superblock the add wrote on it
    p.steps.push(Step::run_undo(&["true"], &["mdadm", "--zero-superblock", dev]));
    let fwd = if former { readd(&a.dev, dev) } else { crate::engine::owned(&["mdadm", "--manage", &a.dev, "--add", dev]) };
    p.steps.push(Step::Run { argv: fwd, undo: Some(crate::engine::owned(&["mdadm", "--manage", &a.dev, "--fail", dev, "--remove", dev])) });
    let missing = a.degraded > 0;
    p.notes.push(if missing { format!("{} is missing {}: {dev} is rebuilt into it at once (Storage › RAID shows how far)", a.name, if a.degraded == 1 { "a member".to_string() } else { format!("{} members", a.degraded) }) } else { format!("nothing is missing: {dev} waits as a spare, rebuilt when a member fails") });
    p.notes.push(format!("whatever was on {dev} is overwritten"));
    if a.component_kib > 0 && size > a.component_kib * 1024 + 64 * 1024 * 1024 {
        p.notes.push(format!("{} uses {} of it; the rest stays unused", a.name, crate::util::fmt_bytes(a.component_kib * 1024)));
    }
    Ok(p)
}

/// The disks and partitions that could join array `a`: blank (no file system, partition table
/// or other signature), unmounted, used by nothing, not in an array, and at least as big as each
/// of its members. From `lsblk -nbP -o KNAME,SIZE,TYPE,FSTYPE,PTTYPE,MOUNTPOINT`.
pub fn candidates(ctx: &Ctx, st: &State, a: &Array) -> Vec<(String, u64)> {
    let o = ctx.cmd(&["lsblk", "-nbP", "-o", "KNAME,SIZE,TYPE,FSTYPE,PTTYPE,MOUNTPOINT"]);
    let mut out = Vec::new();
    for line in o.out.lines() {
        let get = |k: &str| line.split(&format!("{k}=\"")).nth(1).and_then(|r| r.split('"').next()).unwrap_or("").to_string();
        let (name, size) = (get("KNAME"), get("SIZE").parse::<u64>().unwrap_or(0));
        if !matches!(get("TYPE").as_str(), "disk" | "part") || name.is_empty() || !get("FSTYPE").is_empty() || !get("PTTYPE").is_empty() || !get("MOUNTPOINT").is_empty() {
            continue;
        }
        if size < a.component_kib * 1024 || st.arrays.iter().any(|x| x.members.iter().any(|m| m.name == name)) {
            continue;
        }
        if !ctx.list(&format!("/sys/class/block/{name}/holders")).is_empty() {
            continue;
        }
        out.push((format!("/dev/{name}"), size));
    }
    out
}

/// mdadm.conf with ARRAY lines added for `arrays` (each as `mdadm --detail --scan` writes it:
/// the lines of `scan` that name one of them by UUID), and, when nothing says where alerts go,
/// `MAILADDR root` on Debian's family (whose monitor runs without --syslog).
pub fn conf_with(text: &str, scan: &str, arrays: &[&Array], family: Family) -> String {
    let mut out = text.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if out.is_empty() {
        out.push_str("# mdadm.conf, written by ctrlpanel (mdadm.conf(5))\n");
        if family == Family::Debian {
            out.push_str("HOMEHOST <system>\nMAILADDR root\n");
        }
    }
    let wanted: Vec<String> = arrays.iter().map(|a| uuid_key(&a.uuid)).collect();
    let mut added = Vec::new();
    for l in scan.lines() {
        if l.starts_with("ARRAY") && l.split_whitespace().any(|w| w.strip_prefix("UUID=").is_some_and(|u| wanted.contains(&uuid_key(u)))) {
            added.push(l.trim_end().to_string());
        }
    }
    if !added.is_empty() {
        out.push_str("\n# arrays recorded by ctrlpanel (mdadm --detail --scan)\n");
        for l in added {
            out.push_str(&l);
            out.push('\n');
        }
    }
    out
}

/// `write` (mdadm.conf), wrapped on Debian's family in `update-initramfs -u` after it and, for a
/// rollback, before it (a no-op forward whose undo runs once the file is back): the initramfs
/// carries a copy of mdadm.conf (Debian's initramfs-tools hook). Steps rather than `Plan::after`,
/// for their longer timeout: a rebuild takes minutes on slow machines.
/// A new file under SELinux gets its directory's label (etc_t), where the policy has one of its
/// own for mdadm.conf (mdadm_conf_t, `matchpathcon /etc/mdadm.conf`): restorecon gives it that.
/// A file being replaced keeps its label (the engine copies it). A rollback removes a new file.
fn with_initramfs(ctx: &Ctx, write: Step) -> Vec<Step> {
    let new_labeled = match &write {
        Step::Write { path, .. } if !ctx.exists(path) && ctx.exists("/sys/fs/selinux/enforce") && ctx.have("restorecon") => Some(Step::Run { argv: crate::engine::owned(&["restorecon", "--", path]), undo: Some(crate::engine::owned(&["true"])) }),
        _ => None,
    };
    let mut v = vec![write];
    v.extend(new_labeled);
    if ctx.family == Family::Debian && (ctx.have("update-initramfs") || ctx.exists("/usr/sbin/update-initramfs")) {
        v.insert(0, Step::run_undo(&["true"], &["update-initramfs", "-u"]));
        v.push(Step::run_undo(&["update-initramfs", "-u"], &["true"]));
    }
    v
}

/// The plan that records in mdadm.conf the arrays it doesn't name, so they keep their names at
/// boot and the monitor knows them. Debian's initramfs carries a copy of the file: it is
/// regenerated after the change, and again after a rollback.
pub fn conf_plan(ctx: &Ctx, st: &State) -> Result<Plan, String> {
    let missing: Vec<&Array> = st.arrays.iter().filter(|a| !a.in_conf && !a.uuid.is_empty()).collect();
    if missing.is_empty() {
        return Err(if st.arrays.is_empty() { "there are no md arrays".into() } else { format!("{} names every array already", st.conf) });
    }
    let scan = ctx.cmd(&["mdadm", "--detail", "--scan"]);
    if scan.code != 0 {
        return Err(format!("mdadm --detail --scan failed: {}", scan.err.trim()));
    }
    let text = ctx.file(&st.conf).unwrap_or_default();
    let new = conf_with(&text, &scan.out, &missing, ctx.family);
    if new == text {
        return Err("mdadm --detail --scan doesn't list them".into());
    }
    let mut p = Plan::new(format!("Record {} in {}", missing.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", "), st.conf), "storage");
    p.steps.extend(with_initramfs(ctx, Step::Write { path: st.conf.clone(), content: new, mode: 0o644 }));
    if p.steps.len() > 1 {
        p.notes.push("then update-initramfs -u: the initramfs carries a copy of mdadm.conf (Debian's mdadm hook); a rollback rebuilds it again".into());
    } else if ctx.family == Family::Rhel {
        p.notes.push("dracut copies /etc/mdadm.conf into the initramfs when it is next built (dracut -f, or a kernel update); that matters when the system boots from an array".into());
    }
    if !st.conf_exists && ctx.family == Family::Rhel {
        p.notes.push("mdmonitor.service starts only once /etc/mdadm.conf exists (its ConditionPathExists): start it then (ctrlpanel fix stor-md-monitor)".into());
    }
    Ok(p)
}

/// The plan that gets mdadm's monitor running: the configuration it needs first (RHEL's unit
/// waits for /etc/mdadm.conf; Debian's needs MAILADDR or PROGRAM, since it runs without
/// --syslog), then the service started, and enabled where it has an [Install] section.
pub fn monitor_plan(ctx: &Ctx, st: &State) -> Result<Plan, String> {
    if st.arrays.iter().all(|a| !a.redundant()) {
        return Err("no array with redundancy here: nothing for the monitor to watch".into());
    }
    let mut p = Plan::new("Start mdadm's monitor (mdmonitor.service)", "storage");
    let text = ctx.file(&st.conf).unwrap_or_default();
    let needs_conf = !st.conf_exists || (ctx.family == Family::Debian && st.mailaddr.is_empty() && st.program.is_empty());
    if needs_conf {
        let scan = ctx.cmd(&["mdadm", "--detail", "--scan"]).out;
        let missing: Vec<&Array> = st.arrays.iter().filter(|a| !a.in_conf).collect();
        let mut new = conf_with(&text, &scan, &missing, ctx.family);
        if ctx.family == Family::Debian && st.mailaddr.is_empty() && st.program.is_empty() && !new.lines().any(|l| l.trim_start().starts_with("MAILADDR")) {
            new.push_str("MAILADDR root\n");
        }
        p.steps.extend(with_initramfs(ctx, Step::Write { path: st.conf.clone(), content: new, mode: 0o644 }));
    }
    if st.monitor.is_none() {
        // Debian's unit is static (udev starts it); the RHEL family's is enabled by its preset
        let enabled = ctx.cmd(&["systemctl", "is-enabled", "mdmonitor.service"]).out.trim().to_string();
        if enabled == "disabled" {
            p.steps.push(Step::run_undo(&["systemctl", "enable", "--now", "mdmonitor.service"], &["systemctl", "disable", "--now", "mdmonitor.service"]));
        } else {
            p.steps.push(Step::run_undo(&["systemctl", "start", "mdmonitor.service"], &["systemctl", "stop", "mdmonitor.service"]));
        }
        p.steps.push(Step::check(&["systemctl", "is-active", "--quiet", "mdmonitor.service"]));
    }
    if p.steps.is_empty() {
        return Err("mdadm's monitor runs already".into());
    }
    p.notes.push("it reports a failed member, a degraded array, a finished rebuild and more (mdadm(8), MONITOR MODE)".into());
    if !st.alerts_go(ctx.exists("/usr/sbin/sendmail")) && ctx.family == Family::Debian {
        p.notes.push("alerts go to MAILADDR root by mail, which needs a mail transfer agent (none at /usr/sbin/sendmail)".into());
    }
    Ok(p)
}

/// The plan that schedules a periodic check of the arrays: on Debian's family the checkarray cron
/// job switched back on (AUTOCHECK=true in /etc/default/mdadm), else mdcheck_start.timer
/// enabled; on the RHEL family raid-check.timer enabled with ENABLED=yes in
/// /etc/sysconfig/raid-check.
pub fn scrub_plan(ctx: &Ctx, st: &State) -> Result<Plan, String> {
    if st.arrays.iter().all(|a| !a.redundant()) {
        return Err("no array with redundancy here: nothing to check".into());
    }
    if let Some(s) = &st.scrub {
        return Err(format!("the arrays are checked already: {s}"));
    }
    let mut p = Plan::new("Check the RAID arrays on a schedule", "storage");
    let unit = |u: &str| ["/usr/lib/systemd/system", "/lib/systemd/system"].iter().any(|d| ctx.exists(&format!("{d}/{u}")));
    let cron = ctx.file("/etc/cron.d/mdadm").is_some_and(|t| t.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("checkarray")));
    let set = |text: &str, key: &str, value: &str| {
        let mut done = false;
        let mut out: Vec<String> = text
            .lines()
            .map(|l| {
                if l.trim_start().starts_with(&format!("{key}=")) {
                    done = true;
                    format!("{key}={value}")
                } else {
                    l.to_string()
                }
            })
            .collect();
        if !done {
            out.push(format!("{key}={value}"));
        }
        out.join("\n") + "\n"
    };
    match ctx.family {
        Family::Debian if cron => {
            let path = "/etc/default/mdadm";
            p.steps.push(Step::Write { path: path.into(), content: set(&ctx.file(path).unwrap_or_default(), "AUTOCHECK", "true"), mode: 0o644 });
            p.notes.push("checkarray then checks every array the first Sunday of the month (/etc/cron.d/mdadm)".into());
        }
        Family::Debian if unit("mdcheck_start.timer") => {
            p.steps.push(Step::run_undo(&["systemctl", "enable", "--now", "mdcheck_start.timer", "mdcheck_continue.timer"], &["systemctl", "disable", "--now", "mdcheck_start.timer", "mdcheck_continue.timer"]));
            p.notes.push("mdcheck checks for up to 6 hours from the first Sunday of the month, and carries on each night until done".into());
        }
        Family::Rhel if unit("raid-check.timer") => {
            let path = "/etc/sysconfig/raid-check";
            if ctx.file(path).is_some_and(|t| t.lines().any(|l| l.trim().replace('"', "") == "ENABLED=no")) {
                p.steps.push(Step::Write { path: path.into(), content: set(&ctx.file(path).unwrap_or_default(), "ENABLED", "yes"), mode: 0o644 });
            }
            if ctx.cmd(&["systemctl", "is-enabled", "raid-check.timer"]).out.trim() != "enabled" {
                p.steps.push(Step::run_undo(&["systemctl", "enable", "--now", "raid-check.timer"], &["systemctl", "disable", "--now", "raid-check.timer"]));
            }
            p.notes.push("raid-check checks every array each Sunday at 01:00 (CHECK=check in /etc/sysconfig/raid-check: it counts mismatches, repair would rewrite them)".into());
        }
        _ => return Err("this system's mdadm package has no scheduled check (no checkarray cron job, mdcheck or raid-check timer)".into()),
    }
    if p.steps.is_empty() {
        return Err("the arrays are checked already".into());
    }
    p.notes.push("a check reads every member in full; it runs at low priority and yields to other I/O".into());
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsys::Root;

    /// A fake root holding the fixture `case` (tests/fixtures/md/CASE: proc/, sys/, and
    /// mdadm-export-mdN for `mdadm --detail --export /dev/mdN`), plus `files`.
    fn fixture(case: &str, family: Family, files: &[(&str, &str)], cmds: &[(&str, i32, &str)]) -> Ctx {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/md").join(case);
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("ctrlpanel-md-{case}-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir);
        let mut exports: Vec<(String, String)> = Vec::new();
        fn walk(p: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(p).unwrap().flatten() {
                if e.path().is_dir() { walk(&e.path(), out) } else { out.push(e.path()) }
            }
        }
        let mut all = Vec::new();
        walk(&src, &mut all);
        for f in all {
            let rel = f.strip_prefix(&src).unwrap().to_string_lossy().to_string();
            let text = std::fs::read_to_string(&f).unwrap();
            if let Some(md) = rel.strip_prefix("mdadm-export-") {
                exports.push((format!("mdadm --detail --export /dev/{md}"), text));
            } else {
                root.write_atomic(&format!("/{rel}"), text.as_bytes(), 0o644, None).unwrap();
            }
        }
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        let mut all_cmds: Vec<(&str, i32, &str)> = exports.iter().map(|(k, v)| (k.as_str(), 0, v.as_str())).collect();
        all_cmds.extend_from_slice(cmds);
        Ctx::fake(root, family, &all_cmds)
    }

    /// /proc/mdstat as the kernel wrote it: members with their flags, a check's progress, a
    /// raid5's extra words, an inactive array.
    #[test]
    fn mdstat() {
        let check = include_str!("../../tests/fixtures/md/check/proc/mdstat");
        let s = parse_mdstat(check);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].name.as_str(), s[0].active, s[0].level.as_str()), ("md0", true, "raid1"));
        assert_eq!(s[0].members, vec![("vdc".into(), 3, "S".into()), ("vdd".into(), 2, String::new()), ("vdb".into(), 0, String::new())]);
        assert_eq!(s[0].progress, Some(("check".into(), 1.1, "4.0min".into(), 1066)));
        let r5 = parse_mdstat(include_str!("../../tests/fixtures/md/raid5/proc/mdstat"));
        assert_eq!(r5.iter().map(|x| (x.name.as_str(), x.level.as_str())).collect::<Vec<_>>(), vec![("md1", "raid5"), ("md0", "raid1")]);
        assert_eq!(r5[0].members[0], ("loop1".into(), 3, "F".into()));
        let inactive = parse_mdstat("Personalities : [raid1]\nmd127 : inactive sdb[0](S)\n      1046528 blocks super 1.2\n\nunused devices: <none>\n");
        assert_eq!((inactive[0].active, inactive[0].level.as_str(), inactive[0].members.len()), (false, "", 1));
        let ro = parse_mdstat("md0 : active (auto-read-only) raid1 sdb[0] sdc[1]\n");
        assert_eq!((ro[0].level.as_str(), ro[0].members.len()), ("raid1", 2));
    }

    /// The arrays read from the kernel's files: a check running with a spare, a failed member,
    /// a rebuild, a degraded raid5 next to a whole raid1; mdadm.conf's ARRAY lines matched by
    /// UUID whatever its form.
    #[test]
    fn arrays() {
        let st = read(&fixture("check", Family::Debian, &[("/etc/mdadm/mdadm.conf", "HOMEHOST <system>\nMAILADDR root\n")], &[]));
        assert_eq!(st.conf, "/etc/mdadm/mdadm.conf");
        assert_eq!(st.mailaddr, "root");
        let a = &st.arrays[0];
        assert_eq!((a.level.as_str(), a.raid_disks, a.degraded, a.action.as_str(), a.size), ("raid1", 2, 0, "check", 522240 * 512));
        assert_eq!(a.progress, Some(1.1));
        assert_eq!(a.speed_kib, Some(1316));
        assert_eq!(a.health(), "checking 1.1%");
        assert_eq!(a.uuid, "8d9747a0:576f81e7:7b6e9a78:a74458f4");
        assert_eq!(a.label, "localhost:0");
        assert!(!a.in_conf);
        assert_eq!(a.members.iter().map(|m| (m.name.as_str(), m.role())).collect::<Vec<_>>(), vec![("vdb", "active".to_string()), ("vdd", "active".to_string()), ("vdc", "spare".to_string())]);

        let st = read(&fixture("failed", Family::Rhel, &[("/etc/mdadm.conf", "ARRAY /dev/md0 metadata=1.2\n   UUID=8d9747a0:576f81e7:7b6e9a78:a74458f4\n")], &[]));
        let a = &st.arrays[0];
        assert!(a.in_conf, "the UUID on a continuation line counts");
        assert_eq!((a.degraded, a.health().as_str(), a.trouble()), (1, "degraded (1 missing)", true));
        assert_eq!(a.members.iter().find(|m| m.name == "vdc").unwrap().role(), "faulty");

        let st = read(&fixture("recover", Family::Debian, &[], &[]));
        let a = &st.arrays[0];
        assert_eq!((a.action.as_str(), a.health().as_str()), ("recover", "rebuilding 1.5%"));
        assert_eq!(a.members.iter().find(|m| m.name == "vdc").unwrap().role(), "rebuilding");

        let st = read(&fixture("raid5", Family::Debian, &[("/etc/mdadm/mdadm.conf", "ARRAY /dev/md1 UUID=72603206-5a64-0540-acae-610f574be1b6\n")], &[]));
        let r5 = st.arrays.iter().find(|a| a.name == "md1").unwrap();
        assert_eq!((r5.level.as_str(), r5.tolerates(), r5.degraded, r5.health().as_str()), ("raid5", 1, 1, "degraded (1 missing)"));
        assert!(r5.in_conf, "a dashed UUID matches mdadm's colon form");
        assert!(!st.arrays.iter().find(|a| a.name == "md0").unwrap().trouble());
    }

    /// The monitor found in /proc and where its alerts go; the periodic check per family.
    #[test]
    fn monitor_and_scrub() {
        let cmdline = "/sbin/mdadm\0--monitor\0--scan\0";
        let ctx = fixture("check", Family::Debian, &[("/proc/321/cmdline", cmdline), ("/etc/mdadm/mdadm.conf", "MAILADDR root\n"), ("/etc/cron.d/mdadm", "57 0 * * 0 root if [ -x /usr/share/mdadm/checkarray ]; then /usr/share/mdadm/checkarray --cron --all --idle --quiet; fi\n")], &[]);
        let st = read(&ctx);
        assert_eq!(st.monitor.as_deref(), Some("/sbin/mdadm --monitor --scan"));
        assert!(!st.alerts_go(false), "mail without a mail program goes nowhere");
        assert!(st.alerts_go(true));
        assert!(st.scrub.as_deref().unwrap().contains("checkarray"));
        let off = fixture("check", Family::Debian, &[("/etc/cron.d/mdadm", "57 0 * * 0 root /usr/share/mdadm/checkarray --cron --all\n"), ("/etc/default/mdadm", "AUTOCHECK=false\n")], &[("systemctl is-enabled mdcheck_start.timer", 1, "disabled\n")]);
        assert_eq!(read(&off).scrub, None);
        let rhel = fixture("check", Family::Rhel, &[("/proc/9/cmdline", "/sbin/mdadm\0--monitor\0--scan\0--syslog\0-f\0")], &[("systemctl is-enabled mdcheck_start.timer", 1, "disabled\n"), ("systemctl is-enabled raid-check.timer", 0, "enabled\n")]);
        let st = read(&rhel);
        assert!(st.alerts_go(false), "--syslog");
        assert!(st.scrub.as_deref().unwrap().starts_with("raid-check.timer"));
        let rhel_off = fixture("check", Family::Rhel, &[("/etc/sysconfig/raid-check", "ENABLED=no\n")], &[("systemctl is-enabled mdcheck_start.timer", 1, "disabled\n"), ("systemctl is-enabled raid-check.timer", 0, "enabled\n")]);
        assert_eq!(read(&rhel_off).scrub, None);
    }

    /// A check is started on an idle redundant array (a rollback stops it), stopped while it
    /// runs (a rollback starts it again), and refused when busy, degraded, or without copies.
    #[test]
    fn actions() {
        let mut st = read(&fixture("check", Family::Debian, &[], &[]));
        let a = st.arrays[0].clone();
        assert!(action_plan(&a, "check").unwrap_err().contains("busy (check)"));
        let p = action_plan(&a, "idle").unwrap();
        assert_eq!(p.steps, vec![Step::run_undo(&["mdadm", "--action=idle", "/dev/md0"], &["mdadm", "--action=check", "/dev/md0"])]);
        st.arrays[0].action = "idle".into();
        let p = action_plan(&st.arrays[0], "check").unwrap();
        assert_eq!(p.steps, vec![Step::run_undo(&["mdadm", "--action=check", "/dev/md0"], &["mdadm", "--action=idle", "/dev/md0"])]);
        assert!(action_plan(&st.arrays[0], "idle").unwrap_err().contains("isn't checking"));
        assert!(action_plan(&st.arrays[0], "repair").unwrap().notes.iter().any(|n| n.contains("one copy wins")));
        let failed = read(&fixture("failed", Family::Debian, &[], &[]));
        assert!(action_plan(&failed.arrays[0], "check").unwrap_err().contains("degraded"));
        let r0 = Array { name: "md5".into(), level: "raid0".into(), action: String::new(), ..Default::default() };
        assert!(action_plan(&r0, "check").unwrap_err().contains("raid0"));
    }

    /// Members out: an active one failed and removed (re-added on rollback) while the array can
    /// spare it, a failed one removed, a spare removed; refused when the array would stop.
    #[test]
    fn removal() {
        let st = read(&fixture("check", Family::Debian, &[], &[]));
        let a = &st.arrays[0];
        let p = remove_plan(a, "/dev/vdd").unwrap();
        assert_eq!(p.steps, vec![Step::Run { argv: crate::engine::owned(&["mdadm", "--manage", "/dev/md0", "--fail", "/dev/vdd", "--remove", "/dev/vdd"]), undo: Some(readd("/dev/md0", "/dev/vdd")) }]);
        assert_eq!(readd("/dev/md0", "/dev/vdd")[2], "mdadm --manage \"$1\" --re-add \"$2\" || { mdadm --zero-superblock \"$2\" && mdadm --manage \"$1\" --add \"$2\"; }");
        assert_eq!(readd("/dev/md0", "/dev/vdd")[3..], ["sh", "/dev/md0", "/dev/vdd"], "the names are arguments, not script");
        assert!(p.notes.iter().any(|n| n.contains("a spare takes its place")));
        let p = remove_plan(a, "vdc").unwrap();
        assert_eq!(p.steps, vec![Step::run_undo(&["mdadm", "--manage", "/dev/md0", "--remove", "/dev/vdc"], &["mdadm", "--manage", "/dev/md0", "--add", "/dev/vdc"])]);
        assert!(remove_plan(a, "sdz").unwrap_err().contains("isn't a member"));
        let st = read(&fixture("failed", Family::Debian, &[], &[]));
        let a = &st.arrays[0];
        assert!(remove_plan(a, "vdb").unwrap_err().contains("would stop it"), "the last copy");
        assert_eq!(remove_plan(a, "vdc").unwrap().steps, vec![Step::Run { argv: crate::engine::owned(&["mdadm", "--manage", "/dev/md0", "--remove", "/dev/vdc"]), undo: Some(readd("/dev/md0", "/dev/vdc")) }]);
        let st = read(&fixture("raid5", Family::Debian, &[], &[]));
        let r5 = st.arrays.iter().find(|a| a.name == "md1").unwrap();
        assert!(remove_plan(r5, "vde").unwrap_err().contains("can lose 1 member and has lost 1"));
        // a member being rebuilt into a degraded raid1 can come out: the array stays as it is
        let st = read(&fixture("recover", Family::Debian, &[], &[]));
        let p = remove_plan(&st.arrays[0], "vdc").unwrap();
        assert!(p.notes.iter().any(|n| n.contains("stops the rebuild")), "{:?}", p.notes);
        assert!(remove_plan(&st.arrays[0], "vdb").unwrap_err().contains("would stop it"), "the one complete copy");
    }

    /// A disk in: a blank one, rebuilt at once into a degraded array (a rollback fails and
    /// removes it, then clears its superblock) or kept as a spare; refused when mounted, holding
    /// data, in another array, too small, or the array has no redundancy; a former member of
    /// the same array comes back.
    #[test]
    fn adding() {
        let lsblk = |dev: &str| format!("lsblk -dnbP -o SIZE,FSTYPE,PTTYPE,MOUNTPOINT -- {dev}");
        let (blank, ext4, mounted, small, former, other) = (lsblk("/dev/vde"), lsblk("/dev/vdf"), lsblk("/dev/vdg"), lsblk("/dev/vdh"), lsblk("/dev/vdi"), lsblk("/dev/vdj"));
        let cmds: Vec<(&str, i32, &str)> = vec![
            (blank.as_str(), 0, "SIZE=\"268435456\" FSTYPE=\"\" PTTYPE=\"\" MOUNTPOINT=\"\"\n"),
            (ext4.as_str(), 0, "SIZE=\"268435456\" FSTYPE=\"ext4\" PTTYPE=\"\" MOUNTPOINT=\"\"\n"),
            (mounted.as_str(), 0, "SIZE=\"268435456\" FSTYPE=\"ext4\" PTTYPE=\"\" MOUNTPOINT=\"/srv\"\n"),
            (small.as_str(), 0, "SIZE=\"104857600\" FSTYPE=\"\" PTTYPE=\"\" MOUNTPOINT=\"\"\n"),
            (former.as_str(), 0, "SIZE=\"268435456\" FSTYPE=\"linux_raid_member\" PTTYPE=\"\" MOUNTPOINT=\"\"\n"),
            ("mdadm --examine --export /dev/vdi", 0, "MD_LEVEL=raid1\nMD_UUID=8d9747a0:576f81e7:7b6e9a78:a74458f4\n"),
            (other.as_str(), 0, "SIZE=\"268435456\" FSTYPE=\"linux_raid_member\" PTTYPE=\"\" MOUNTPOINT=\"\"\n"),
            ("mdadm --examine --export /dev/vdj", 0, "MD_LEVEL=raid1\nMD_UUID=11111111:22222222:33333333:44444444\n"),
        ];
        let ctx = fixture("failed", Family::Debian, &[], &cmds);
        let st = read(&ctx);
        let a = &st.arrays[0];
        let p = add_plan(&ctx, &st, a, "/dev/vde").unwrap();
        assert_eq!(p.steps, vec![Step::run_undo(&["true"], &["mdadm", "--zero-superblock", "/dev/vde"]), Step::run_undo(&["mdadm", "--manage", "/dev/md0", "--add", "/dev/vde"], &["mdadm", "--manage", "/dev/md0", "--fail", "/dev/vde", "--remove", "/dev/vde"])]);
        assert!(p.notes.iter().any(|n| n.contains("rebuilt into it at once")));
        assert!(add_plan(&ctx, &st, a, "/dev/vdf").unwrap_err().contains("holds ext4"));
        assert!(add_plan(&ctx, &st, a, "/dev/vdg").unwrap_err().contains("mounted at /srv"));
        assert!(add_plan(&ctx, &st, a, "/dev/vdh").unwrap_err().contains("needs"), "too small");
        let back = add_plan(&ctx, &st, a, "/dev/vdi").unwrap();
        assert!(back.notes.iter().any(|n| n.contains("comes back")));
        assert_eq!(back.steps[1], Step::Run { argv: readd("/dev/md0", "/dev/vdi"), undo: Some(crate::engine::owned(&["mdadm", "--manage", "/dev/md0", "--fail", "/dev/vdi", "--remove", "/dev/vdi"])) });
        assert!(add_plan(&ctx, &st, a, "/dev/vdj").unwrap_err().contains("holds linux_raid_member"), "another array's member");
        assert!(add_plan(&ctx, &st, a, "/dev/vdb").unwrap_err().contains("in md0 already"));
        assert!(add_plan(&ctx, &st, a, "vde; rm").is_err());
        // held by LVM: named as device-mapper names it, not dm-0
        let held = fixture("failed", Family::Debian, &[("/sys/class/block/vde/holders/dm-0/.keep", ""), ("/sys/class/block/dm-0/dm/name", "vg0-data\n")], &cmds);
        let e = add_plan(&held, &read(&held), &read(&held).arrays[0], "/dev/vde").unwrap_err();
        assert!(e.contains("in use (by vg0-data)"), "{e}");
        let all = "KNAME=\"vda\" SIZE=\"8589934592\" TYPE=\"disk\" FSTYPE=\"\" PTTYPE=\"gpt\" MOUNTPOINT=\"\"\nKNAME=\"vda1\" SIZE=\"8588886016\" TYPE=\"part\" FSTYPE=\"ext4\" PTTYPE=\"gpt\" MOUNTPOINT=\"/\"\nKNAME=\"vdb\" SIZE=\"268435456\" TYPE=\"disk\" FSTYPE=\"linux_raid_member\" PTTYPE=\"\" MOUNTPOINT=\"\"\nKNAME=\"vde\" SIZE=\"268435456\" TYPE=\"disk\" FSTYPE=\"\" PTTYPE=\"\" MOUNTPOINT=\"\"\nKNAME=\"vdh\" SIZE=\"104857600\" TYPE=\"disk\" FSTYPE=\"\" PTTYPE=\"\" MOUNTPOINT=\"\"\nKNAME=\"sr0\" SIZE=\"1073741312\" TYPE=\"rom\" FSTYPE=\"\" PTTYPE=\"\" MOUNTPOINT=\"\"\nKNAME=\"md0\" SIZE=\"267386880\" TYPE=\"raid1\" FSTYPE=\"\" PTTYPE=\"\" MOUNTPOINT=\"\"\n";
        let ctx3 = fixture("failed", Family::Debian, &[("/sys/class/block/vde/holders/.keep", "")], &[("lsblk -nbP -o KNAME,SIZE,TYPE,FSTYPE,PTTYPE,MOUNTPOINT", 0, all)]);
        let st3 = read(&ctx3);
        assert!(candidates(&ctx3, &st3, &st3.arrays[0]).is_empty(), "vde is held by something");
        let ctx4 = fixture("failed", Family::Debian, &[], &[("lsblk -nbP -o KNAME,SIZE,TYPE,FSTYPE,PTTYPE,MOUNTPOINT", 0, all)]);
        let st4 = read(&ctx4);
        assert_eq!(candidates(&ctx4, &st4, &st4.arrays[0]), vec![("/dev/vde".to_string(), 268435456)], "blank, big enough, a disk or partition");
        let whole = read(&fixture("check", Family::Debian, &[], &[(blank.as_str(), 0, "SIZE=\"268435456\" FSTYPE=\"\" PTTYPE=\"\" MOUNTPOINT=\"\"\n")]));
        let ctx2 = fixture("check", Family::Debian, &[], &[(blank.as_str(), 0, "SIZE=\"268435456\" FSTYPE=\"\" PTTYPE=\"\" MOUNTPOINT=\"\"\n")]);
        assert!(add_plan(&ctx2, &whole, &whole.arrays[0], "/dev/vde").unwrap().notes.iter().any(|n| n.contains("waits as a spare")));
    }

    /// Troubleshooting: a degraded array is critical and points to Storage › RAID; a rebuild is
    /// a warning; a whole array says nothing.
    #[test]
    fn troubleshooting() {
        use crate::sys::troubleshoot::{raid, Sev};
        let f = raid(&fixture("failed", Family::Debian, &[], &[]));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].sev, f[0].what.as_str(), f[0].next.label), (Sev::Critical, "md0 (raid1) is degraded (1 missing): vdc failed", "Storage › RAID"));
        let f = raid(&fixture("recover", Family::Debian, &[], &[]));
        assert_eq!((f[0].sev, f[0].what.as_str()), (Sev::Critical, "md0 (raid1) is rebuilding 1.5%"), "degraded while it rebuilds");
        assert!(raid(&fixture("check", Family::Debian, &[], &[])).is_empty(), "a check isn't trouble");
        let r5 = raid(&fixture("raid5", Family::Debian, &[], &[]));
        assert_eq!(r5.len(), 1, "md1 only: {r5:?}");
    }

    /// The periodic check switched on per family: Debian's cron job (AUTOCHECK), the RHEL
    /// family's timer and its sysconfig switch; refused when one runs already.
    #[test]
    fn scheduled_check() {
        let cron = "57 0 * * 0 root /usr/share/mdadm/checkarray --cron --all --idle --quiet\n";
        let ctx = fixture("check", Family::Debian, &[("/etc/cron.d/mdadm", cron), ("/etc/default/mdadm", "AUTOCHECK=false\nSTART_DAEMON=true\n")], &[("systemctl is-enabled mdcheck_start.timer", 1, "disabled\n")]);
        let p = scrub_plan(&ctx, &read(&ctx)).unwrap();
        assert_eq!(p.steps, vec![Step::Write { path: "/etc/default/mdadm".into(), content: "AUTOCHECK=true\nSTART_DAEMON=true\n".into(), mode: 0o644 }]);
        let rhel = fixture("check", Family::Rhel, &[("/etc/sysconfig/raid-check", "ENABLED=no\nCHECK=check\n"), ("/usr/lib/systemd/system/raid-check.timer", "[Timer]\n")], &[("systemctl is-enabled mdcheck_start.timer", 1, "disabled\n"), ("systemctl is-enabled raid-check.timer", 1, "disabled\n")]);
        let p = scrub_plan(&rhel, &read(&rhel)).unwrap();
        assert_eq!(p.steps, vec![Step::Write { path: "/etc/sysconfig/raid-check".into(), content: "ENABLED=yes\nCHECK=check\n".into(), mode: 0o644 }, Step::run_undo(&["systemctl", "enable", "--now", "raid-check.timer"], &["systemctl", "disable", "--now", "raid-check.timer"])]);
        let on = fixture("check", Family::Rhel, &[], &[("systemctl is-enabled mdcheck_start.timer", 1, "disabled\n"), ("systemctl is-enabled raid-check.timer", 0, "enabled\n")]);
        assert!(scrub_plan(&on, &read(&on)).unwrap_err().contains("checked already"));
    }

    /// mdadm.conf gains the ARRAY lines of the arrays it doesn't name (Debian: then the
    /// initramfs), and a new file on the RHEL family; the monitor's plan writes what its unit
    /// needs first and starts it.
    #[test]
    fn conf_and_monitor() {
        let scan = "ARRAY /dev/md0 metadata=1.2 spares=1 name=localhost:0 UUID=8d9747a0:576f81e7:7b6e9a78:a74458f4\n";
        let ctx = fixture("check", Family::Debian, &[("/etc/mdadm/mdadm.conf", "HOMEHOST <system>\nMAILADDR root\n")], &[("mdadm --detail --scan", 0, scan), ("update-initramfs -u", 0, "")]);
        let st = read(&ctx);
        let p = conf_plan(&ctx, &st).unwrap();
        assert_eq!(
            p.steps,
            vec![
                Step::run_undo(&["true"], &["update-initramfs", "-u"]),
                Step::Write { path: "/etc/mdadm/mdadm.conf".into(), content: format!("HOMEHOST <system>\nMAILADDR root\n\n# arrays recorded by ctrlpanel (mdadm --detail --scan)\n{scan}"), mode: 0o644 },
                Step::run_undo(&["update-initramfs", "-u"], &["true"]),
            ],
            "the rebuild after the file, and on rollback after the file is back"
        );
        assert!(p.after.is_empty());
        let named = fixture("check", Family::Debian, &[("/etc/mdadm/mdadm.conf", &format!("MAILADDR root\n{scan}"))], &[("mdadm --detail --scan", 0, scan)]);
        assert!(conf_plan(&named, &read(&named)).unwrap_err().contains("names every array"));

        let rhel = fixture("check", Family::Rhel, &[("/sys/fs/selinux/enforce", "1")], &[("mdadm --detail --scan", 0, scan), ("systemctl is-enabled mdmonitor.service", 0, "enabled\n"), ("restorecon -- /etc/mdadm.conf", 0, "")]);
        let st = read(&rhel);
        assert_eq!((st.conf.as_str(), st.conf_exists), ("/etc/mdadm.conf", false));
        let p = monitor_plan(&rhel, &st).unwrap();
        assert_eq!(p.steps[0], Step::Write { path: "/etc/mdadm.conf".into(), content: format!("# mdadm.conf, written by ctrlpanel (mdadm.conf(5))\n\n# arrays recorded by ctrlpanel (mdadm --detail --scan)\n{scan}"), mode: 0o644 });
        assert_eq!(p.steps[1], Step::Run { argv: crate::engine::owned(&["restorecon", "--", "/etc/mdadm.conf"]), undo: Some(crate::engine::owned(&["true"])) }, "a new file gets mdadm_conf_t");
        assert_eq!(p.steps[2], Step::run_undo(&["systemctl", "start", "mdmonitor.service"], &["systemctl", "stop", "mdmonitor.service"]));
        assert!(matches!(p.steps[3], Step::Check { .. }));
        assert!(p.after.is_empty());

        // Debian without MAILADDR: the monitor would refuse to run
        let deb = fixture("check", Family::Debian, &[("/etc/mdadm/mdadm.conf", &format!("HOMEHOST <system>\n{scan}"))], &[("mdadm --detail --scan", 0, scan), ("systemctl is-enabled mdmonitor.service", 0, "static\n"), ("update-initramfs -u", 0, "")]);
        let p = monitor_plan(&deb, &read(&deb)).unwrap();
        assert_eq!(p.steps[0], Step::run_undo(&["true"], &["update-initramfs", "-u"]));
        match &p.steps[1] {
            Step::Write { content, .. } => assert!(content.ends_with("MAILADDR root\n") && content.matches("ARRAY").count() == 1, "{content}"),
            s => panic!("{s:?}"),
        }
        let running = fixture("check", Family::Debian, &[("/etc/mdadm/mdadm.conf", "MAILADDR root\n"), ("/proc/5/cmdline", "/sbin/mdadm\0--monitor\0--scan\0")], &[]);
        assert!(monitor_plan(&running, &read(&running)).unwrap_err().contains("runs already"));
    }
}
