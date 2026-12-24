// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! systemd: units, unit files, timers, unit details, service exposure scores, journal,
//! boot timing, and the time/hostname settings. JSON output is used where systemd has it
//! (systemd 245+) with a plain-text fallback for older versions such as RHEL 8's 239.

use std::collections::HashMap;

use serde_json::Value;

use crate::util::{run, sanitize, sanitize_lines, Output};

/// One unit as the unit lists show it.
#[derive(Clone, Debug, Default)]
pub struct Unit {
    /// The unit name, type suffix included.
    pub name: String,
    /// loaded, not-found, masked, bad-setting...
    pub load: String,
    /// active, inactive, failed, activating...
    pub active: String,
    /// The type-specific state: running, exited, dead, listening, waiting...
    pub sub: String,
    /// The Description= text.
    pub description: String,
    /// The unit file state (enabled, disabled, static, masked...); "-" when there is none.
    pub enabled: String,
}

/// Ok when systemd is the service manager and answers; the error says why not. is-system-running
/// exits non-zero for every state but running (degraded is common), so the state text decides:
/// "offline" means systemd isn't PID 1.
pub fn available() -> Result<(), String> {
    let o = run(&["systemctl", "is-system-running"]);
    if o.code == 127 {
        return Err("systemctl not found: this system doesn't use systemd".into());
    }
    let state = o.out.trim();
    // offline: systemctl is here but no systemd runs as PID 1 (a container started without
    // it, a chroot, WSL 1); its one word alone told the reader nothing
    if state == "offline" {
        return Err("systemd isn't running here (systemctl is-system-running: offline), so there are no units to list: a container or chroot started without it".into());
    }
    if state.is_empty() && !o.ok() {
        return Err(format!("systemd didn't answer: {}", o.reason()));
    }
    Ok(())
}

/// The first `n` whitespace-separated columns and the rest of the line (a description with
/// spaces in it), for systemd's text output.
fn split_cols(line: &str, n: usize) -> Option<(Vec<&str>, &str)> {
    let mut rest = line.trim_start();
    let mut cols = Vec::with_capacity(n);
    for _ in 0..n {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        cols.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    Some((cols, rest.trim_end()))
}

/// The units of one type (service, socket, timer...), loaded or not, with their unit file
/// states, sorted by name. JSON where systemctl has it, else the plain text columns.
pub fn units(kind: &str) -> Result<Vec<Unit>, String> {
    let ty = format!("--type={kind}");
    let o = run(&["systemctl", "list-units", &ty, "--all", "--no-legend", "--plain", "--no-pager", "-o", "json"]);
    let mut list: Vec<Unit> = match serde_json::from_str::<Vec<Value>>(&o.out) {
        Ok(v) if o.ok() => v
            .iter()
            .map(|u| {
                let s = |k: &str| sanitize(u.get(k).and_then(Value::as_str).unwrap_or(""));
                Unit { name: s("unit"), load: s("load"), active: s("active"), sub: s("sub"), description: s("description"), ..Default::default() }
            })
            .collect(),
        _ => {
            let o = run(&["systemctl", "list-units", &ty, "--all", "--no-legend", "--plain", "--no-pager"]);
            if !o.ok() {
                return Err(o.reason());
            }
            o.out
                .lines()
                .filter_map(|l| {
                    // A ● (or * without UTF-8) marks failed units; then UNIT LOAD ACTIVE SUB DESCRIPTION.
                    let l = l.trim_start_matches(['●', '*', ' ']);
                    let (c, desc) = split_cols(l, 4)?;
                    Some(Unit { name: sanitize(c[0]), load: sanitize(c[1]), active: sanitize(c[2]), sub: sanitize(c[3]), description: sanitize(desc), ..Default::default() })
                })
                .collect()
        }
    };
    let files = unit_file_states(kind);
    for u in &mut list {
        // An instance (getty@tty1.service) has no unit file of its own: it takes its template's
        // state (getty@.service).
        let template = u.name.split_once('@').map(|(p, rest)| format!("{p}@.{}", rest.rsplit('.').next().unwrap_or(kind)));
        u.enabled = files.get(&u.name).or_else(|| template.as_ref().and_then(|t| files.get(t))).cloned().unwrap_or_else(|| "-".into());
    }
    list.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(list)
}

/// Unit file name to state (enabled, disabled, static, masked, generated...), from
/// list-unit-files.
pub fn unit_file_states(kind: &str) -> HashMap<String, String> {
    let ty = format!("--type={kind}");
    let o = run(&["systemctl", "list-unit-files", &ty, "--no-legend", "--plain", "--no-pager"]);
    o.out
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            Some((sanitize(f.next()?), sanitize(f.next()?)))
        })
        .collect()
}

/// One timer.
#[derive(Clone, Debug, Default)]
pub struct Timer {
    /// The timer unit.
    pub unit: String,
    /// The unit it starts.
    pub activates: String,
    /// When it runs next, relative to now ("in 3h 2m"), or "-".
    pub next: String,
    /// When it last ran ("12m ago"), or "-".
    pub last: String,
}

/// Every timer, with what it activates and when it runs next and ran last.
pub fn timers() -> Result<Vec<Timer>, String> {
    let o = run(&["systemctl", "list-timers", "--all", "--no-pager", "-o", "json"]);
    // JSON times are microseconds since the epoch; 0 means never.
    let fmt = |v: Option<&Value>| -> String {
        match v.and_then(Value::as_u64) {
            Some(0) | None => "-".into(),
            Some(us) => {
                let secs = us / 1_000_000;
                let now = crate::util::now_epoch();
                if secs >= now {
                    format!("in {}", crate::util::fmt_duration(secs - now))
                } else {
                    format!("{} ago", crate::util::fmt_duration(now - secs))
                }
            }
        }
    };
    if let (true, Ok(v)) = (o.ok(), serde_json::from_str::<Vec<Value>>(&o.out)) {
        return Ok(v
            .iter()
            .map(|t| Timer {
                unit: sanitize(t.get("unit").and_then(Value::as_str).unwrap_or("")),
                activates: sanitize(t.get("activates").and_then(Value::as_str).unwrap_or("")),
                next: fmt(t.get("next")),
                last: fmt(t.get("last")),
            })
            .collect());
    }
    // Text fallback: columns are aligned with 2+ spaces; dates contain single spaces.
    let o = run(&["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"]);
    if !o.ok() {
        return Err(o.reason());
    }
    Ok(o.out
        .lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split("  ").map(str::trim).filter(|s| !s.is_empty()).collect();
            let n = cols.len();
            (n >= 2).then(|| Timer {
                unit: sanitize(cols[n - 2]),
                activates: sanitize(cols[n - 1]),
                next: sanitize(cols.first().copied().unwrap_or("-")),
                last: sanitize(cols.get(2).copied().unwrap_or("-")),
            })
        })
        .collect())
}

/// Selected properties of one unit for the details pane, with sizes and times made readable.
/// Empty and unset ones are left out.
pub fn show(unit: &str) -> Vec<(String, String)> {
    const PROPS: &str = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,MainPID,ExecMainStartTimestamp,ActiveEnterTimestamp,NRestarts,Restart,User,Group,MemoryCurrent,CPUUsageNSec,TasksCurrent,ProtectSystem,ProtectHome,NoNewPrivileges,PrivateTmp,CapabilityBoundingSet";
    let o = run(&["systemctl", "show", unit, "-p", PROPS, "--no-pager"]);
    o.out
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), sanitize(v)))
        .filter(|(_, v)| !v.is_empty() && v != "[not set]")
        .map(|(k, v)| {
            let v = match k.as_str() {
                "MemoryCurrent" => v.parse::<u64>().map(crate::util::fmt_bytes).unwrap_or(v),
                "CPUUsageNSec" => v.parse::<u64>().map(|ns| format!("{:.1}s", ns as f64 / 1e9)).unwrap_or(v),
                // More than 30 names is (nearly) the full set: say so rather than list 40 names.
                "CapabilityBoundingSet" if v.split_whitespace().count() > 30 => "all capabilities".into(),
                _ => v,
            };
            (k, v)
        })
        .collect()
}

/// The unit file and its drop-ins, as systemctl cat shows them (or the error). Where systemctl
/// can't reach systemd (none runs as PID 1: a container or chroot started without it), the same
/// files read from disk.
pub fn cat(unit: &str) -> Vec<String> {
    let o = run(&["systemctl", "cat", "--no-pager", unit]);
    if o.ok() {
        return o.out.lines().map(sanitize).collect();
    }
    let why = o.reason();
    if unreachable(&why)
        && let Some(v) = cat_from(&crate::fsys::Root::default(), unit)
    {
        return v;
    }
    vec![why]
}

/// Whether systemctl's answer says no systemd could be reached, rather than anything about the
/// unit: not booted with systemd, or no bus to it.
pub fn unreachable(why: &str) -> bool {
    why.contains("has not been booted with systemd") || why.contains("Failed to connect to bus") || why.contains("Failed to connect to system scope bus")
}

/// Where systemd looks for unit files, first wins (systemd.unit(5), "Unit File Load Path").
pub const UNIT_DIRS: [&str; 5] = ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];

/// The unit's file (an instance's template, getty@tty1.service's getty@.service) from the first
/// directory that has it, then the .conf drop-ins of every directory, headed `# PATH` as
/// systemctl cat heads them. None when no file is found.
pub fn cat_from(root: &crate::fsys::Root, unit: &str) -> Option<Vec<String>> {
    let template = unit.split_once('@').and_then(|(name, rest)| rest.rsplit_once('.').map(|(_, ext)| format!("{name}@.{ext}")));
    let names: Vec<&str> = std::iter::once(unit).chain(template.as_deref()).collect();
    let main = names.iter().find_map(|n| UNIT_DIRS.iter().map(|d| format!("{d}/{n}")).find(|p| root.read_string(p).is_some()))?;
    let mut files = vec![main];
    for n in &names {
        for d in UNIT_DIRS {
            let mut confs: Vec<String> = root.list(&format!("{d}/{n}.d")).into_iter().filter(|f| f.ends_with(".conf")).map(|f| format!("{d}/{n}.d/{f}")).collect();
            confs.sort();
            files.extend(confs);
        }
    }
    let mut v = vec!["(systemd isn't running here: the files on disk)".to_string()];
    for f in files {
        v.push(String::new());
        v.push(format!("# {f}"));
        v.extend(root.read_string(&f).unwrap_or_default().lines().map(sanitize));
    }
    Some(v)
}

/// Exposure scores for all services from `systemd-analyze security` (systemd 240+).
pub fn exposure_all() -> HashMap<String, (f64, String)> {
    let o = run(&["systemd-analyze", "security", "--no-pager"]);
    o.out
        .lines()
        // A header line, then UNIT EXPOSURE PREDICATE HAPPY for each service.
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some((sanitize(f.first()?), (f.get(1)?.parse().ok()?, sanitize(f.get(2)?))))
        })
        .collect()
}

/// Per-setting exposure breakdown for one unit (only the failing items, most expensive first).
pub fn exposure_detail(unit: &str) -> Vec<String> {
    let o = run(&["systemd-analyze", "security", "--no-pager", unit]);
    if !o.ok() {
        let why = o.reason();
        // systemd-analyze refuses a masked unit ("... is masked, cannot analyze.")
        if why.contains("is masked") {
            return vec!["not scored: the unit is masked, so it can't start".into()];
        }
        return vec![format!("not scored: {why}")];
    }
    // The ✗ lines are the settings that add exposure; the overall score goes first.
    let mut lines: Vec<String> = o.out.lines().filter(|l| l.trim_start().starts_with('✗')).map(sanitize).collect();
    lines.truncate(25);
    if let Some(total) = o.out.lines().rev().find(|l| l.contains("Overall exposure")) {
        lines.insert(0, sanitize(total.trim_start_matches(['→', ' '])));
    }
    lines
}

/// One journal entry.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    /// When it was logged, in UTC.
    pub time: String,
    /// 0 (emerg) to 7 (debug).
    pub priority: u8,
    /// The syslog identifier, or the command name when there is none.
    pub ident: String,
    /// The logging process.
    pub pid: String,
    /// The systemd unit it came from.
    pub unit: String,
    /// The message, sanitized.
    pub message: String,
    /// Where it is in the journal (__CURSOR), to read the whole entry again.
    pub cursor: String,
}

/// What to ask the journal for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JournalQuery {
    /// How many of the newest entries.
    pub lines: usize,
    /// Only this priority and more severe ones.
    pub priority: Option<u8>,
    /// Only this unit's entries.
    pub unit: Option<String>,
    /// Only kernel messages.
    pub kernel: bool,
    /// Only entries since this time (in journalctl --since syntax).
    pub since: Option<String>,
    /// Only this boot.
    pub boot: bool,
    /// Only the boot this many before this one (1: the previous one), instead of `boot`.
    pub boot_back: Option<u32>,
    /// Only entries before this time.
    pub until: Option<String>,
    /// Only this syslog identifier (the program's name in the log).
    pub ident: Option<String>,
    /// Only messages matching this pattern (journalctl's PCRE2 --grep; case-insensitive when
    /// it is all lower case).
    pub grep: Option<String>,
}

/// The journalctl command for a query: JSON with only the fields shown (less to read and
/// parse), plus `--follow` for a live tail.
pub fn journal_argv(q: &JournalQuery, follow: bool) -> Vec<String> {
    let mut a: Vec<String> = ["journalctl", "--no-pager", "-o", "json", "--output-fields=PRIORITY,SYSLOG_IDENTIFIER,_COMM,_PID,MESSAGE,_SYSTEMD_UNIT"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    a.push(format!("--lines={}", q.lines));
    if let Some(p) = q.priority {
        a.push(format!("--priority=0..{p}"));
    }
    if let Some(u) = &q.unit {
        a.push(format!("--unit={u}"));
    }
    if q.kernel {
        a.push("--dmesg".into());
    }
    if let Some(n) = q.boot_back {
        a.push(format!("--boot=-{n}"));
    } else if q.boot {
        a.push("--boot".into());
    }
    if let Some(i) = &q.ident {
        a.push(format!("--identifier={i}"));
    }
    if let Some(u) = &q.until {
        a.push(format!("--until={u}"));
    }
    if let Some(g) = &q.grep {
        a.push(format!("--grep={g}"));
    }
    if let Some(s) = &q.since {
        a.push(format!("--since={s}"));
    }
    if follow {
        a.push("--follow".into());
    }
    a
}

/// One entry from journalctl's JSON output. MESSAGE is an array of byte values when it isn't
/// valid UTF-8 (journalctl(1)); the time is __REALTIME_TIMESTAMP in microseconds; a missing
/// priority counts as 6 (info).
pub fn parse_entry(line: &str) -> Option<Entry> {
    let v: Value = serde_json::from_str(line).ok()?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(sanitize).unwrap_or_default();
    let msg = match v.get("MESSAGE") {
        Some(Value::String(m)) => sanitize(m),
        Some(Value::Array(bytes)) => sanitize(&String::from_utf8_lossy(&bytes.iter().filter_map(|b| b.as_u64().map(|x| x as u8)).collect::<Vec<u8>>())),
        _ => String::new(),
    };
    let usec: u64 = s("__REALTIME_TIMESTAMP").parse().unwrap_or(0);
    let (y, mo, d, h, mi, se) = crate::util::civil(usec / 1_000_000);
    let ident = Some(s("SYSLOG_IDENTIFIER")).filter(|x| !x.is_empty()).unwrap_or_else(|| s("_COMM"));
    Some(Entry {
        time: format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{se:02}Z"),
        priority: s("PRIORITY").parse().unwrap_or(6),
        ident,
        pid: s("_PID"),
        unit: s("_SYSTEMD_UNIT"),
        message: msg,
        cursor: v.get("__CURSOR").and_then(Value::as_str).unwrap_or("").to_string(),
    })
}

/// The newest entries that match a query. A journalctl without --output-fields (older
/// systemd) is asked again without it.
pub fn journal(q: &JournalQuery) -> Result<Vec<Entry>, String> {
    let argv = journal_argv(q, false);
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut o: Output = run(&refs);
    if !o.ok() && o.err.contains("output-fields") {
        let filtered: Vec<&str> = refs.iter().copied().filter(|a| !a.starts_with("--output-fields")).collect();
        o = run(&filtered);
    }
    // journalctl can exit non-zero (some journal files unreadable) and still print entries:
    // those count.
    if !o.ok() && o.out.trim().is_empty() {
        return Err(journal_error(&o));
    }
    // a journalctl built without PCRE2 refuses --grep: ask without it and match here
    if !o.ok()
        && let Some(g) = q.grep.as_ref().filter(|_| o.err.to_lowercase().contains("pcre") || o.err.contains("--grep"))
    {
        let plain = JournalQuery { grep: None, lines: q.lines * 10, ..q.clone() };
        let needle = g.to_lowercase();
        let mut v: Vec<Entry> = journal(&plain)?.into_iter().filter(|e| e.message.to_lowercase().contains(&needle)).collect();
        let cut = v.len().saturating_sub(q.lines);
        return Ok(v.split_off(cut));
    }
    let entries: Vec<Entry> = o.out.lines().filter_map(parse_entry).collect();
    if entries.is_empty() && !o.err.trim().is_empty() {
        return Err(journal_error(&o));
    }
    Ok(entries)
}

/// journalctl's failure in words. "No journal files were opened due to insufficient
/// permissions" says who can read it: root, and the systemd-journal, adm and wheel groups
/// (journalctl(1)).
pub fn journal_error(o: &crate::util::Output) -> String {
    let r = o.reason();
    if r.contains("insufficient permissions") {
        "the system journal needs root, or membership in the systemd-journal, adm or wheel group (journalctl(1))".into()
    } else {
        r
    }
}

/// Every field of the entry at `cursor`, sorted by name; binary values shown by their size.
pub fn entry_fields(cursor: &str) -> Result<Vec<(String, String)>, String> {
    let o = run(&["journalctl", "--no-pager", "-o", "json", "-n", "1", &format!("--cursor={cursor}")]);
    let line = o.out.lines().next().ok_or_else(|| o.reason())?;
    let v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let mut out: Vec<(String, String)> = v
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, x)| {
                    let val = match x {
                        Value::String(s) => sanitize(s),
                        Value::Array(b) => format!("({} bytes, not text)", b.len()),
                        other => sanitize(&other.to_string()),
                    };
                    (k.clone(), val)
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    Ok(out)
}

/// `systemd-analyze time`, then the 15 slowest units from blame, as text lines.
pub fn boot_times() -> Vec<String> {
    let mut out = sanitize_lines(&run(&["systemd-analyze", "time"]).out);
    let blame = run(&["systemd-analyze", "blame", "--no-pager"]);
    out.extend(blame.out.lines().take(15).map(|l| format!("  {}", sanitize(l.trim()))));
    out
}

/// The clock settings timedatectl reports ("unknown" when it can't say).
#[derive(Clone, Debug, Default)]
pub struct TimeSettings {
    /// The time zone name.
    pub timezone: String,
    /// Whether network time synchronization is turned on (yes or no).
    pub ntp: String,
    /// Whether the clock is synchronized now (yes or no).
    pub synced: String,
    /// Whether there is a service to turn on (yes or no).
    pub can_ntp: String,
}

/// Read them with `timedatectl show`, which prints key=value.
pub fn time_settings() -> TimeSettings {
    let o = run(&["timedatectl", "show", "-p", "Timezone", "-p", "NTP", "-p", "NTPSynchronized", "-p", "CanNTP"]);
    let get = |k: &str| {
        o.out
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(sanitize)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into())
    };
    let mut timezone = get("Timezone");
    // no name (timedatectl's "n/a"): /etc/localtime was copied, not linked to a named zone
    // (Amazon Linux's image); the zone in effect is the rule at the end of that file
    if timezone == "unknown" {
        timezone = localtime_zone().unwrap_or(timezone);
    }
    TimeSettings { timezone, ntp: get("NTP"), synced: get("NTPSynchronized"), can_ntp: get("CanNTP") }
}

/// The zone /etc/localtime holds: the name it links to under zoneinfo, or, for a copied file,
/// the POSIX TZ rule at the end of it (tzfile(5): version 2 and later end in "\nRULE\n").
fn localtime_zone() -> Option<String> {
    if let Ok(t) = std::fs::read_link("/etc/localtime") {
        let t = t.to_string_lossy().to_string();
        return t.split_once("zoneinfo/").map(|(_, z)| z.to_string());
    }
    tz_footer(&std::fs::read("/etc/localtime").ok()?)
}

/// A TZif file's footer rule: "UTC0" reads UTC; another rule ("EST5EDT,M3.2.0,M11.1.0") as it is.
fn tz_footer(b: &[u8]) -> Option<String> {
    if !b.starts_with(b"TZif") || b.last() != Some(&b'\n') {
        return None;
    }
    let body = &b[..b.len() - 1];
    let start = body.iter().rposition(|&c| c == b'\n')? + 1;
    let rule = std::str::from_utf8(&body[start..]).ok()?;
    if rule.is_empty() || !rule.chars().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    // a fixed zone with no offset: its abbreviation ("UTC0", "GMT0")
    Some(match rule.strip_suffix('0') {
        Some(name) if name.chars().all(|c| c.is_ascii_uppercase()) && !name.is_empty() => name.to_string(),
        _ => rule.to_string(),
    })
}

/// The plan that sets the host name, undone by setting `old` again.
pub fn hostname_plan(old: &str, new: &str) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    if !valid_hostname(new) {
        return Err(format!("\"{}\" isn't a valid host name (letters, digits, inner hyphens; dots separate labels)", sanitize(new)));
    }
    if new == old {
        return Err(format!("the host name is {new} already"));
    }
    Ok(Plan::new(format!("Set the host name to {new}"), "dashboard")
        .step(Step::run_undo(&["hostnamectl", "set-hostname", new], &["hostnamectl", "set-hostname", old]))
        .note("update /etc/hosts if other software resolves the old name"))
}

/// The plan that sets the time zone to one of `known` (timedatectl's list), undone by `old`.
pub fn timezone_plan(old: &str, new: &str, known: &[String]) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    if !known.iter().any(|z| z == new) {
        return Err(format!("unknown time zone \"{}\" (timedatectl list-timezones shows them all)", sanitize(new)));
    }
    let old = if old.is_empty() || old == "unknown" { "UTC" } else { old };
    Ok(Plan::new(format!("Set the time zone to {new}"), "dashboard").step(Step::run_undo(&["timedatectl", "set-timezone", new], &["timedatectl", "set-timezone", old])))
}

/// The plan that turns network time synchronization on or off, undone by the opposite; refused where it
/// is that already.
pub fn ntp_plan(t: &TimeSettings, on: bool) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    if t.ntp == if on { "yes" } else { "no" } {
        return Err(format!("network time synchronization is {} already", if on { "on" } else { "off" }));
    }
    if on && t.can_ntp == "no" {
        return Err("no time service is installed that could be turned on: install chrony, or systemd-timesyncd on Debian and Ubuntu".into());
    }
    let (to, back) = if on { ("true", "false") } else { ("false", "true") };
    Ok(Plan::new(format!("Turn NTP time synchronization {}", if on { "on" } else { "off" }), "dashboard").step(Step::run_undo(&["timedatectl", "set-ntp", to], &["timedatectl", "set-ntp", back])))
}

/// The plan that starts, stops or restarts a unit now (`active`: whether it runs): start and stop are
/// undone by the opposite, so starting what runs or stopping what doesn't is refused (nothing would
/// change, but its rollback would stop or start it); a restart has nothing to undo. Stopping the SSH server or a core service carries a
/// warning.
pub fn unit_action_plan(verb: &str, unit: &str, active: bool) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    if !valid_unit(unit) {
        return Err(format!("{} isn't a unit name", sanitize(unit)));
    }
    let step = match verb {
        "start" if active => return Err(format!("{unit} runs already, or is on its way up: restart starts it afresh")),
        "stop" if !active => return Err(format!("{unit} isn't running")),
        "start" => Step::run_undo(&["systemctl", "start", unit], &["systemctl", "stop", unit]),
        "stop" => Step::run_undo(&["systemctl", "stop", unit], &["systemctl", "start", unit]),
        "restart" => Step::run(&["systemctl", "restart", unit]),
        v => return Err(format!("unknown action {}: start, stop or restart", sanitize(v))),
    };
    let title = format!("{}{} {unit}", verb[..1].to_uppercase(), &verb[1..]);
    let mut plan = Plan::new(title, "services").step(step);
    if (verb == "stop" || verb == "restart") && unit.starts_with("ssh") {
        plan.notes.push("this is the SSH server: open sessions usually survive, but new logins fail while it is stopped".into());
    }
    if verb == "stop" && matches!(unit, "systemd-journald.service" | "dbus.service" | "systemd-logind.service") {
        plan.notes.push("core system service: stopping it can break logins or logging".into());
    }
    Ok(plan)
}

/// [`unit_action_plan`] for the unit as it is now; for one that is stopped or restarted, with what that
/// does to the units that need it. `cmd` runs systemctl.
pub fn unit_action_now(cmd: &dyn Fn(&[&str]) -> Output, verb: &str, unit: &str) -> Result<crate::engine::Plan, String> {
    let mut plan = unit_action_plan(verb, unit, unit_now(cmd, unit).active)?;
    match verb {
        "stop" => plan.notes.extend(need_notes(needed(cmd, unit).as_ref(), Taken::Stopped)),
        "restart" => plan.notes.extend(need_notes(needed(cmd, unit).as_ref(), Taken::Restarted)),
        _ => {}
    }
    Ok(plan)
}

/// What needs a unit, as far as systemd has it loaded: whatever runs, and whatever the machine boots
/// into. A unit that is neither isn't among them until it is started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Needed {
    /// The units that require it (Requires=, Requisite=, BindsTo=).
    pub require: Vec<String>,
    /// Those that only ask for it (Wants=). Targets are left out: being wanted by one is what
    /// "enabled" means.
    pub want: Vec<String>,
    /// The sockets, timers and paths that start it.
    pub start: Vec<String>,
}

/// Ask systemd what needs `unit` (systemctl(1), show; the properties are the reverse of those in
/// systemd.unit(5)). None: it didn't say.
pub fn needed(cmd: &dyn Fn(&[&str]) -> Output, unit: &str) -> Option<Needed> {
    let o = cmd(&["systemctl", "show", "--property=RequiredBy,RequisiteOf,BoundBy,WantedBy,TriggeredBy", "--", unit]);
    if !o.ok() || !o.out.contains("RequiredBy=") {
        return None;
    }
    let of = |keys: &[&str]| {
        let mut v: Vec<String> = o.out.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| keys.contains(k)).flat_map(|(_, v)| v.split_whitespace()).filter(|u| *u != unit).map(sanitize).collect();
        v.sort();
        v.dedup();
        v
    };
    let (require, start) = (of(&["RequiredBy", "RequisiteOf", "BoundBy"]), of(&["TriggeredBy"]));
    let want = of(&["WantedBy"]).into_iter().filter(|u| !u.ends_with(".target") && !require.contains(u) && !start.contains(u)).collect();
    Some(Needed { require, want, start })
}

/// What is taken from the units that need one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It is stopped now.
    Stopped,
    /// It is stopped for a moment.
    Restarted,
    /// It no longer starts at boot by itself.
    Disabled,
    /// It can't start at all.
    Masked,
}

/// What `t` means for the units that need one, for the notes of a plan: those that require it first.
/// Empty when nothing needs it.
pub fn need_notes(needed: Option<&Needed>, t: Taken) -> Vec<String> {
    let Some(n) = needed else { return vec!["which units need it isn't known: systemctl didn't say".into()] };
    let list = |v: &[String]| {
        let more = v.len().saturating_sub(8);
        format!("{}{}", v[..v.len() - more].join(", "), if more > 0 { format!(" and {more} more") } else { String::new() })
    };
    let mut notes = Vec::new();
    let mut say = |who: &[String], what: &str| {
        if !who.is_empty() {
            notes.push(format!("{} {what}", list(who)));
        }
    };
    let one = |v: &[String], a: &'static str, b: &'static str| if v.len() == 1 { a } else { b };
    match t {
        Taken::Stopped => say(&n.require, one(&n.require, "requires it: it is stopped with it if it runs, and starts this again when it starts", "require it: those that run are stopped with it, and each starts this again when it starts")),
        Taken::Restarted => say(&n.require, one(&n.require, "requires it: it is restarted with it if it runs", "require it: those that run are restarted with it")),
        Taken::Masked => say(&n.require, one(&n.require, "requires it, and can't start any more while it is masked", "require it, and can't start any more while it is masked")),
        Taken::Disabled => {}
    }
    match t {
        Taken::Disabled => {
            let all = [n.require.as_slice(), &n.want].concat();
            say(&all, one(&all, "needs it: it still starts whenever that one does, at boot too (mask it to prevent that)", "need it: it still starts whenever one of them does, at boot too (mask it to prevent that)"));
        }
        Taken::Stopped | Taken::Masked => say(&n.want, one(&n.want, "asks for it as well, and does without", "ask for it as well, and do without")),
        Taken::Restarted => {}
    }
    match t {
        Taken::Stopped | Taken::Disabled => say(&n.start, one(&n.start, "starts it when its time or a connection comes: stop and disable that as well to keep it from running", "start it when their time or a connection comes: stop and disable those as well to keep it from running")),
        Taken::Masked => say(&n.start, one(&n.start, "starts it, which fails from now on", "start it, which fails from now on")),
        Taken::Restarted => {}
    }
    notes
}

/// Whether a unit starts at boot, and whether it runs: what a plan has to know so that its undo puts back
/// what was, no more and no less.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Now {
    /// Enabled (systemctl(1), is-enabled): static and generated units aren't, nothing turned them on.
    pub enabled: bool,
    /// Active, reloading, or on its way up: a service that crashes and is started again and again is
    /// "activating" between two starts, and stopping it is what ends that.
    pub active: bool,
}

/// Err when systemd knows no unit of this name; Ok where it can't be asked.
pub fn unit_here(cmd: &dyn Fn(&[&str]) -> Output, unit: &str) -> Result<(), String> {
    let o = cmd(&["systemctl", "show", "--property=LoadState", "--", unit]);
    if o.out.trim() == "LoadState=not-found" { Err(format!("no unit {} here (ctrlpanel startup --all lists them)", sanitize(unit))) } else { Ok(()) }
}

/// Ask systemd about `unit`, with `cmd` to run systemctl (neither, when it can't be asked).
pub fn unit_now(cmd: &dyn Fn(&[&str]) -> Output, unit: &str) -> Now {
    let o = cmd(&["systemctl", "show", "--property=UnitFileState,ActiveState", "--", unit]);
    let is = |k: &str, any: &[&str]| o.out.lines().filter_map(|l| l.strip_prefix(k)).any(|v| any.contains(&v.trim()));
    Now { enabled: is("UnitFileState=", &["enabled"]), active: is("ActiveState=", &["active", "activating", "reloading", "refreshing"]) }
}

/// [`unit_now`] through a [`crate::security::Ctx`].
pub fn now(ctx: &crate::security::Ctx, unit: &str) -> Now {
    unit_now(&|a| ctx.cmd(a), unit)
}

/// `systemctl enable --now UNIT`, undone as far as it did something: a unit that started at boot already
/// is only stopped again, one that ran already only disabled.
pub fn start_step(unit: &str, now: Now) -> crate::engine::Step {
    crate::engine::Step::Run { argv: crate::engine::owned(&["systemctl", "enable", "--now", unit]), undo: Some(back("disable", "stop", unit, !now.enabled, !now.active)) }
}

/// `systemctl disable --now UNIT`, undone the same way.
pub fn stop_step(unit: &str, now: Now) -> crate::engine::Step {
    crate::engine::Step::Run { argv: crate::engine::owned(&["systemctl", "disable", "--now", unit]), undo: Some(back("enable", "start", unit, now.enabled, now.active)) }
}

/// The command that reverses what happened at boot (`boot`), now (`run`), both, or nothing.
fn back(boot_verb: &str, run_verb: &str, unit: &str, boot: bool, run: bool) -> Vec<String> {
    match (boot, run) {
        (true, true) => crate::engine::owned(&["systemctl", boot_verb, "--now", unit]),
        (true, false) => crate::engine::owned(&["systemctl", boot_verb, unit]),
        (false, true) => crate::engine::owned(&["systemctl", run_verb, unit]),
        (false, false) => crate::engine::owned(&["true"]),
    }
}

/// Every time zone name timedatectl knows.
pub fn timezones() -> Vec<String> {
    sanitize_lines(&run(&["timedatectl", "list-timezones"]).out)
}

/// A unit name that is safe to hand to systemctl: only the characters systemd allows in unit
/// names (systemd.unit(5)), a type suffix, under 256 characters, and no leading - (which
/// systemctl would read as an option).
pub fn valid_unit(u: &str) -> bool {
    !u.starts_with('-')
        && u.contains('.')
        && u.len() < 256
        && u.chars().all(|c| c.is_ascii_alphanumeric() || ":_.@\\-".contains(c))
}

/// A host name made of RFC 1123 labels: letters, digits and inner hyphens, each 1 to 63
/// characters, at most 64 in all (Linux's HOST_NAME_MAX).
pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 64
        && h.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Parsers and validators.
#[cfg(test)]
mod journal_error_tests {
    use crate::util::Output;
    /// No journal file readable: who can read them; any other failure as journalctl gave it.
    #[test]
    fn journal_error_says_who_can_read() {
        let denied = Output { code: 1, out: String::new(), err: "No journal files were opened due to insufficient permissions.\n".into() };
        assert!(super::journal_error(&denied).starts_with("the system journal needs root, or membership in the systemd-journal"));
        let other = Output { code: 1, out: String::new(), err: "Failed to add match 'x': Invalid argument\n".into() };
        assert_eq!(super::journal_error(&other), "Failed to add match 'x': Invalid argument");
    }
}

#[cfg(test)]
mod tz_tests {
    /// The rule at the end of a copied /etc/localtime: UTC0 is UTC; others as they are; not a
    /// TZif file, or no rule, is nothing.
    #[test]
    fn tz_footer_reads_the_rule() {
        let utc = b"TZif2\0\0\0\0\0\0\0\0UTC\0\nUTC0\n";
        assert_eq!(super::tz_footer(utc).as_deref(), Some("UTC"));
        assert_eq!(super::tz_footer(b"TZif2 data\nEST5EDT,M3.2.0,M11.1.0\n").as_deref(), Some("EST5EDT,M3.2.0,M11.1.0"));
        assert_eq!(super::tz_footer(b"not a zone file\nUTC0\n"), None);
        assert_eq!(super::tz_footer(b"TZif2 data\n\n"), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unit systemd has never heard of is refused: limits for a misspelt one were written to a drop-in
    /// that nothing reads, and called applied.
    #[test]
    fn a_unit_that_is_not_there() {
        let says = |state: &'static str| move |a: &[&str]| {
            assert_eq!(a.join(" "), "systemctl show --property=LoadState -- cpnone.service");
            Output { code: 0, out: format!("LoadState={state}\n"), err: String::new() }
        };
        assert!(unit_here(&says("not-found"), "cpnone.service").unwrap_err().contains("no unit cpnone.service"));
        for state in ["loaded", "masked", "bad-setting"] {
            assert!(unit_here(&says(state), "cpnone.service").is_ok(), "{state}");
        }
        let none = |_: &[&str]| Output { code: 127, out: String::new(), err: "systemctl: command not found".into() };
        assert!(unit_here(&none, "cpnone.service").is_ok(), "no systemd to ask: not refused on a guess");
    }

    /// What needs a unit is named in the plan that takes it away, those that require it first: the guide
    /// says so, and nothing looked.
    #[test]
    fn a_plan_names_what_needs_the_unit() {
        let show = |out: &'static str, code: i32| {
            move |a: &[&str]| match a.join(" ") {
                s if s.contains("RequiredBy") => Output { code, out: out.into(), err: String::new() },
                _ => Output { code: 0, out: "UnitFileState=enabled\nActiveState=active\n".into(), err: String::new() },
            }
        };
        let db = show("RequiredBy=app.service shop.service\nRequisiteOf=\nBoundBy=app.service\nWantedBy=multi-user.target report.service\nTriggeredBy=db.socket\n", 0);
        let n = needed(&db, "db.service").unwrap();
        assert_eq!(n, Needed { require: vec!["app.service".into(), "shop.service".into()], want: vec!["report.service".into()], start: vec!["db.socket".into()] });
        let p = unit_action_now(&db, "stop", "db.service").unwrap();
        assert!(p.notes[0].starts_with("app.service, shop.service require it: those that run are stopped with it"), "{:?}", p.notes);
        assert!(p.notes.iter().any(|n| n.starts_with("db.socket starts it")) && p.notes.iter().any(|n| n.starts_with("report.service asks for it")));
        assert!(unit_action_now(&db, "restart", "db.service").unwrap().notes[0].contains("restarted with it"));
        assert!(need_notes(Some(&n), Taken::Masked)[0].contains("can't start any more while it is masked"));
        // disabling keeps nothing from starting it
        assert!(need_notes(Some(&n), Taken::Disabled)[0].starts_with("app.service, shop.service, report.service need it: it still starts"));
        // nothing needs it: nothing to say; systemctl silent: that is said
        let alone = show("RequiredBy=\nRequisiteOf=\nBoundBy=\nWantedBy=multi-user.target\nTriggeredBy=\n", 0);
        assert!(unit_action_now(&alone, "stop", "x.service").unwrap().notes.is_empty());
        assert!(unit_action_now(&show("", 1), "stop", "x.service").unwrap().notes[0].contains("isn't known"));
        // however many
        let many = Needed { require: (0..30).map(|i| format!("u{i}.service")).collect(), ..Default::default() };
        assert!(need_notes(Some(&many), Taken::Stopped)[0].contains("u7.service and 22 more require it"));
    }

    /// A JSON entry, and one whose message is an array of bytes with an escape character in it.
    #[test]
    fn journal_entry_json() {
        let e = parse_entry(r#"{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","_PID":"42","MESSAGE":"Failed password for root from 203.0.113.9"}"#).unwrap();
        assert_eq!((e.priority, e.ident.as_str(), e.pid.as_str()), (3, "sshd", "42"));
        assert_eq!(e.time, "2023-11-14 22:13:20Z");
        let b = parse_entry(r#"{"__REALTIME_TIMESTAMP":"0","MESSAGE":[104,105,27,93]}"#).unwrap();
        assert_eq!(b.message, "hi\u{fffd}]");
    }

    /// Unit and host names, good and bad.
    #[test]
    fn validation() {
        assert!(valid_unit("nginx.service") && valid_unit("getty@tty1.service"));
        assert!(!valid_unit("-x.service") && !valid_unit("a b.service") && !valid_unit("noext"));
        assert!(valid_hostname("edge-02.lab") && !valid_hostname("bad_host!") && !valid_hostname("-x"));
    }

    /// Every plan in the panel that turns a unit on or off with --now takes its undo from what the unit
    /// was: written out as a pair, the undo also turned off one that had started at boot before.
    #[test]
    fn no_plan_undoes_more_than_it_did() {
        fn rs(d: &std::path::Path, v: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path()) {
                if e.is_dir() { rs(&e, v) } else if e.extension().is_some_and(|x| x == "rs") { v.push(e) }
            }
        }
        let mut files = Vec::new();
        rs(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")), &mut files);
        let mut bad = Vec::new();
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap_or_default();
            // the plans only: tests may write a pair out
            for l in text.split("\nmod tests {").next().unwrap_or("").lines() {
                let l = l.trim_start();
                if !l.starts_with("//") && !l.contains("assert") && l.contains("run_undo(&[\"systemctl\"") && l.matches("\"--now\"").count() == 2 {
                    bad.push(format!("{}: {l}", f.display()));
                }
            }
        }
        // the scheduled job's unit is new, made by the same plan
        bad.retain(|b| !b.contains("sys/schedule.rs"));
        assert!(bad.is_empty(), "use systemd::start_step or stop_step:\n{}", bad.join("\n"));
    }

    /// A plan's undo reverses what its step did, and that alone: starting what runs, stopping what doesn't
    /// or setting what is set already is refused, as its rollback would stop, start or unset it; a unit
    /// started and enabled is put back to what it was of the two.
    #[test]
    fn an_undo_reverses_only_what_was_done() {
        let undo = |s: &crate::engine::Step| if let crate::engine::Step::Run { undo: Some(u), .. } = s { u.join(" ") } else { panic!("{s:?}") };
        assert!(unit_action_plan("start", "cron.service", true).unwrap_err().contains("runs already"));
        assert!(unit_action_plan("stop", "cron.service", false).unwrap_err().contains("isn't running"));
        assert_eq!(undo(&unit_action_plan("start", "cron.service", false).unwrap().steps[0]), "systemctl stop cron.service");
        assert_eq!(undo(&unit_action_plan("stop", "cron.service", true).unwrap().steps[0]), "systemctl start cron.service");
        assert!(unit_action_plan("restart", "cron.service", true).is_ok() && unit_action_plan("restart", "cron.service", false).is_ok());
        let ntp = |now: &str, can: &str| TimeSettings { ntp: now.into(), can_ntp: can.into(), ..TimeSettings::default() };
        assert!(ntp_plan(&ntp("yes", "yes"), true).unwrap_err().contains("on already") && ntp_plan(&ntp("no", "yes"), false).unwrap_err().contains("off already"));
        assert_eq!(undo(&ntp_plan(&ntp("no", "yes"), true).unwrap().steps[0]), "timedatectl set-ntp false");
        assert_eq!(undo(&ntp_plan(&ntp("yes", "yes"), false).unwrap().steps[0]), "timedatectl set-ntp true");
        // nothing to turn on: timedatectl says "NTP not supported", which names nothing to install
        assert!(ntp_plan(&ntp("no", "no"), true).unwrap_err().contains("chrony"));
        assert!(ntp_plan(&ntp("no", "unknown"), true).is_ok(), "an older timedatectl doesn't say");
        for (enabled, active, start, stop) in [
            (false, false, "systemctl disable --now x.service", "true"),
            (true, false, "systemctl stop x.service", "systemctl enable x.service"),
            (false, true, "systemctl disable x.service", "systemctl start x.service"),
            (true, true, "true", "systemctl enable --now x.service"),
        ] {
            let now = Now { enabled, active };
            assert_eq!((undo(&start_step("x.service", now)).as_str(), undo(&stop_step("x.service", now)).as_str()), (start, stop), "{now:?}");
        }
        let show = |t: &'static str| move |_: &[&str]| Output { code: 0, out: t.into(), err: String::new() };
        assert_eq!(unit_now(&show("UnitFileState=enabled\nActiveState=inactive\n"), "x"), Now { enabled: true, active: false });
        assert_eq!(unit_now(&show("ActiveState=active\nUnitFileState=static\n"), "x"), Now { enabled: false, active: true });
    }

    /// A service that crashes and is started again and again is "activating" between two starts, as is one
    /// that takes its time to start: it can be stopped, and that is the moment somebody wants to.
    #[test]
    fn a_service_on_its_way_up_can_be_stopped() {
        for state in ["active", "activating", "reloading", "refreshing", "inactive", "failed"] {
            let show = |_: &[&str]| Output { code: 0, out: format!("UnitFileState=enabled\nActiveState={state}\n"), err: String::new() };
            let up = !["inactive", "failed"].contains(&state);
            let active = unit_now(&show, "flapping.service").active;
            assert_eq!(unit_action_plan("stop", "flapping.service", active).is_ok(), up, "{state}");
            assert_eq!(unit_action_plan("start", "flapping.service", active).is_ok(), !up, "{state}");
        }
    }

    /// The text fallback's column split keeps the description whole.
    #[test]
    fn text_columns() {
        let (c, rest) = split_cols("ssh.service loaded active running OpenBSD Secure Shell server", 4).unwrap();
        assert_eq!((c[0], c[3], rest), ("ssh.service", "running", "OpenBSD Secure Shell server"));
    }
}

#[cfg(test)]
mod cat_from_tests {
    use super::*;

    /// With no systemd to ask: the unit's file from the first directory that has it (an
    /// instance's template), then every directory's .conf drop-ins, each headed by its path.
    #[test]
    fn unit_files_from_disk() {
        let dir = std::env::temp_dir().join(format!("cp-units-{}", std::process::id()));
        let root = crate::fsys::Root(dir.clone());
        let put = |p: &str, t: &str| root.write_atomic(p, t.as_bytes(), 0o644, None).unwrap();
        put("/usr/lib/systemd/system/web.service", "[Service]\nExecStart=/usr/bin/web\n");
        put("/etc/systemd/system/web.service", "[Service]\nExecStart=/opt/web\n");
        put("/etc/systemd/system/web.service.d/limits.conf", "[Service]\nMemoryMax=1G\n");
        put("/etc/systemd/system/web.service.d/notes.txt", "not a drop-in\n");
        put("/usr/lib/systemd/system/getty@.service", "[Service]\nExecStart=-/sbin/agetty\n");
        let web = cat_from(&root, "web.service").unwrap();
        // /etc's file wins over /usr/lib's, and only .conf files count as drop-ins
        assert!(web.contains(&"# /etc/systemd/system/web.service".to_string()), "{web:?}");
        assert!(!web.iter().any(|l| l.contains("/usr/lib/systemd/system/web.service")), "{web:?}");
        assert!(web.contains(&"# /etc/systemd/system/web.service.d/limits.conf".to_string()) && web.contains(&"MemoryMax=1G".to_string()), "{web:?}");
        assert!(!web.iter().any(|l| l.contains("notes.txt")), "{web:?}");
        assert!(web[0].contains("systemd isn't running here"), "{web:?}");
        let getty = cat_from(&root, "getty@tty1.service").unwrap();
        assert!(getty.contains(&"# /usr/lib/systemd/system/getty@.service".to_string()), "{getty:?}");
        assert!(cat_from(&root, "none.service").is_none());
        assert!(unreachable("System has not been booted with systemd as init system (PID 1). Can't operate."));
        assert!(unreachable("Failed to connect to bus: No such file or directory"));
        assert!(!unreachable("No files found for none.service."));
        let _ = std::fs::remove_dir_all(dir);
    }
}
