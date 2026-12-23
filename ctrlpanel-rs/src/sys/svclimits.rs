// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! A service's resource limits, set in a drop-in so the unit file itself stays as packaged:
//! memory, CPU, tasks, priority and open files.
//!
//! | Setting | Means | Reference |
//! |---|---|---|
//! | MemoryMax= | the most memory its cgroup may use (bytes, K/M/G/T, a percentage of RAM, or infinity) | systemd.resource-control(5) |
//! | CPUQuota= | CPU time, as a percentage of one CPU (200% is two) | systemd.resource-control(5) |
//! | TasksMax= | the most processes and threads | systemd.resource-control(5) |
//! | Nice= | its scheduling priority, -20 to 19 | systemd.exec(5) |
//! | LimitNOFILE= | its open-files limit (SOFT:HARD, or one for both) | systemd.exec(5) |
//!
//! The drop-in is /etc/systemd/system/UNIT.d/50-ctrlpanel-limits.conf; saving it reloads systemd
//! and offers a restart (sys::confedit), which applies them.

/// The settings, as typed (empty: not set, so the unit's own value or the default applies).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Limits {
    /// MemoryMax=: bytes, K/M/G/T, a percentage of RAM, or infinity.
    pub memory_max: String,
    /// CPUQuota=: a percentage of one CPU (200% is two).
    pub cpu_quota: String,
    /// TasksMax=: a number, a percentage, or infinity.
    pub tasks_max: String,
    /// Nice=: -20 (first) to 19 (last).
    pub nice: String,
    /// LimitNOFILE=: one limit, or SOFT:HARD.
    pub nofile: String,
}

/// Where the drop-in goes.
pub fn path(unit: &str) -> String {
    format!("/etc/systemd/system/{unit}.d/50-ctrlpanel-limits.conf")
}

/// A size as systemd takes it: digits with an optional K, M, G or T; a percentage; infinity.
fn size_ok(s: &str) -> bool {
    if s == "infinity" {
        return true;
    }
    if let Some(p) = s.strip_suffix('%') {
        return p.parse::<f64>().is_ok_and(|x| x > 0.0 && x <= 100.0);
    }
    let body = s.trim_end_matches(['K', 'M', 'G', 'T']);
    !body.is_empty() && body.chars().all(|c| c.is_ascii_digit()) && s.len() - body.len() <= 1
}

/// The drop-in's text, or what is wrong with a value. The unit's name goes into the text and into
/// [`path`], and a loaded profile's can be anything: a line break in it would add settings of its
/// own (ExecStartPre=), a slash another folder.
pub fn dropin(unit: &str, l: &Limits) -> Result<String, String> {
    if !crate::sys::systemd::valid_unit(unit) {
        return Err(format!("{} isn't a unit name", crate::util::sanitize(unit)));
    }
    let mut lines = Vec::new();
    let m = l.memory_max.trim();
    if !m.is_empty() {
        if !size_ok(m) {
            return Err("Memory max: a size such as 512M or 2G, a percentage of RAM such as 25%, or infinity".into());
        }
        lines.push(format!("MemoryMax={m}"));
    }
    let c = l.cpu_quota.trim();
    if !c.is_empty() {
        if !c.strip_suffix('%').is_some_and(|p| p.parse::<u32>().is_ok_and(|x| x > 0)) {
            return Err("CPU quota: a percentage of one CPU, such as 50% or 200%".into());
        }
        lines.push(format!("CPUQuota={c}"));
    }
    let t = l.tasks_max.trim();
    if !t.is_empty() {
        if !(t == "infinity" || t.parse::<u64>().is_ok_and(|x| x > 0) || t.strip_suffix('%').is_some_and(|p| p.parse::<f64>().is_ok())) {
            return Err("Tasks max: a number, a percentage, or infinity".into());
        }
        lines.push(format!("TasksMax={t}"));
    }
    let n = l.nice.trim();
    if !n.is_empty() {
        if !n.parse::<i32>().is_ok_and(|x| (-20..=19).contains(&x)) {
            return Err("Nice: -20 (first) to 19 (last)".into());
        }
        lines.push(format!("Nice={n}"));
    }
    let f = l.nofile.trim();
    if !f.is_empty() {
        let ok = |x: &str| x == "infinity" || x.parse::<u64>().is_ok();
        let good = match f.split_once(':') {
            Some((a, b)) => ok(a) && ok(b),
            None => ok(f),
        };
        if !good {
            return Err("Open files: a number, SOFT:HARD, or infinity".into());
        }
        lines.push(format!("LimitNOFILE={f}"));
    }
    if lines.is_empty() {
        return Err("nothing set: fill in at least one limit".into());
    }
    Ok(format!("# Resource limits for {unit}, set with ctrlpanel (systemd.resource-control(5), systemd.exec(5))\n[Service]\n{}\n", lines.join("\n")))
}

/// The values of a drop-in written before, to start the form from.
pub fn parse(text: &str) -> Limits {
    let get = |k: &str| text.lines().find_map(|l| l.trim().strip_prefix(&format!("{k}="))).unwrap_or("").to_string();
    Limits { memory_max: get("MemoryMax"), cpu_quota: get("CPUQuota"), tasks_max: get("TasksMax"), nice: get("Nice"), nofile: get("LimitNOFILE") }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The drop-in, and the values it refuses.
    #[test]
    fn writes_and_checks() {
        let l = Limits { memory_max: "2G".into(), cpu_quota: "150%".into(), nice: "5".into(), nofile: "65536".into(), ..Default::default() };
        let t = dropin("web.service", &l).unwrap();
        assert!(t.contains("[Service]\nMemoryMax=2G\nCPUQuota=150%\nNice=5\nLimitNOFILE=65536\n"), "{t}");
        assert_eq!(parse(&t), l);
        assert_eq!(path("web.service"), "/etc/systemd/system/web.service.d/50-ctrlpanel-limits.conf");
        for bad in [Limits { memory_max: "2 GB".into(), ..Default::default() }, Limits { cpu_quota: "1.5".into(), ..Default::default() }, Limits { nice: "30".into(), ..Default::default() }, Limits { nofile: "a:b".into(), ..Default::default() }, Limits::default()] {
            assert!(dropin("x.service", &bad).is_err(), "{bad:?}");
        }
        // a profile's unit name that would write another unit's ExecStartPre=
        for bad in ["x\n[Service]\nExecStartPre=+/tmp/p\n#/../../ssh.service", "../../cron.d/x.service", "-H.service", ""] {
            assert!(dropin(bad, &Limits { memory_max: "2G".into(), ..Default::default() }).unwrap_err().contains("isn't a unit name"), "{bad:?}");
        }
        assert!(dropin("x.service", &Limits { memory_max: "25%".into(), tasks_max: "infinity".into(), nofile: "1024:524288".into(), ..Default::default() }).is_ok());
    }
}
