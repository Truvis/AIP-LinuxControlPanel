// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Looking into problems: network tools (ping, the route, DNS, a TCP port), fail2ban's bans,
//! the programs that crashed (core dumps), and what hardware the machine has.
//!
//! | What | How | Reference |
//! |---|---|---|
//! | reachability | `ping -c 4 -W 2 HOST` | ping(8) |
//! | the route | `tracepath -n HOST` (else `traceroute -n`) | tracepath(8) |
//! | DNS | `getent ahosts NAME`, and `resolvectl query NAME` where systemd-resolved runs | getent(1), resolvectl(1) |
//! | a TCP port | a connection from the panel itself, 3 s timeout | |
//! | fail2ban | `fail2ban-client status [JAIL]`, `fail2ban-client set JAIL unbanip IP` | fail2ban-client(1) |
//! | core dumps | `coredumpctl list`, `coredumpctl info PID` | coredumpctl(1) |
//! | hardware | /sys/class/dmi/id, /proc/cpuinfo, /proc/meminfo, `lspci -k` (else /sys/bus/pci), `lsusb` | sysfs(5), lspci(8) |

use crate::engine::{Plan, Step};
use crate::util::{run, run_timeout, sanitize, which};
use std::time::Duration;

/// A host name or address as the tools take it (no options, no spaces).
pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && !h.starts_with('-') && h.chars().all(|c| c.is_ascii_alphanumeric() || ".:-_[]%".contains(c))
}

/// The tools.
pub const TOOLS: [&str; 4] = ["ping", "route", "DNS", "TCP port"];

/// Run a tool against `target` (for TCP port: HOST:PORT), as lines of output.
pub fn tool(which_tool: &str, target: &str) -> Vec<String> {
    let lines = |o: crate::util::Output| -> Vec<String> {
        let mut v: Vec<String> = o.out.lines().chain(o.err.lines()).map(sanitize).collect();
        if v.is_empty() {
            v.push(o.reason());
        }
        v
    };
    match which_tool {
        "ping" => lines(run_timeout(&["ping", "-c", "4", "-W", "2", "--", target], Duration::from_secs(15))),
        "route" => {
            if which("tracepath") {
                lines(run_timeout(&["tracepath", "-n", "--", target], Duration::from_secs(60)))
            } else if which("traceroute") {
                lines(run_timeout(&["traceroute", "-n", "--", target], Duration::from_secs(60)))
            } else {
                vec!["neither tracepath nor traceroute is installed (iputils-tracepath, traceroute)".into()]
            }
        }
        "DNS" => {
            let mut v = vec![format!("getent ahosts {target} (what programs here get, through nsswitch.conf):")];
            v.extend(lines(run(&["getent", "ahosts", target])).into_iter().map(|l| format!("  {l}")));
            if which("resolvectl") {
                v.push(String::new());
                v.push("resolvectl query (systemd-resolved, with the server that answered):".into());
                v.extend(lines(run(&["resolvectl", "query", "--", target])).into_iter().map(|l| format!("  {l}")));
            }
            v
        }
        _ => {
            let Some((h, p)) = target.rsplit_once(':') else { return vec!["give HOST:PORT, such as db.example.com:5432".into()] };
            let h = h.trim_matches(['[', ']']);
            let Ok(port) = p.parse::<u16>() else { return vec![format!("{p} isn't a port")] };
            use std::net::ToSocketAddrs;
            let addrs: Vec<_> = match (h, port).to_socket_addrs() {
                Ok(a) => a.collect(),
                Err(e) => return vec![format!("{h}: {e}")],
            };
            addrs
                .iter()
                .map(|a| {
                    let t = std::time::Instant::now();
                    match std::net::TcpStream::connect_timeout(a, Duration::from_secs(3)) {
                        Ok(_) => format!("{a}: open (connected in {} ms)", t.elapsed().as_millis()),
                        Err(e) => format!("{a}: {e}"),
                    }
                })
                .collect()
        }
    }
}

/// `fail2ban-client status`: the jail names.
pub fn parse_jails(out: &str) -> Vec<String> {
    out.lines().find_map(|l| l.split_once("Jail list:")).map(|(_, j)| j.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
}

/// `fail2ban-client status JAIL`: the banned addresses.
pub fn parse_banned(out: &str) -> Vec<String> {
    out.lines().find_map(|l| l.split_once("Banned IP list:")).map(|(_, b)| b.split_whitespace().map(str::to_string).collect()).unwrap_or_default()
}

/// Every jail with its banned addresses (empty when fail2ban isn't running).
pub fn bans() -> Vec<(String, Vec<String>)> {
    if !which("fail2ban-client") {
        return Vec::new();
    }
    parse_jails(&run(&["fail2ban-client", "status"]).out).into_iter().map(|j| (j.clone(), parse_banned(&run(&["fail2ban-client", "status", &j]).out))).collect()
}

/// Err when `ip` isn't among the jail's bans (`fail2ban-client status JAIL`): lifting a ban that isn't
/// there does nothing, but the rollback would ban the address. Err too when there is no such jail.
/// Ok where the answer can't be had.
pub fn ban_is_there(jail: &str, ip: &str, status: &crate::util::Output) -> Result<(), String> {
    if format!("{}{}", status.out, status.err).contains("does not exist") {
        return Err(format!("fail2ban has no jail {jail}"));
    }
    let same = |b: &String| b == ip || b.parse::<std::net::IpAddr>().is_ok_and(|b| ip.parse() == Ok(b));
    if status.ok() && status.out.contains("Banned IP list:") && !parse_banned(&status.out).iter().any(same) {
        return Err(format!("{ip} isn't banned in {jail}"));
    }
    Ok(())
}

/// The plan that lifts the ban on `ip` in `jail`, undone by banning it again.
pub fn unban_plan(jail: &str, ip: &str) -> Result<Plan, String> {
    unban_plan_of(jail, ip, &run(&["fail2ban-client", "status", jail]))
}

/// [`unban_plan`] with what `fail2ban-client status JAIL` said.
fn unban_plan_of(jail: &str, ip: &str, status: &crate::util::Output) -> Result<Plan, String> {
    if !valid_host(ip) || jail.is_empty() || !jail.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err("unexpected jail or address".into());
    }
    ban_is_there(jail, ip, status)?;
    let mut p = Plan::new(format!("Unban {ip} in {jail}"), "users").step(Step::run_undo(&["fail2ban-client", "set", jail, "unbanip", ip], &["fail2ban-client", "set", jail, "banip", ip]));
    p.notes.push("its failed attempts count from zero again; more failures ban it again".into());
    Ok(p)
}

/// One crash from `coredumpctl list`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Crash {
    /// When it crashed, as coredumpctl prints it ("Mon 2026-12-07 10:02:03 UTC").
    pub time: String,
    /// The process ID of the program that crashed.
    pub pid: String,
    /// The user ID it ran as.
    pub uid: String,
    /// The signal that ended it, by name (SIGSEGV, SIGABRT...).
    pub signal: String,
    /// present, missing, truncated...
    pub corefile: String,
    /// The program's path (sanitized).
    pub exe: String,
    /// The core file's size as coredumpctl prints it (1.2M), or "-" when it gives none.
    pub size: String,
}

/// `coredumpctl list --no-legend`: TIME (four words) PID UID GID SIG COREFILE EXE SIZE.
pub fn parse_coredumps(out: &str) -> Vec<Crash> {
    out.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() >= 10).then(|| Crash { time: w[..4].join(" "), pid: w[4].into(), uid: w[5].into(), signal: w[7].into(), corefile: w[8].into(), exe: sanitize(w[9]), size: w.get(10).copied().unwrap_or("-").into() })
        })
        .collect()
}

/// The newest crashes, newest first (empty without systemd-coredump).
pub fn coredumps() -> Result<Vec<Crash>, String> {
    if !which("coredumpctl") {
        return Err("coredumpctl isn't installed: crashes aren't collected by systemd-coredump here".into());
    }
    let mut o = run(&["coredumpctl", "list", "--no-pager", "--no-legend", "-r", "-n", "200"]);
    // systemd 239 (the RHEL 8 family) has no -n: all of them, the newest 200 kept
    if !o.ok() && o.err.contains("invalid option") {
        o = run(&["coredumpctl", "list", "--no-pager", "--no-legend", "-r"]);
    }
    if !o.ok() && !o.err.contains("No coredumps") {
        return Err(o.reason());
    }
    Ok(parse_coredumps(&o.out).into_iter().take(200).collect())
}

/// What the machine is, in lines: maker and model, firmware, CPU, memory, PCI and USB devices.
pub fn hardware() -> Vec<String> {
    let dmi = |f: &str| crate::util::read_trim(&format!("/sys/class/dmi/id/{f}"));
    let mut v = vec!["Machine".to_string()];
    for (k, f) in [("Maker", "sys_vendor"), ("Model", "product_name"), ("Version", "product_version"), ("Board", "board_name"), ("Firmware", "bios_vendor"), ("Firmware version", "bios_version"), ("Firmware date", "bios_date")] {
        let x = dmi(f);
        if !x.is_empty() {
            v.push(format!("  {k:<18}{}", sanitize(&x)));
        }
    }
    let cpu = crate::util::read("/proc/cpuinfo");
    let model = cpu.lines().find_map(|l| l.strip_prefix("model name").and_then(|r| r.split_once(':')).map(|x| x.1.trim().to_string())).unwrap_or_default();
    let threads = cpu.lines().filter(|l| l.starts_with("processor")).count();
    v.push(String::new());
    v.push("Processor and memory".into());
    v.push(format!("  {:<18}{} ({threads} threads)", "CPU", sanitize(&model)));
    v.push(format!("  {:<18}{}", "Memory", crate::util::fmt_bytes(crate::sys::proc::meminfo().total)));
    v.push(String::new());
    v.push("PCI devices (and their drivers)".into());
    if which("lspci") {
        v.extend(run(&["lspci", "-k"]).out.lines().map(|l| format!("  {}", sanitize(l))));
    } else {
        let mut devs: Vec<String> = std::fs::read_dir("/sys/bus/pci/devices")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| {
                let p = e.path();
                let r = |f: &str| std::fs::read_to_string(p.join(f)).unwrap_or_default().trim().to_string();
                let drv = std::fs::read_link(p.join("driver")).ok().and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_else(|| "no driver".into());
                format!("  {}  vendor {} device {} class {}  {drv}", e.file_name().to_string_lossy(), r("vendor"), r("device"), r("class"))
            })
            .collect();
        devs.sort();
        v.extend(devs);
        v.push("  (install pciutils for names: lspci)".into());
    }
    if which("lsusb") {
        v.push(String::new());
        v.push("USB devices".into());
        v.extend(run(&["lsusb"]).out.lines().map(|l| format!("  {}", sanitize(l))));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fail2ban's and coredumpctl's output.
    #[test]
    fn parses() {
        assert_eq!(parse_jails("Status\n|- Number of jail:\t2\n`- Jail list:\tnginx-http-auth, sshd\n"), ["nginx-http-auth", "sshd"]);
        assert_eq!(parse_banned("Status for the jail: sshd\n|- Filter\n`- Actions\n   |- Currently banned:\t2\n   `- Banned IP list:\t203.0.113.5 198.51.100.7\n"), ["203.0.113.5", "198.51.100.7"]);
        let c = parse_coredumps("Mon 2026-12-07 10:02:03 UTC  1234     0     0 SIGSEGV present  /usr/bin/myapp  1.2M\n");
        assert_eq!((c[0].time.as_str(), c[0].pid.as_str(), c[0].signal.as_str(), c[0].exe.as_str()), ("Mon 2026-12-07 10:02:03 UTC", "1234", "SIGSEGV", "/usr/bin/myapp"));
        // systemd 239 (the RHEL 8 family, listed without -n): no SIZE column
        let c = parse_coredumps("Tue 2026-12-15 17:31:18 UTC   4321     0     0  11 present   /usr/sbin/mydaemon\n");
        assert_eq!((c[0].pid.as_str(), c[0].exe.as_str(), c[0].size.as_str()), ("4321", "/usr/sbin/mydaemon", "-"));
        let status = |code: i32, out: &str| crate::util::Output { code, out: out.into(), err: String::new() };
        let banned = "Status for the jail: sshd\n`- Actions\n   `- Banned IP list:\t203.0.113.5 2001:db8::7\n";
        let p = unban_plan_of("sshd", "203.0.113.5", &status(0, banned)).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "fail2ban-client set sshd unbanip 203.0.113.5" && u.join(" ") == "fail2ban-client set sshd banip 203.0.113.5"));
        assert!(valid_host("db.example.com") && valid_host("2001:db8::1") && !valid_host("-c 1") && !valid_host("a b"));
        // a closed local port reports the error, never hangs
        // an address that isn't banned: the unban would do nothing, and its rollback ban it
        assert!(ban_is_there("sshd", "203.0.113.5", &status(0, banned)).is_ok() && ban_is_there("sshd", "2001:db8:0::7", &status(0, banned)).is_ok());
        assert!(ban_is_there("sshd", "203.0.113.50", &status(0, banned)).unwrap_err().contains("isn't banned"));
        assert!(ban_is_there("sshd", "203.0.113.5", &status(255, "")).is_ok(), "not known: fail2ban says so when it runs");
        // a jail that isn't there
        let no_jail = crate::util::Output { code: 255, out: String::new(), err: "2026-12-24 05:00:00,000 fail2ban [1]: ERROR NOK: ('sshdd',)\nSorry but the jail 'sshdd' does not exist\n".into() };
        assert_eq!(ban_is_there("sshdd", "203.0.113.5", &no_jail), Err("fail2ban has no jail sshdd".into()));
        let out = tool("TCP port", "127.0.0.1:1");
        assert!(out[0].starts_with("127.0.0.1:1:"), "{out:?}");
    }
}
