// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! `ctrlpanel net capture`: packets live or from a capture file, a line each or as JSON, then what they
//! add up to (see sys::netcap: the packets themselves are read by a process without rights).

use std::collections::VecDeque;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::sys::capwire::{Row, Rows};
use crate::sys::{geo, netcap as nc};
use crate::util;
use crate::{Opts, CAPTURE_STOP, capture_sigint, dry, paint};

/// Packets in `--json` at most; the summary covers them all.
const JSON_PACKETS: usize = 100_000;
/// A line waits so long at most for the name of its program (it is in the kernel's next list of sockets, a
/// second later), and so many lines at most: under a flood they don't.
const NAME_WAIT: Duration = Duration::from_millis(1_300);
const LINES_WAIT: usize = 2_000;

/// ctrlpanel net capture [IFACE|any] [seconds N] [count N] [snap N] [size MB] [write FILE]
/// [promisc] [quiet] [whole] [filter WORDS...] | net capture read FILE [count N] [quiet] [whole] [filter WORDS...]
pub fn capture_cmd(rest: &[String], o: &Opts) -> ExitCode {
    let fail = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let usage = "usage: ctrlpanel net capture [IFACE|any] [seconds N] [count N] [snap BYTES] [size MB] [write FILE] [promisc] [quiet] [whole] [filter WORDS...]\n       ctrlpanel net capture read FILE [count N] [quiet] [whole] [filter WORDS...]\n       whole: request lines with what follows their `?`, which can be a secret";
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let ifs = crate::sys::pktsock::links().unwrap_or_default();
    let mut s = nc::Setup::default();
    let (mut read, mut quiet, mut seconds_given, mut count_given) = (None::<String>, false, false, false);
    let mut i = 0;
    while i < words.len() {
        let w = words[i];
        let num = |i: usize, lo: u64, hi: u64| -> Result<u64, String> {
            let v = words.get(i + 1).ok_or_else(|| format!("{w} needs a number"))?;
            v.parse::<u64>().ok().filter(|n| (lo..=hi).contains(n)).ok_or_else(|| format!("{w} {}: a number from {lo} to {hi}", util::sanitize(v)))
        };
        let r = match w {
            "read" if i == 0 => match words.get(1).filter(|f| !f.is_empty()) {
                Some(f) => {
                    read = Some(f.to_string());
                    i += 2;
                    continue;
                }
                None => Err("read needs a file".to_string()),
            },
            "seconds" => num(i, 0, 86_400).map(|n| {
                s.seconds = n;
                seconds_given = true;
            }),
            "count" => num(i, 1, 10_000_000).map(|n| {
                s.count = n;
                count_given = true;
            }),
            "snap" => num(i, 64, nc::SNAP_MAX as u64).map(|n| s.snap = n as usize),
            "size" => num(i, 1, 10_240).map(|n| s.size = n << 20),
            "write" => match words.get(i + 1).filter(|f| !f.is_empty()) {
                Some(f) => {
                    s.write = Some(std::path::PathBuf::from(f));
                    Ok(())
                }
                None => Err("write needs a file".to_string()),
            },
            "promisc" | "quiet" | "whole" => {
                match w {
                    "promisc" => s.promisc = true,
                    "quiet" => quiet = true,
                    _ => s.whole = true,
                }
                i += 1;
                continue;
            }
            "filter" => {
                s.filter = words[i + 1..].join(" ");
                if let Err(e) = nc::parse_filter(&s.filter) {
                    return fail(format!("filter: {e}"));
                }
                break;
            }
            "any" if i == 0 => {
                i += 1;
                continue;
            }
            name if i == 0 && ifs.iter().any(|l| l.name == name) => {
                s.iface = Some(name.to_string());
                i += 1;
                continue;
            }
            other => Err(format!("{}: {}", util::sanitize(other), if i == 0 { "not an interface here, nor a word this takes" } else { "not a word this takes" })),
        };
        if let Err(e) = r {
            return fail(format!("{e}\n{usage}"));
        }
        i += 2;
    }
    if read.is_some() && (s.write.is_some() || s.promisc || s.iface.is_some() || seconds_given) {
        return fail("read takes count, quiet, whole and filter only".into());
    }
    if count_given && !seconds_given {
        s.seconds = 0;
    }
    if read.is_none() && !util::is_root() {
        return fail("capturing packets needs root (CAP_NET_RAW); `ctrlpanel net capture read FILE` reads a capture file as anyone".into());
    }
    if let (Some(f), true) = (&s.write, o.dry) {
        return dry(&format!("capture on {} and write the packets to {}", s.iface.as_deref().unwrap_or("every interface"), util::sanitize(&f.display().to_string())));
    }
    // SAFETY: setting a signal disposition to a handler that only stores to an atomic.
    unsafe { libc::signal(libc::SIGINT, capture_sigint as *const () as libc::sighandler_t) };
    s.rows = if o.json { Rows::First(JSON_PACKETS as u64) } else if quiet { Rows::None } else { Rows::All };
    let started = match &read {
        Some(f) => nc::Capture::file(std::path::Path::new(f), &s),
        None => nc::Capture::live(&s),
    };
    let mut cap = match started {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    if read.is_none() && !o.json && !quiet {
        eprintln!(
            "capturing on {}{}{} (Ctrl-C stops), {}",
            s.iface.as_deref().unwrap_or("every interface"),
            if s.seconds > 0 { format!(" for {} s", s.seconds) } else { String::new() },
            if s.count > 0 { format!(", {} packets at most", s.count) } else { String::new() },
            cap.rights()
        );
    }
    let mut st = nc::Stats::default();
    let mut packets: Vec<Box<Row>> = Vec::new();
    // lines that wait for the name of their program, in order
    let mut lines: VecDeque<(Instant, Box<Row>)> = VecDeque::new();
    let mut named = Instant::now();
    let end = loop {
        if CAPTURE_STOP.load(Ordering::Relaxed) {
            cap.stop();
        }
        match cap.next(Duration::from_millis(100)) {
            Ok(Some(nc::Got::Row(r))) if o.json => {
                // asked for now, while whoever sent it is there
                cap.program(&r);
                packets.push(r);
            }
            Ok(Some(nc::Got::Row(r))) => lines.push_back((Instant::now(), r)),
            Ok(Some(nc::Got::Sum(x))) => st.add(x),
            Ok(Some(nc::Got::End(e))) => {
                st.over(&e);
                break e;
            }
            Ok(Some(nc::Got::Shown(_)) | None) => {}
            // it has said End before, and nothing was kept
            Err(e) => return fail(e),
        }
        while let Some((since, r)) = lines.front() {
            let (program, more) = cap.program(r);
            if more && since.elapsed() < NAME_WAIT && lines.len() < LINES_WAIT {
                break;
            }
            println!("{}", line(r, &cap.iface(r.ifindex), &program));
            lines.pop_front();
        }
        // while they are there: a program that ends takes its name with it
        if named.elapsed() >= Duration::from_secs(1) {
            named = Instant::now();
            cap.name_programs(&mut st, Duration::from_millis(50));
        }
    };
    for (_, r) in lines {
        println!("{}", line(&r, &cap.iface(r.ifindex), &cap.program(&r).0));
    }
    cap.name_programs(&mut st, Duration::from_secs(1));
    if end.failed && end.passed == 0 {
        return fail(end.why);
    }
    let code = if end.failed { ExitCode::from(1) } else { ExitCode::SUCCESS };
    if o.json {
        let mut flows: Vec<&nc::Flow> = st.flows.values().collect();
        flows.sort_by_key(|f| std::cmp::Reverse(f.bytes_ab + f.bytes_ba));
        let mut names: Vec<&nc::Name> = st.names.values().collect();
        names.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
        let mut hosts: Vec<(&String, &nc::Host)> = st.hosts.iter().collect();
        hosts.sort_by_key(|h| std::cmp::Reverse(h.1.sent + h.1.received));
        let packets: Vec<serde_json::Value> = packets
            .iter()
            .map(|r| {
                let mut p = serde_json::json!({"t": r.sec as f64 + f64::from(r.nsec) / 1e9, "iface": cap.iface(r.ifindex), "dir": nc::dir(r.pkttype), "proto": r.proto, "src": r.src, "dst": r.dst, "len": r.len, "info": r.info, "names": r.names, "program": cap.program(r).0});
                if let Some(v) = r.vlan {
                    p["vlan"] = v.into();
                }
                p
            })
            .collect();
        let out = serde_json::json!({
            "packets": packets,
            "summary": {"read": end.read, "passed": end.passed, "dropped": end.dropped, "bytes": st.bytes, "seconds": end.secs, "why": end.why, "note": (!end.notes.is_empty()).then(|| end.notes.join("; ")), "file": end.file,
                "protocols": st.protos, "conversations": flows.iter().take(200).collect::<Vec<_>>(), "names": names.iter().take(500).collect::<Vec<_>>(),
                "hosts": hosts.iter().take(200).map(|(k, h)| serde_json::json!({"host": k, "sent": h.sent, "received": h.received, "packets": h.packets})).collect::<Vec<_>>(), "untracked": st.untracked}
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        print_capture_summary(&st, &end);
    }
    if end.failed {
        eprintln!("{}", end.why);
    }
    code
}

/// A packet's line.
fn line(r: &Row, iface: &str, program: &str) -> String {
    let arrow = if r.dst.is_empty() { String::new() } else { format!(" → {}", r.dst) };
    let program = if program.is_empty() { String::new() } else { format!("  [{program}]") };
    format!("{} {iface:<8} {:<5} {:<6} {}{arrow}  {}{program}", nc::clock(r.sec, r.nsec), nc::dir(r.pkttype), r.proto, r.src, r.info)
}

/// What a capture saw, after its packets.
fn print_capture_summary(st: &nc::Stats, end: &nc::Ended) {
    println!();
    println!(
        "{} {} packet(s), {} in {:.1} s ({}){}{}",
        paint("Captured", "1"),
        end.passed,
        util::fmt_bytes(st.bytes),
        end.secs,
        end.why,
        if end.read != end.passed { format!("; {} read in all, the rest left out by the filter", end.read) } else { String::new() },
        if end.dropped > 0 { paint(&format!("; the kernel dropped {} (its buffer was full)", end.dropped), "33") } else { String::new() }
    );
    for n in &end.notes {
        println!("{}", paint(&format!("note: {n}"), "33"));
    }
    if end.passed == 0 {
        return;
    }
    let mut protos: Vec<(&String, &(u64, u64))> = st.protos.iter().collect();
    protos.sort_by_key(|p| std::cmp::Reverse(p.1.1));
    println!("Protocols: {}", protos.iter().take(12).map(|(k, (n, b))| format!("{k} {n} ({})", util::fmt_bytes(*b))).collect::<Vec<_>>().join(", "));
    let mut flows: Vec<&nc::Flow> = st.flows.values().collect();
    flows.sort_by_key(|f| std::cmp::Reverse(f.bytes_ab + f.bytes_ba));
    if !flows.is_empty() {
        println!("{}", paint("Conversations, by bytes", "1"));
        for f in flows.iter().take(15) {
            // where the far end is: the endpoint that isn't private or local
            let far = [&f.b, &f.a].into_iter().map(|e| geo::label_of(e)).find(|l| !l.is_empty() && !geo::is_local_label(l)).unwrap_or_default();
            println!("  {:<10} {:<40} ↔ {:<40} {:>6} pkts {:>10}  {}{}{}", f.proto, f.a, f.b, f.packets_ab + f.packets_ba, util::fmt_bytes(f.bytes_ab + f.bytes_ba), f.name, if f.program.is_empty() { String::new() } else { format!("  [{}]", f.program) }, if far.is_empty() { String::new() } else { format!("  {{{far}}}") });
        }
        if flows.len() > 15 {
            println!("  and {} more", flows.len() - 15);
        }
    }
    let mut names: Vec<&nc::Name> = st.names.values().collect();
    names.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
    if !names.is_empty() {
        println!("{}", paint("Names", "1"));
        for n in names.iter().take(25) {
            println!("  {:<5} {:<50} ×{:<5} {}{}", n.kind, n.name, n.count, if n.client.is_empty() { String::new() } else { format!("from {}", n.client) }, if n.program.is_empty() { String::new() } else { format!(" [{}]", n.program) });
        }
        if names.len() > 25 {
            println!("  and {} more", names.len() - 25);
        }
    }
    let mut hosts: Vec<(&String, &nc::Host)> = st.hosts.iter().collect();
    hosts.sort_by_key(|h| std::cmp::Reverse(h.1.sent + h.1.received));
    if !hosts.is_empty() {
        println!("{}", paint("Hosts, by bytes", "1"));
        for (k, h) in hosts.iter().take(10) {
            println!("  {:<40} sent {:>10}  received {:>10}  {:>6} packet(s)  {}", k, util::fmt_bytes(h.sent), util::fmt_bytes(h.received), h.packets, geo::label_of(k));
        }
    }
    if st.untracked > 0 {
        println!("{}", paint(&format!("note: {} conversation(s), host(s) or name(s) past the limits weren't kept", st.untracked), "33"));
    }
    if let Some((path, n, full)) = &end.file {
        println!("Saved {n} packet(s) to {path} (pcap, link type LINUX_SLL2: Wireshark and tcpdump -r read it){}", if *full { paint("; it reached its size limit, the rest wasn't written", "33") } else { String::new() });
    }
}
