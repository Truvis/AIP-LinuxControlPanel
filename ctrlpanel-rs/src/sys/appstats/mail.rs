// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Mail, DNS and fail2ban: Postfix, Exim, Dovecot, Unbound, BIND, fail2ban.
//!
//! | Source | Format | Reference |
//! |---|---|---|
//! | `postqueue -j` | one JSON object per message: queue_name, queue_id, arrival_time, message_size, sender, recipients[{address, delay_reason}] (Postfix 3.1+) | postqueue(1) |
//! | `postqueue -f` / `-i ID`, `postsuper -h`/`-H`/`-d ID` | flush, deliver one, hold, release, delete (root only) | postqueue(1), postsuper(1) |
//! | `exim -bp` (exim4 on Debian) | per message "age size id <sender>" and "*** frozen ***", then a line per recipient, D before delivered ones | exim(8): -bp; spec ch. 5 "Mail queue" |
//! | `exim -qf`, `-M ID`, `-Mf`/`-Mt ID`, `-Mrm ID` | retry all, deliver one, freeze/thaw, remove (root or an admin user) | exim(8) |
//! | `doveadm who -1` | one line per connection: username, service, pid, ip | doveadm-who(1) |
//! | `unbound-control stats_noreset` | name=value: total.num.queries, total.num.cachehits, total.num.cachemiss, total.requestlist.avg, time.up; num.answer.rcode.* with extended-statistics | unbound-control(8); daemon/remote.c |
//! | `rndc status` | "number of zones: N", "recursive clients: a/b/c", "tcp clients: a/b", "server is up and running" | rndc(8) |
//! | `fail2ban-client status [JAIL]` | "Jail list:", per jail "Currently failed/banned", "Total failed/banned", "Banned IP list" | fail2ban-client(1) |
//!
//! `unbound-control stats` would reset the counters for everyone: only stats_noreset is used.
//! Postfix's deferred queue: warn at 10, critical at 20 (Checkmk 2.3.0's postfix_mailq).

use std::collections::BTreeMap;

use super::{Check, Level, Sample, Session, row};
use crate::engine::{Plan, Step};
use crate::sys::apps::App;

// ------------------------------------------------------------------------------- Postfix

/// One queued message.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Queued {
    pub queue: String,
    pub id: String,
    pub arrival: f64,
    pub size: u64,
    pub sender: String,
    pub recipients: Vec<String>,
    pub reason: String,
}

pub fn parse_postqueue(t: &str) -> Vec<Queued> {
    t.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let rc = v.get("recipients").and_then(|r| r.as_array()).cloned().unwrap_or_default();
            Queued {
                queue: s("queue_name"),
                id: s("queue_id"),
                arrival: v.get("arrival_time").and_then(|x| x.as_f64()).unwrap_or(0.0),
                size: v.get("message_size").and_then(|x| x.as_u64()).unwrap_or(0),
                sender: s("sender"),
                recipients: rc.iter().filter_map(|r| r.get("address").and_then(|a| a.as_str()).map(str::to_string)).collect(),
                reason: rc.iter().find_map(|r| r.get("delay_reason").and_then(|a| a.as_str()).map(str::to_string)).unwrap_or_default(),
            }
        })
        .collect()
}

pub fn postfix(_s: &mut Session, x: &mut Sample) {
    let o = crate::util::run(&["postqueue", "-j"]);
    if o.code != 0 {
        return x.errors.push(format!("postqueue -j: {}", o.err.lines().next().unwrap_or("failed (Postfix 3.1 or later is needed)")));
    }
    let q = parse_postqueue(&o.out);
    let count = |n: &str| q.iter().filter(|m| m.queue == n).count() as f64;
    let (def, act, hold, inc) = (count("deferred"), count("active"), count("hold"), count("incoming"));
    for (k, v) in [("deferred", def), ("active", act), ("hold", hold), ("incoming", inc)] {
        x.gauge(&format!("queue_{k}"), v);
    }
    x.signal("queue", "Queue", def + act + inc, format!("{def:.0} deferred, {act:.0} active, {hold:.0} held"));
    x.checks.push(Check::new("deferred", def, format!("{def:.0} messages deferred"), "warn at 10 (clears at 5), critical at 20 (clears at 10): Checkmk's postfix_mailq", "Mail Postfix couldn't deliver yet and keeps retrying; the reason column says why (a relay refusing, DNS, a full mailbox). f retries everything now.").warn(10.0, 5.0).crit(20.0, 10.0));
    x.checks.push(Check::new("active", act, format!("{act:.0} messages in the active queue"), "warn at 200 (clears at 150), critical at 300: Checkmk's postfix_mailq", "Postfix is behind on delivery.").warn(200.0, 150.0).crit(300.0, 250.0));
    let now = x.at;
    let mut rows: Vec<super::Row> = q
        .iter()
        .map(|m| {
            let mut r = row(m.id.clone(), vec![m.id.clone(), m.queue.clone(), super::age(now - m.arrival), crate::util::fmt_bytes(m.size), m.sender.clone(), m.recipients.join(", "), m.reason.clone()]);
            r.level = if m.queue == "deferred" { Level::Note } else { Level::Ok };
            r
        })
        .collect();
    rows.sort_by(|a, b| a.cells[1].cmp(&b.cells[1]));
    x.list("queue", "The mail queue", &["ID", "QUEUE", "AGE", "SIZE", "FROM", "TO", "WHY DELAYED"], rows);
    x.sources.push("postqueue -j".into());
}

/// A queue id as Postfix makes them (short hex ids, or long ones with letters). "ALL" is
/// postsuper's word for every message, and "-" reads ids from stdin: neither is one message.
fn queue_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id != "ALL" && id.chars().all(|c| c.is_ascii_alphanumeric())
}

pub fn postfix_action(act: &str, key: &str) -> Result<Plan, String> {
    let id = key;
    let need = || if queue_id(id) { Ok(()) } else { Err(format!("{} isn't a queue id", crate::util::sanitize(id))) };
    let (title, step, note) = match act {
        "flush" => ("Try to deliver all queued mail now".to_string(), Step::run(&["postqueue", "-f"]), "every deferred message is retried now; doing it often slows delivery of the rest (postqueue(1))"),
        "deliver" => {
            need()?;
            (format!("Try to deliver message {id} now"), Step::run(&["postqueue", "-i", id]), "one message retried now")
        }
        "hold" => {
            need()?;
            (format!("Hold message {id}"), Step::run_undo(&["postsuper", "-h", id], &["postsuper", "-H", id]), "held mail isn't delivered, and doesn't expire, until it is released; a rollback releases it")
        }
        "release" => {
            need()?;
            (format!("Release held message {id}"), Step::run_undo(&["postsuper", "-H", id], &["postsuper", "-h", id]), "back to the deferred queue, retried with the rest")
        }
        "delete" => {
            need()?;
            (format!("Delete message {id} from the queue"), Step::run(&["postsuper", "-d", id]), "one-way: the message is gone, and its sender isn't told")
        }
        _ => return Err(format!("Postfix's queue can be flushed, or a message delivered, held, released or deleted, not {}", crate::util::sanitize(act))),
    };
    let mut p = Plan::new(title, "app:postfix").step(step);
    p.notes.push(note.into());
    Ok(p)
}

// ------------------------------------------------------------------------------- Exim

/// Debian's binary is exim4 (exim is a link to it, where present); RHEL's is exim.
fn exim_bin() -> &'static str {
    if crate::util::which("exim4") { "exim4" } else { "exim" }
}

/// One message in Exim's queue (`exim -bp`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EximMsg {
    pub id: String,
    /// Seconds in the queue (Exim rounds to minutes, hours or days).
    pub age: f64,
    pub size: String,
    pub sender: String,
    pub frozen: bool,
    /// Recipients still to deliver (those marked D are done).
    pub to: Vec<String>,
}

/// `exim -bp`: a line per message, "age size id <sender>" and " *** frozen ***", then one
/// indented line per recipient ("D" before those already delivered), then a blank line.
pub fn parse_exim_bp(t: &str) -> Vec<EximMsg> {
    let mut v: Vec<EximMsg> = Vec::new();
    for l in t.lines() {
        if l.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split_whitespace().collect();
        let age = f.first().and_then(|a| {
            // the last character, not the last byte: on a recipient's line this is an address,
            // which can end in any character
            let u = a.chars().next_back()?;
            let n: f64 = a.strip_suffix(u)?.parse().ok()?;
            Some(n * match u {
                'm' => 60.0,
                'h' => 3600.0,
                'd' => 86_400.0,
                _ => return None,
            })
        });
        // a message line: age, size, id, <sender>
        if let (Some(age), Some(sender)) = (age, f.get(3).filter(|s| s.starts_with('<'))) {
            v.push(EximMsg { id: f[2].to_string(), age, size: f[1].to_string(), sender: sender.trim_matches(['<', '>']).to_string(), frozen: l.contains("*** frozen ***"), to: Vec::new() });
        } else if let Some(m) = v.last_mut()
            && l.starts_with(char::is_whitespace)
            && f.first() != Some(&"D")
        {
            m.to.push(f.last().unwrap_or(&"").to_string());
        }
    }
    v
}

pub fn exim(x: &mut Sample) {
    let bin = exim_bin();
    let o = crate::util::run(&[bin, "-bp"]);
    if o.code != 0 {
        return x.errors.push(format!("{bin} -bp: {}", o.err.lines().next().unwrap_or("failed")));
    }
    let q = parse_exim_bp(&o.out);
    let frozen = q.iter().filter(|m| m.frozen).count() as f64;
    let n = q.len() as f64;
    let oldest = q.iter().map(|m| m.age).fold(0.0, f64::max);
    x.gauge("queue", n);
    x.gauge("frozen", frozen);
    x.signal("queue", "Queue", n, format!("{n:.0} messages, {frozen:.0} frozen"));
    x.signal("oldest", "Oldest", oldest, if q.is_empty() { "empty".into() } else { super::age(oldest) });
    x.checks.push(Check::new("queue", n, format!("{n:.0} messages queued"), "warn at 10 (clears at 5), critical at 20 (clears at 10): no monitoring tool ships an Exim default (Checkmk, Netdata and Zabbix have none), so these are Checkmk's postfix_mailq deferred-queue levels", "Mail Exim couldn't deliver yet and keeps retrying (a relay refusing, DNS, a full mailbox). f retries everything now; exim -Mvh ID shows a message's headers.").warn(10.0, 5.0).crit(20.0, 10.0));
    x.checks.push(Check::new("frozen", frozen, format!("{frozen:.0} frozen messages"), "any: Exim stops retrying a frozen message until it is thawed or removed", "Exim freezes mail it can't deliver and can't bounce (a bounce that bounced), or that would loop back to itself. H thaws one to retry it; X removes it.").warn(1.0, 1.0));
    let rows = q
        .iter()
        .map(|m| {
            let mut r = row(m.id.clone(), vec![m.id.clone(), if m.frozen { "frozen".into() } else { "waiting".into() }, super::age(m.age), m.size.clone(), if m.sender.is_empty() { "<> (a bounce)".into() } else { m.sender.clone() }, m.to.join(", ")]);
            r.level = if m.frozen { Level::Warn } else { Level::Ok };
            r
        })
        .collect();
    x.list("queue", "The mail queue", &["ID", "STATE", "AGE", "SIZE", "FROM", "TO"], rows);
    x.sources.push(format!("{bin} -bp"));
}

/// An Exim message id: 1xcZW2-0003eW-0C, or the longer form of Exim 4.97 and later. Letters,
/// digits and dashes only, so it can't be read as an option.
fn exim_id(id: &str) -> bool {
    (16..=32).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !id.starts_with('-')
}

pub fn exim_action(act: &str, key: &str) -> Result<Plan, String> {
    let bin = exim_bin();
    let id = key;
    let need = || if exim_id(id) { Ok(()) } else { Err(format!("{} isn't an Exim message id", crate::util::sanitize(id))) };
    let (title, step, note) = match act {
        "flush" => ("Try to deliver all queued mail now".to_string(), Step::run(&[bin, "-qf"]), "every waiting message is retried now (exim -qf); frozen ones stay frozen"),
        "deliver" => {
            need()?;
            (format!("Try to deliver message {id} now"), Step::run(&[bin, "-M", id]), "one message retried now; a frozen one is thawed first (exim -M)")
        }
        "freeze" => {
            need()?;
            (format!("Freeze message {id}"), Step::run_undo(&[bin, "-Mf", id], &[bin, "-Mt", id]), "Exim won't try a frozen message until it is thawed; a rollback thaws it")
        }
        "thaw" => {
            need()?;
            (format!("Thaw message {id}"), Step::run_undo(&[bin, "-Mt", id], &[bin, "-Mf", id]), "retried with the rest on the next queue run; a rollback freezes it again")
        }
        "delete" => {
            need()?;
            (format!("Remove message {id} from the queue"), Step::run(&[bin, "-Mrm", id]), "one-way: the message is gone, and its sender isn't told (exim -Mrm)")
        }
        _ => return Err(format!("Exim's queue can be flushed, or a message delivered, frozen, thawed or removed, not {}", crate::util::sanitize(act))),
    };
    let mut p = Plan::new(title, "app:exim").step(step);
    p.notes.push(note.into());
    Ok(p)
}

// ------------------------------------------------------------------------------- Dovecot

pub fn dovecot(x: &mut Sample) {
    let o = crate::util::run(&["doveadm", "who", "-1"]);
    if o.code != 0 {
        return x.errors.push(format!("doveadm who: {}", o.err.lines().next().unwrap_or("failed")));
    }
    let rows: Vec<super::Row> = o.out.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() >= 4).then(|| row(f[0], vec![f[0].to_string(), f[1].to_string(), f[2].to_string(), f[3].to_string()]))
    }).collect();
    let users: std::collections::BTreeSet<&str> = rows.iter().map(|r| r.cells[0].as_str()).collect();
    x.signal("users", "Logged in", users.len() as f64, format!("{} users, {} connections", users.len(), rows.len()));
    x.list("sessions", "Logged-in users", &["USER", "SERVICE", "PID", "FROM"], rows);
    x.sources.push("doveadm who".into());
}

pub fn dovecot_action(act: &str, key: &str) -> Result<Plan, String> {
    if act != "kick" {
        return Err(format!("Dovecot's users can be kicked, not {}", crate::util::sanitize(act)));
    }
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || "._@+-".contains(c)) {
        return Err(format!("{} isn't a user name", crate::util::sanitize(key)));
    }
    let mut p = Plan::new(format!("Disconnect {key}'s mail sessions"), "app:dovecot").step(Step::run(&["doveadm", "kick", key]));
    p.notes.push("the user's IMAP and POP3 connections close; their mail client reconnects by itself".into());
    Ok(p)
}

// ------------------------------------------------------------------------------- Unbound

/// name=value lines.
pub fn parse_eq(t: &str) -> BTreeMap<String, f64> {
    t.lines().filter_map(|l| l.split_once('=')).filter_map(|(k, v)| Some((k.trim().to_string(), v.trim().parse().ok()?))).collect()
}

pub fn unbound(s: &mut Session, x: &mut Sample) {
    let o = crate::util::run(&["unbound-control", "stats_noreset"]);
    if o.code != 0 {
        let why = o.err.lines().chain(o.out.lines()).next().unwrap_or("").to_string();
        x.errors.push(format!("unbound-control: {why}"));
        x.offer("control", "turn on Unbound's local control socket (no certificates; root only) for its query and cache counters", "restart");
        return;
    }
    let m = parse_eq(&o.out);
    let g = |k: &str| m.get(k).copied().unwrap_or(0.0);
    for k in ["total.num.queries", "total.num.cachehits", "total.num.cachemiss", "num.answer.rcode.SERVFAIL", "num.answer.rcode.NXDOMAIN"] {
        if m.contains_key(k) {
            x.counter(k, g(k));
        }
    }
    let r = s.rate("total.num.queries", g("total.num.queries"), x.at);
    x.signal("qps", "Queries", r.unwrap_or(0.0), super::per_s(r));
    if let (Some(h), Some(mi)) = (s.delta("total.num.cachehits", g("total.num.cachehits")), s.delta("total.num.cachemiss", g("total.num.cachemiss")))
        && h + mi > 0.0
    {
        x.signal("hit", "Cache hits", h * 100.0 / (h + mi), format!("{:.0}% of queries", h * 100.0 / (h + mi)));
    }
    x.signal("pending", "Waiting", g("total.requestlist.current.all"), format!("{:.0} queries being resolved", g("total.requestlist.current.all")));
    if m.contains_key("num.answer.rcode.SERVFAIL")
        && let (Some(sf), Some(q)) = (s.delta("num.answer.rcode.SERVFAIL", g("num.answer.rcode.SERVFAIL")), s.delta("total.num.queries", g("total.num.queries")))
        && q >= 50.0
    {
        x.signal("servfail", "SERVFAIL", sf * 100.0 / q, format!("{:.1}% of answers", sf * 100.0 / q));
    }
    let rows = ["total.num.queries", "total.num.cachehits", "total.num.cachemiss", "total.num.prefetch", "total.requestlist.avg", "total.requestlist.max", "total.requestlist.overwritten", "total.requestlist.exceeded", "total.recursion.time.avg", "total.recursion.time.median", "time.up"]
        .iter()
        .filter(|k| m.contains_key(**k))
        .map(|k| row(*k, vec![k.to_string(), super::short(g(k))]))
        .collect();
    x.list("counters", "Counters", &["NAME", "VALUE"], rows);
    x.sources.push("unbound-control stats_noreset (doesn't reset them)".into());
}

pub fn unbound_action(act: &str) -> Result<Plan, String> {
    let (title, argv, note): (&str, &[&str], &str) = match act {
        "flush-cache" => ("Empty Unbound's cache", &["unbound-control", "flush_zone", "."], "every cached answer is dropped; the next lookups go out again (slower for a moment)"),
        "reload" => ("Reload Unbound", &["unbound-control", "reload"], "rereads unbound.conf; the cache is emptied too"),
        _ => return Err(format!("Unbound's cache can be flushed or the server reloaded, not {}", crate::util::sanitize(act))),
    };
    let mut p = Plan::new(title, "app:unbound").step(Step::run(argv));
    p.notes.push(note.into());
    Ok(p)
}

/// Unbound's control socket: a local unix socket needs no certificates (unbound.conf(5),
/// control-interface). A conf.d file turns it on; Unbound restarts to open it.
pub fn unbound_control_plan(app: &App) -> Result<Plan, String> {
    let dir = ["/etc/unbound/unbound.conf.d", "/etc/unbound/conf.d"].iter().find(|d| std::path::Path::new(d).is_dir()).ok_or("no /etc/unbound/unbound.conf.d or conf.d directory to add the setting to")?;
    let path = format!("{dir}/ctrlpanel-control.conf");
    if std::path::Path::new(&path).exists() {
        return Err(format!("{path} is there already"));
    }
    let content = "# Added by ctrlpanel: Unbound's control socket for Apps › Activity's counters. A unix socket\n# needs no certificates (unbound.conf(5), control-interface); only root can use it.\nremote-control:\n    control-enable: yes\n    control-interface: /run/unbound.ctl\n";
    let mut p = crate::sys::apps::edit_plan(app, &path, content, false);
    p.title = "Turn on Unbound's local control socket".into();
    Ok(p)
}

// ------------------------------------------------------------------------------- BIND

/// rndc status: "key: value" lines.
pub fn parse_rndc(t: &str) -> BTreeMap<String, String> {
    t.lines().filter_map(|l| l.split_once(": ")).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect()
}

pub fn bind(x: &mut Sample) {
    let o = crate::util::run(&["rndc", "status"]);
    if o.code != 0 {
        let e = o.err.lines().chain(o.out.lines()).next().unwrap_or("failed").to_string();
        let hint = if e.contains("connection refused") { ": named has no control channel open; it needs to read /etc/rndc.key (root:named, mode 0640) or a controls { } statement" } else { "" };
        return x.errors.push(format!("rndc status: {e}{hint}"));
    }
    let m = parse_rndc(&o.out);
    let first = |k: &str| m.get(k).and_then(|v| v.split('/').next()).and_then(|v| v.trim().parse::<f64>().ok()).unwrap_or(0.0);
    x.signal("zones", "Zones", first("number of zones"), m.get("number of zones").cloned().unwrap_or_default());
    // "recursive clients: 0/900/1000": now, soft limit, hard limit
    let rc = m.get("recursive clients").cloned().unwrap_or_default();
    let parts: Vec<f64> = rc.split('/').filter_map(|v| v.trim().parse().ok()).collect();
    x.signal("recursive", "Recursive clients", first("recursive clients"), rc.clone());
    if let [now, _, hard] = parts[..]
        && hard > 0.0
    {
        let pct = now * 100.0 / hard;
        x.checks.push(Check::new("recursive", pct, format!("{now:.0} recursive clients: {pct:.0}% of recursive-clients ({hard:.0})"), "no common default: ctrlpanel warns at 80%", "At the limit BIND drops recursive queries.").warn(80.0, 70.0));
    }
    x.signal("tcp", "TCP clients", first("tcp clients"), m.get("tcp clients").cloned().unwrap_or_default());
    let up = o.out.contains("server is up and running");
    x.checks.push(Check::new("up", if up { 0.0 } else { 1.0 }, if up { "server is up and running".to_string() } else { "rndc doesn't report the server up and running".into() }, "rndc status", "named isn't answering as it should.").crit(1.0, 1.0));
    let rows = m.iter().map(|(k, v)| row(k.clone(), vec![k.clone(), v.clone()])).collect();
    x.list("status", "rndc status", &["WHAT", "VALUE"], rows);
    x.sources.push("rndc status".into());
}

pub fn bind_action(act: &str) -> Result<Plan, String> {
    let (title, argv, note): (&str, &[&str], &str) = match act {
        "flush-cache" => ("Empty BIND's cache", &["rndc", "flush"], "every cached answer is dropped; the next lookups go out again"),
        "reload" => ("Reload BIND's configuration and zones", &["rndc", "reload"], "rereads named.conf and the zone files that changed"),
        _ => return Err(format!("BIND's cache can be flushed or its configuration reloaded, not {}", crate::util::sanitize(act))),
    };
    let mut p = Plan::new(title, "app:named").step(Step::run(argv));
    p.notes.push(note.into());
    Ok(p)
}

// ------------------------------------------------------------------------------- fail2ban

/// The value after a "|- Key:\t" line.
fn f2b_field<'a>(t: &'a str, key: &str) -> Option<&'a str> {
    t.lines().find_map(|l| {
        let l = l.trim_start_matches(['|', '`', '-', ' ']);
        l.strip_prefix(key).and_then(|r| r.strip_prefix(':')).map(str::trim)
    })
}

pub fn fail2ban(x: &mut Sample) {
    let o = crate::util::run(&["fail2ban-client", "status"]);
    if o.code != 0 {
        return x.errors.push(format!("fail2ban-client status: {}", o.err.lines().next().unwrap_or("failed")));
    }
    let jails: Vec<String> = f2b_field(&o.out, "Jail list").unwrap_or("").split(',').map(|j| j.trim().to_string()).filter(|j| !j.is_empty()).collect();
    let (mut banned, mut failed) = (0.0, 0.0);
    let mut jrows = Vec::new();
    let mut brows = Vec::new();
    for j in &jails {
        let t = crate::util::run(&["fail2ban-client", "status", j]).out;
        let n = |k: &str| f2b_field(&t, k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        banned += n("Currently banned");
        failed += n("Currently failed");
        jrows.push(row(j.clone(), vec![j.clone(), format!("{:.0}", n("Currently failed")), format!("{:.0}", n("Total failed")), format!("{:.0}", n("Currently banned")), format!("{:.0}", n("Total banned"))]));
        for ip in f2b_field(&t, "Banned IP list").unwrap_or("").split_whitespace() {
            brows.push(row(format!("{j} {ip}"), vec![j.clone(), ip.to_string()]));
        }
    }
    x.signal("banned", "Banned now", banned, format!("{banned:.0} in {} jails", jails.len()));
    x.signal("failing", "Failing now", failed, format!("{failed:.0}"));
    x.list("jails", "Jails", &["JAIL", "FAILING NOW", "FAILED", "BANNED NOW", "BANNED"], jrows);
    x.list("bans", "Banned addresses", &["JAIL", "ADDRESS"], brows);
    x.sources.push("fail2ban-client status".into());
}

pub fn fail2ban_action(act: &str, key: &str) -> Result<Plan, String> {
    if act != "unban" {
        return Err(format!("fail2ban's bans can be lifted (unban), not {}", crate::util::sanitize(act)));
    }
    let (jail, ip) = key.split_once(' ').ok_or("choose a ban: JAIL ADDRESS")?;
    crate::sys::controls::unban_plan(jail, ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fx(n: &str) -> String {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/appstats").join(n)).unwrap()
    }

    /// Exim 4.96 on Debian 12 (the lab: mail to a smarthost on the local host is frozen as a
    /// loop), and the other forms -bp shows: a bounce, a delivered recipient, hours and days,
    /// 4.97's longer ids.
    #[test]
    fn exim_queue() {
        let q = parse_exim_bp(&fx("exim-bp.txt"));
        assert_eq!(q.len(), 38);
        assert!(q.iter().all(|m| m.frozen && m.sender.starts_with("root@") && m.to == ["someone@example.net"]));
        assert_eq!((q[0].id.as_str(), q[0].age, q[0].size.as_str()), ("1xcZW2-0003eW-0C", 720.0, "428"));
        let q = parse_exim_bp("25h  2.1K 1xcZW2-0003eW-0C <> *** frozen ***\n          a@b.example\n\n 3d   512 1xcZWM-000000003g9-2727 <x@y.example>\n        D c@d.example\n          e@f.example\n\n");
        assert_eq!((q[0].age, q[0].sender.as_str(), q[0].frozen, q[0].size.as_str()), (90_000.0, "", true, "2.1K"));
        assert_eq!((q[1].age, q[1].frozen, q[1].to.clone()), (259_200.0, false, vec!["e@f.example".to_string()]));
        // a recipient that ends in a letter of more than one byte (SMTPUTF8)
        assert_eq!(parse_exim_bp("12m   428 1xcZW2-0003eW-0C <root@host>\n          josé@exampleé\n")[0].to, ["josé@exampleé"]);
        assert!(exim_id(&q[1].id) && !exim_id("-Mrm") && !exim_id("1xcZW2 -0003eW-0C"));
        assert!(exim_action("delete", "-qff").is_err() && exim_action("freeze", "1xcZW2-0003eW-0C").is_ok());
        // freeze and thaw undo each other
        let p = exim_action("thaw", "1xcZW2-0003eW-0C").unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv[1] == "-Mt" && u[1] == "-Mf"));
    }

    #[test]
    fn real_outputs() {
        let q = parse_postqueue(&fx("postqueue.json"));
        assert!(!q.is_empty() && q.iter().all(|m| m.queue == "deferred" && m.reason.contains("Connection refused")));
        let u = parse_eq(&fx("unbound-stats.txt"));
        assert!(u.contains_key("total.num.queries") && u.contains_key("total.num.cachehits"));
        let r = parse_rndc(&fx("rndc-status.txt"));
        assert!(r.contains_key("number of zones") && r.contains_key("recursive clients"));
        let st = fx("f2b-status.txt");
        assert_eq!(f2b_field(&st, "Jail list"), Some("sshd"));
        let j = fx("f2b-sshd.txt");
        assert_eq!((f2b_field(&j, "Currently banned"), f2b_field(&j, "Banned IP list")), (Some("0"), Some("")));
    }

    #[test]
    fn actions() {
        assert_eq!(postfix_action("hold", "9DA5D62C52D").unwrap().steps, [Step::run_undo(&["postsuper", "-h", "9DA5D62C52D"], &["postsuper", "-H", "9DA5D62C52D"])]);
        // postsuper's ALL would act on every message: refused
        assert!(postfix_action("delete", "ALL").is_err() && postfix_action("hold", "ALL").is_err() && postfix_action("delete", "-").is_err());
        assert!(postfix_action("delete", "x;rm").is_err());
        assert!(dovecot_action("kick", "bob@example.com").is_ok() && dovecot_action("kick", "a b").is_err());
        assert!(unbound_action("flush-cache").is_ok() && bind_action("reload").is_ok() && bind_action("stop").is_err());
    }
}
