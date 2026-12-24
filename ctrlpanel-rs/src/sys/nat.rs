// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Port forwarding and masquerading (IPv4 NAT) through the firewall in charge.
//!
//! A port forward sends connections that arrive for a port to another port of this machine
//! (REDIRECT) or to another machine (DNAT); masquerading gives connections that leave through
//! an interface its address (for machines that route through this one). Each tool does it its
//! own way:
//!
//! | Tool | Forward | Masquerade | IP forwarding | Kept |
//! |---|---|---|---|---|
//! | firewalld | `--add-forward-port=port=P:proto=T[:toport=P][:toaddr=A]` in the default zone | `--add-masquerade` (the zone) | turned on by firewalld itself for toaddr and masquerade (firewall-cmd(1)) | `--permanent` as well as at runtime |
//! | ufw | rules in chains of our own, made by /etc/ufw/after.init | the same | net/ipv4/ip_forward=1 in /etc/ufw/sysctl.conf (ufw-framework(8)) | ufw-init runs after.init at every start |
//! | nftables (own ruleset) | a table of our own, `ip ctrlpanel_nat` | the same table | /etc/sysctl.d | an include file the main configuration loads |
//! | iptables | `nat` table rules tagged with a `ctrlpanel:` comment | the same | /etc/sysctl.d | saved with the rules |
//!
//! ufw: the `*nat` section ufw-framework(8) shows in before.rules is loaded again by each `ufw
//! reload`, so its rules pile up (1, 2, 3 copies after two reloads, and `ufw disable` leaves them;
//! seen with ufw 0.36.1), and a chain of our own declared there is flushed but the jump to it
//! still piles up. after.init (a stub ufw ships, run when executable: start after ufw loads its
//! rules, stop when it unloads them) can make the chains and jumps idempotently, so the panel
//! writes that, as long as the file is still the stub.
//!
//! A forward to another machine also needs the forwarded traffic let through: firewalld does it
//! itself; ufw gets a `ufw route allow` rule; iptables an accept in FORWARD when its policy is
//! DROP; for raw nftables, a forward chain that drops is the administrator's own, so the plan
//! says what to add.

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;
use crate::sys::firewall::{self, Manager};
use crate::sys::keep;
use crate::sys::manage::{Rule, ufw_rules};

/// A NAT entry ctrlpanel manages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Nat {
    /// Connections that arrive for `port` (on `iface`, or any interface) go to `to_port` of
    /// `to_addr` (empty: this machine).
    Forward { proto: String, port: u16, iface: String, to_addr: String, to_port: u16 },
    /// Connections that leave through `iface` take its address (firewalld: the zone's).
    Masquerade { iface: String },
}

impl Nat {
    /// As the panel shows it, and as its rules' comments say it (after `ctrlpanel: `).
    pub fn text(&self) -> String {
        match self {
            Nat::Forward { proto, port, iface, to_addr, to_port } => format!("forward {proto} {port}{} to {to_addr}:{to_port}", if iface.is_empty() { String::new() } else { format!(" in {iface}") }),
            Nat::Masquerade { iface } if iface.is_empty() => "masquerade".into(),
            Nat::Masquerade { iface } => format!("masquerade out {iface}"),
        }
    }

    /// The entry a rule's comment names (what [`Nat::text`] wrote).
    pub fn parse(s: &str) -> Option<Nat> {
        let w: Vec<&str> = s.split_whitespace().collect();
        match w[..] {
            ["masquerade"] => Some(Nat::Masquerade { iface: String::new() }),
            ["masquerade", "out", i] => Some(Nat::Masquerade { iface: i.into() }),
            ["forward", proto, port, "to", to] | ["forward", proto, port, "in", _, "to", to] => {
                let (addr, tp) = to.rsplit_once(':')?;
                Some(Nat::Forward { proto: proto.into(), port: port.parse().ok()?, iface: if w.len() == 7 { w[4].into() } else { String::new() }, to_addr: addr.into(), to_port: tp.parse().ok()? })
            }
            _ => None,
        }
    }

    /// A forward to another machine, or masquerading: needs IP forwarding.
    pub fn routes(&self) -> bool {
        match self {
            Nat::Forward { to_addr, .. } => !to_addr.is_empty(),
            Nat::Masquerade { .. } => true,
        }
    }

    /// The comment on its rules.
    fn tag(&self) -> String {
        format!("{}{}", firewall::TAG, self.text())
    }
}

/// What saves iptables rules for the next boot on this family, where nothing does.
pub fn saver_hint(family: Family) -> &'static str {
    match family {
        Family::Debian => "the iptables-persistent package does",
        Family::Rhel => "the iptables-services package does, with iptables.service enabled",
        Family::Arch => "iptables.service does once it is enabled: it loads /etc/iptables/iptables.rules",
        Family::Other => "iptables-save and a service that loads its output at boot do",
    }
}

/// An interface name the kernel takes (IFNAMSIZ: at most 15 bytes; no slash or space).
fn valid_iface(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
}

/// A forward as the form and the command line give it, checked: tcp or udp, a port, the
/// destination (`ADDR:PORT`, `:PORT` or `PORT` for this machine, `ADDR` for the same port
/// there), and the incoming interface (empty: any).
pub fn forward(proto: &str, port: &str, to: &str, iface: &str) -> Result<Nat, String> {
    let proto = proto.trim().to_ascii_lowercase();
    if !matches!(proto.as_str(), "tcp" | "udp") {
        return Err(format!("the protocol is tcp or udp, not {proto:?}"));
    }
    let num = |p: &str| p.trim().parse::<u16>().ok().filter(|n| *n > 0).ok_or_else(|| format!("{p:?} isn't a port (1 to 65535)"));
    let port = num(port)?;
    let to = to.trim();
    let (addr, tp) = match to.rsplit_once(':') {
        Some((a, p)) => (a.trim().to_string(), num(p)?),
        None if to.contains('.') => (to.to_string(), port),
        None => (String::new(), num(to)?),
    };
    if !addr.is_empty() {
        let ip: std::net::Ipv4Addr = addr.parse().map_err(|_| format!("{addr} isn't an IPv4 address (forwarding is IPv4 NAT)"))?;
        if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_loopback() {
            return Err(format!("{addr} can't be a forward's destination (for this machine, leave the address out)"));
        }
    }
    if addr.is_empty() && tp == port {
        return Err("a forward to this machine needs another port (to the same port, nothing changes)".into());
    }
    let iface = iface.trim();
    if !iface.is_empty() && !valid_iface(iface) {
        return Err(format!("{iface:?} isn't an interface name"));
    }
    Ok(Nat::Forward { proto, port, iface: iface.into(), to_addr: addr, to_port: tp })
}

/// Masquerading out of an interface, checked (empty for firewalld: the zone's).
pub fn masquerade(iface: &str) -> Result<Nat, String> {
    let iface = iface.trim();
    if !iface.is_empty() && !valid_iface(iface) {
        return Err(format!("{iface:?} isn't an interface name"));
    }
    Ok(Nat::Masquerade { iface: iface.into() })
}

/// NAT as it is.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// The firewall tool in charge (firewalld, ufw, nftables, iptables, none).
    pub tool: String,
    /// The entries ctrlpanel manages (for firewalld: all of the default zone's).
    pub entries: Vec<Nat>,
    /// Other NAT rules, left alone (Docker's, libvirt's, the administrator's own).
    pub others: Vec<String>,
    /// net.ipv4.ip_forward is 1.
    pub ip_forward: bool,
    /// firewalld's default zone.
    pub zone: String,
    /// Why NAT can't be managed here, if it can't.
    pub blocked: Option<String>,
    /// Things worth knowing.
    pub notes: Vec<String>,
}

/// The ufw hook the panel writes.
pub const UFW_AFTER_INIT: &str = "/etc/ufw/after.init";
/// The line that marks it as the panel's, whatever entries it has (none included).
const UFW_OWNED: &str = "# ctrlpanel-nat-script";
/// Each entry's line in it.
const UFW_MARK: &str = "# ctrlpanel-nat:";
/// A route rule of ufw's in it that was there before the panel's first forward to that destination:
/// the administrator's, so it stays when the last one goes.
const UFW_THEIRS: &str = "# ctrlpanel-nat-route-not-ours:";
/// ufw's kernel tunables, read at its start (ufw-framework(8)).
pub const UFW_SYSCTL: &str = "/etc/ufw/sysctl.conf";
/// The raw nftables include file with the panel's NAT table.
pub const NFT_NAT: &str = "/etc/nftables.d/ctrlpanel-nat.nft";
/// The sysctl file the panel turns IP forwarding on with.
pub const SYSCTL_FILE: &str = "/etc/sysctl.d/60-ctrlpanel-ip-forward.conf";

/// The `ctrlpanel: ...` comments in some text (iptables -S, an nft file), as entries.
fn tagged(text: &str) -> Vec<Nat> {
    let mut out: Vec<Nat> = Vec::new();
    for part in text.split(firewall::TAG).skip(1) {
        let t = part.split('"').next().unwrap_or("");
        if let Some(n) = Nat::parse(t)
            && !out.contains(&n)
        {
            out.push(n);
        }
    }
    out
}

/// Whether after.init is still ufw's stub: nothing but the case skeleton, comments and the
/// usage lines.
pub fn ufw_stub(text: &str) -> bool {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).all(|l| {
        matches!(l, "set -e" | "case \"$1\" in" | "start)" | "stop)" | "status)" | "flush-all)" | ";;" | "*)" | "esac") || l.starts_with("echo ")
    })
}

/// firewalld's `--list-forward-ports` (port=P:proto=T:toport=P:toaddr=A, space or line
/// separated) as entries.
pub fn firewalld_forwards(out: &str) -> Vec<Nat> {
    out.split_whitespace()
        .filter_map(|spec| {
            let get = |k: &str| spec.split(':').find_map(|kv| kv.strip_prefix(&format!("{k}="))).unwrap_or("").to_string();
            let port: u16 = get("port").parse().ok()?;
            let to_port = get("toport").parse().unwrap_or(port);
            Some(Nat::Forward { proto: get("proto"), port, iface: String::new(), to_addr: get("toaddr"), to_port })
        })
        .collect()
}

/// firewalld's spec for a forward.
fn firewalld_spec(n: &Nat) -> String {
    match n {
        Nat::Forward { proto, port, to_addr, to_port, .. } => format!("port={port}:proto={proto}:toport={to_port}{}", if to_addr.is_empty() { String::new() } else { format!(":toaddr={to_addr}") }),
        Nat::Masquerade { .. } => String::new(),
    }
}

/// NAT here, for the firewall in charge.
pub fn read(ctx: &Ctx, fw: &firewall::State) -> State {
    let mut st = State { tool: fw.manager.tool().into(), ip_forward: ctx.file("/proc/sys/net/ipv4/ip_forward").is_some_and(|v| v.trim() == "1"), ..Default::default() };
    let nat_rules = |ctx: &Ctx| ctx.cmd(&["iptables", "-t", "nat", "-S"]).out;
    let others = |text: &str| -> Vec<String> {
        text.lines().filter(|l| l.starts_with("-A ") && !l.contains(firewall::TAG) && ["DNAT", "REDIRECT", "MASQUERADE", "SNAT"].iter().any(|t| l.contains(&format!("-j {t}")))).map(crate::util::sanitize).collect()
    };
    match fw.manager {
        Manager::Firewalld => {
            st.zone = ctx.cmd(&["firewall-cmd", "--get-default-zone"]).out.trim().to_string();
            st.entries = firewalld_forwards(&ctx.cmd(&["firewall-cmd", "--list-forward-ports"]).out);
            if ctx.cmd(&["firewall-cmd", "--query-masquerade"]).out.trim() == "yes" {
                st.entries.push(Nat::Masquerade { iface: String::new() });
            }
            st.notes.push(format!("firewalld forwards and masquerades per zone: the default zone, {}", if st.zone.is_empty() { "?" } else { &st.zone }));
        }
        Manager::Ufw => {
            let init = ctx.file(UFW_AFTER_INIT).unwrap_or_default();
            if !init.lines().any(|l| l.trim() == UFW_OWNED) && !init.is_empty() && !ufw_stub(&init) {
                st.blocked = Some(format!("{UFW_AFTER_INIT} has commands of your own: the panel keeps its NAT rules there, so add yours by hand"));
            }
            st.entries = init.lines().filter_map(|l| l.strip_prefix(UFW_MARK)).filter_map(|l| Nat::parse(l.trim())).collect();
            st.others = others(&nat_rules(ctx));
        }
        Manager::Nftables => {
            st.entries = tagged(&ctx.file(NFT_NAT).unwrap_or_default());
        }
        Manager::Iptables => {
            let t = nat_rules(ctx);
            st.entries = tagged(&t);
            st.others = others(&t);
        }
        Manager::None => st.blocked = Some("no firewall is in charge: turn one on (Network › Firewall) for port forwards that last".into()),
    }
    st
}

/// iptables arguments for an entry: (nat rule, the FORWARD accept for a forward to another
/// machine), with `op` (-A / -D for nat, -I / -D for FORWARD).
fn ipt_args(n: &Nat, add: bool) -> (Vec<String>, Option<Vec<String>>) {
    let tag = n.tag();
    match n {
        Nat::Forward { proto, port, iface, to_addr, to_port } => {
            let mut v = owned(&["iptables", "-t", "nat", if add { "-A" } else { "-D" }, "PREROUTING"]);
            if !iface.is_empty() {
                v.extend(owned(&["-i", iface]));
            }
            v.extend(owned(&["-p", proto, "--dport", &port.to_string(), "-m", "comment", "--comment", &tag]));
            if to_addr.is_empty() {
                v.extend(owned(&["-j", "REDIRECT", "--to-ports", &to_port.to_string()]));
                (v, None)
            } else {
                v.extend(owned(&["-j", "DNAT", "--to-destination", &format!("{to_addr}:{to_port}")]));
                // the whole connection, both ways, by its conntrack tuple: the port it was
                // forwarded from and the machine it went to (a match on the destination alone
                // lets the requests through but drops the answers under policy DROP)
                let mut f = owned(&["iptables", if add { "-I" } else { "-D" }, "FORWARD"]);
                f.extend(owned(&["-p", proto, "-m", "conntrack", "--ctstate", "DNAT", "--ctproto", proto, "--ctorigdstport", &port.to_string(), "--ctreplsrc", to_addr, "--ctreplsrcport", &to_port.to_string(), "-m", "comment", "--comment", &tag, "-j", "ACCEPT"]));
                (v, Some(f))
            }
        }
        Nat::Masquerade { iface } => (owned(&["iptables", "-t", "nat", if add { "-A" } else { "-D" }, "POSTROUTING", "-o", iface, "-m", "comment", "--comment", &tag, "-j", "MASQUERADE"]), None),
    }
}

/// The command that puts a rule taken away back where it stood in its chain: `add` is the plain one
/// (at the end with -A, at the top with -I), `tag` the rule's comment, and `lines` the rules as
/// `iptables -S` lists them, which lose it here. Undos run last to first, so each finds the chain as
/// its own command left it. Behind a forward of the same port for every interface, one for eth0 alone
/// never gets a packet.
fn back_in_place(lines: &mut Vec<String>, add: &[String], tag: &str) -> Vec<String> {
    let Some(op) = add.iter().position(|a| a == "-A" || a == "-I") else { return add.to_vec() };
    let head = format!("-A {} ", add[op + 1]);
    let chain: Vec<usize> = (0..lines.len()).filter(|i| lines[*i].starts_with(&head)).collect();
    let Some(n) = chain.iter().position(|i| lines[*i].contains(&format!("\"{tag}\""))) else { return add.to_vec() };
    lines.remove(chain[n]);
    let same = if add[op] == "-A" { n + 1 == chain.len() } else { n == 0 };
    if same {
        return add.to_vec();
    }
    let mut at = add.to_vec();
    at[op] = "-I".into();
    at.insert(op + 2, (n + 1).to_string());
    firewall::placed(&at, add)
}

/// A shell-quoted iptables command line, for the after.init script.
fn sh_line(argv: &[String]) -> String {
    argv.iter().map(|a| keep::sq(a)).collect::<Vec<_>>().join(" ")
}

/// ufw's after.init with these entries: chains of our own in the nat table, made and jumped to
/// idempotently at `start`, taken away at `stop` and `flush-all`. `theirs`: the route rules they
/// use that aren't the panel's (see [`UFW_THEIRS`]).
pub fn ufw_after_init(entries: &[Nat], theirs: &[String]) -> String {
    let mut s = String::from("#!/bin/sh\n# after.init: written by ctrlpanel for its port forwards and masquerading (Network ›\n# Forwarding). ufw-init runs it when executable: start after ufw loads its rules, stop when it\n# unloads them (ufw-framework(8)). The ctrlpanel-nat lines say what the rules are.\n");
    s.push_str(UFW_OWNED);
    s.push('\n');
    for e in entries {
        s.push_str(&format!("{UFW_MARK} {}\n", e.text()));
    }
    for r in theirs {
        s.push_str(&format!("{UFW_THEIRS} {r}\n"));
    }
    s.push_str("set -e\nnat() { iptables -t nat \"$@\"; }\ncase \"$1\" in\nstart)\n");
    s.push_str("    for c in PREROUTING POSTROUTING; do\n        nat -N ctrlpanel-$c 2>/dev/null || true\n        nat -F ctrlpanel-$c\n        nat -C $c -j ctrlpanel-$c 2>/dev/null || nat -A $c -j ctrlpanel-$c\n    done\n");
    for e in entries {
        let (mut v, _) = ipt_args(e, true);
        // into our own chain instead of the built-in one
        if let Some(c) = v.iter_mut().find(|a| *a == "PREROUTING" || *a == "POSTROUTING") {
            *c = format!("ctrlpanel-{c}");
        }
        s.push_str(&format!("    {}\n", sh_line(&v)));
    }
    s.push_str("    ;;\nstop|flush-all)\n    for c in PREROUTING POSTROUTING; do\n        nat -D $c -j ctrlpanel-$c 2>/dev/null || true\n        nat -F ctrlpanel-$c 2>/dev/null || true\n        nat -X ctrlpanel-$c 2>/dev/null || true\n    done\n    ;;\nstatus)\n    ;;\n*)\n    echo \"'$1' not supported\"\n    echo \"Usage: after.init {start|stop|flush-all|status}\"\n    ;;\nesac\n");
    s
}

/// The raw nftables include file with these entries: our own table, made from scratch at each
/// load (create, delete, define: the same at boot after `flush ruleset` and when loaded alone).
pub fn nft_nat_text(entries: &[Nat]) -> String {
    let mut s = String::from("# ctrlpanel's port forwards and masquerading, loaded by the main nftables configuration.\n# Written by ctrlpanel (Network › Forwarding); check a hand edit with nft -c -f.\ntable ip ctrlpanel_nat\ndelete table ip ctrlpanel_nat\n");
    if entries.is_empty() {
        return s;
    }
    s.push_str("table ip ctrlpanel_nat {\n\tchain prerouting {\n\t\ttype nat hook prerouting priority -100; policy accept;\n");
    for e in entries {
        if let Nat::Forward { proto, port, iface, to_addr, to_port } = e {
            let i = if iface.is_empty() { String::new() } else { format!("iifname \"{iface}\" ") };
            let verdict = if to_addr.is_empty() { format!("redirect to :{to_port}") } else { format!("dnat to {to_addr}:{to_port}") };
            s.push_str(&format!("\t\t{i}{proto} dport {port} {verdict} comment \"{}\"\n", e.tag()));
        }
    }
    s.push_str("\t}\n\tchain postrouting {\n\t\ttype nat hook postrouting priority 100; policy accept;\n");
    for e in entries {
        if let Nat::Masquerade { iface } = e {
            s.push_str(&format!("\t\toifname \"{iface}\" masquerade comment \"{}\"\n", e.tag()));
        }
    }
    s.push_str("\t}\n}\n");
    s
}

/// The `ufw route allow` rule for a forward to another machine, as `ufw show added` prints it.
fn ufw_route(n: &Nat) -> Option<Rule> {
    let Nat::Forward { proto, iface, to_addr, to_port, .. } = n else { return None };
    if to_addr.is_empty() {
        return None;
    }
    let on = if iface.is_empty() { String::new() } else { format!(" in on {iface}") };
    ufw_rules(&format!("ufw route allow{on} to {to_addr} port {to_port} proto {proto}")).pop()
}

/// ufw's sysctl.conf with net/ipv4/ip_forward set (a commented line uncommented, or added).
pub fn ufw_sysctl(text: &str, on: bool) -> String {
    let want = format!("net/ipv4/ip_forward={}", u8::from(on));
    let mut found = false;
    let mut out: Vec<String> = text
        .lines()
        .map(|l| {
            let t = l.trim().trim_start_matches('#').trim();
            if !found && (t.starts_with("net/ipv4/ip_forward") || t.starts_with("net.ipv4.ip_forward")) {
                found = true;
                want.clone()
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        out.push(want);
    }
    out.join("\n") + "\n"
}

/// The plan that turns IPv4 forwarding on or off: firewalld turns it on itself; ufw reads it
/// from its sysctl.conf; elsewhere a file in /etc/sysctl.d. Live too, with `sysctl -w`.
pub fn ip_forward_plan(ctx: &Ctx, st: &State, on: bool) -> Result<Plan, String> {
    if st.ip_forward == on {
        return Err(format!("IPv4 forwarding is {} already", if on { "on" } else { "off" }));
    }
    let mut p = Plan::new(format!("Turn IPv4 forwarding {}", if on { "on" } else { "off" }), "network");
    ip_forward_steps(ctx, st, on, &mut p);
    if !on && st.entries.iter().any(Nat::routes) {
        p.notes.push("forwards to other machines and masquerading stop working without it".into());
    }
    Ok(p)
}

/// The steps that set IPv4 forwarding (see [`ip_forward_plan`]).
fn ip_forward_steps(ctx: &Ctx, st: &State, on: bool, p: &mut Plan) {
    if st.tool == "ufw" {
        p.steps.push(Step::Write { path: UFW_SYSCTL.into(), content: ufw_sysctl(&ctx.file(UFW_SYSCTL).unwrap_or_default(), on), mode: 0o644 });
    } else if on {
        p.steps.push(Step::Write { path: SYSCTL_FILE.into(), content: "# IPv4 forwarding, for port forwards and masquerading (ctrlpanel)\nnet.ipv4.ip_forward = 1\n".into(), mode: 0o644 });
    } else if ctx.exists(SYSCTL_FILE) {
        p.steps.push(Step::Remove { path: SYSCTL_FILE.into() });
    }
    // the engine's step: it leaves ICMP redirects and single interfaces as they are
    p.steps.push(Step::Sysctl { key: "net.ipv4.ip_forward".into(), value: u8::from(on).to_string() });
    if !on && st.tool != "ufw" {
        let others: Vec<String> = ctx.glob("/etc/sysctl.d/*.conf").into_iter().filter(|f| f != SYSCTL_FILE && ctx.file(f).is_some_and(|t| t.lines().any(|l| l.split('#').next().unwrap_or("").replace(' ', "") == "net.ipv4.ip_forward=1"))).collect();
        if !others.is_empty() {
            p.notes.push(format!("{} also turn it on at boot", others.join(", ")));
        }
    }
}

/// The keep timer's command that turns IPv4 forwarding off again, as the rollback of the engine's step
/// does: the kernel turns accepting ICMP redirects on with it (inet_forward_change in
/// net/ipv4/devinet.c), and takes the interfaces along that forward on their own.
fn forward_off(ctx: &Ctx) -> String {
    let dir = "/proc/sys/net/ipv4/conf";
    let mut s = format!("r=$(cat {dir}/all/accept_redirects); sysctl -w net.ipv4.ip_forward=0; echo \"$r\" > {dir}/all/accept_redirects");
    for i in ctx.list(dir).into_iter().filter(|i| i != "all" && ctx.file(&format!("{dir}/{i}/forwarding")).is_some_and(|v| v.trim() == "1")) {
        s.push_str(&format!("; echo 1 > {}", keep::sq(&format!("{dir}/{i}/forwarding"))));
    }
    s
}

/// The plan that sets ctrlpanel's NAT entries to `new` (an entry added, or taken away), through
/// the tool in charge, behind the keep timer (a forward of port 22 could cut the session off).
pub fn plan(ctx: &Ctx, fw: &firewall::State, st: &State, new: &[Nat], systemd: bool) -> Result<Plan, String> {
    if let Some(b) = &st.blocked {
        return Err(b.clone());
    }
    let added: Vec<&Nat> = new.iter().filter(|n| !st.entries.contains(n)).collect();
    let gone: Vec<&Nat> = st.entries.iter().filter(|n| !new.contains(n)).collect();
    if added.is_empty() && gone.is_empty() {
        return Err("nothing changes".into());
    }
    let what = |v: &[&Nat]| v.iter().map(|n| n.text()).collect::<Vec<_>>().join(", ");
    let title = match (added.is_empty(), gone.is_empty()) {
        (false, true) => format!("Add {} ({})", what(&added), st.tool),
        (true, false) => format!("Take away {} ({})", what(&gone), st.tool),
        _ => format!("Change {} to {} ({})", what(&gone), what(&added), st.tool),
    };
    let label = format!("the NAT change ({})", if added.is_empty() { what(&gone) } else { what(&added) });
    let mut p = Plan::new(title, "firewall");
    let forwarding = !st.ip_forward && added.iter().any(|n| n.routes());
    for n in &added {
        match (st.tool.as_str(), n) {
            ("firewalld", Nat::Forward { iface, .. }) if !iface.is_empty() => return Err(format!("firewalld forwards per zone (the default zone, {}): leave the interface out", st.zone)),
            ("firewalld", Nat::Masquerade { iface }) if !iface.is_empty() => return Err(format!("firewalld masquerades a zone (the default zone, {}), not an interface: leave it out", st.zone)),
            (t, Nat::Masquerade { iface }) if t != "firewalld" && iface.is_empty() => return Err("masquerading needs the interface the connections leave through (the one toward the Internet)".into()),
            _ => {}
        }
    }
    match st.tool.as_str() {
        "firewalld" => {
            let both = |flag: &str, n: &Nat| -> Vec<Vec<String>> {
                let arg = match n {
                    Nat::Forward { .. } => format!("{flag}-forward-port={}", firewalld_spec(n)),
                    Nat::Masquerade { .. } => format!("{flag}-masquerade"),
                };
                vec![vec!["firewall-cmd".into(), arg.clone()], vec!["firewall-cmd".into(), "--permanent".into(), arg]]
            };
            let mut revert = Vec::new();
            for n in &gone {
                for (g, b) in both("--remove", n).into_iter().zip(both("--add", n)) {
                    revert.push(keep::line(&b));
                    p.steps.push(Step::Run { argv: g, undo: Some(b) });
                }
            }
            for n in &added {
                for (g, b) in both("--add", n).into_iter().zip(both("--remove", n)) {
                    revert.push(keep::line(&b));
                    p.steps.push(Step::Run { argv: g, undo: Some(b) });
                }
            }
            keep::commands(&mut p, "nat", &revert, &label, systemd);
            if added.iter().any(|n| n.routes()) {
                p.notes.push("firewalld turns IPv4 forwarding on itself for a forward to another machine and for masquerading (firewall-cmd(1))".into());
            }
        }
        "iptables" => {
            let lines = |argv: &[&str]| ctx.cmd(argv).out.lines().map(|l| l.trim().to_string()).collect::<Vec<String>>();
            let mut forward = lines(&["iptables", "-S", "FORWARD"]);
            let mut nat = lines(&["iptables", "-t", "nat", "-S"]);
            let policy_drop = forward.iter().any(|l| l == "-P FORWARD DROP");
            // each command and its undo
            let mut cmds: Vec<(Vec<String>, Vec<String>)> = Vec::new();
            for n in &gone {
                let ((rule, fwd), (back, fwd_back)) = (ipt_args(n, false), ipt_args(n, true));
                cmds.push((rule, back_in_place(&mut nat, &back, &n.tag())));
                if let (Some(f), Some(fb)) = (fwd, fwd_back)
                    && forward.iter().any(|l| l.contains(&n.tag()))
                {
                    cmds.push((f, back_in_place(&mut forward, &fb, &n.tag())));
                }
            }
            for n in &added {
                let ((rule, fwd), (back, fwd_back)) = (ipt_args(n, true), ipt_args(n, false));
                cmds.push((rule, back));
                cmds.extend(fwd.zip(fwd_back).filter(|_| policy_drop));
            }
            // the timer undoes them last to first, as a rollback does
            let mut revert: Vec<String> = cmds.iter().rev().map(|(_, back)| keep::line(back)).collect();
            p.steps.extend(cmds.into_iter().map(|(go, back)| Step::Run { argv: go, undo: Some(back) }));
            if forwarding {
                ip_forward_steps(ctx, st, true, &mut p);
                revert.push(forward_off(ctx));
            }
            let mut all = ctx.cmd(&["iptables", "-S"]).out;
            all.push_str(&ctx.cmd(&["iptables", "-t", "nat", "-S"]).out);
            let foreign = firewall::foreign_chains(&all);
            match firewall::ipt_saver(ctx) {
                Some(saver) if foreign.is_empty() => {
                    p.steps.insert(0, Step::Run { argv: vec!["true".into()], undo: Some(saver.clone()) });
                    p.steps.push(Step::Run { argv: saver.clone(), undo: None });
                    revert.push(keep::line(&saver));
                    p.notes.push("saved, so it is loaded again at boot".into());
                }
                Some(_) => p.notes.push(format!("not saved for the next boot: saving would also make the rules of {} permanent", foreign.join(", "))),
                None => p.notes.push(format!("nothing saves iptables rules here ({}): it lasts until the next reboot", saver_hint(ctx.family))),
            }
            // the sysctl file, when forwarding is turned on with it
            let touched = firewall::touched(ctx, &p.steps);
            keep::files(&mut p, "nat", &touched, &revert, &label, systemd);
        }
        "ufw" => {
            let active = ctx.cmd(&["ufw", "status"]).out.contains("Status: active");
            // The routes through ufw: one for each destination, whatever the number of forwards to it.
            // Added for the new forwards, deleted when no forward needs it any more; one the
            // administrator added already is left alone, by a rollback too.
            let rules = |v: &[&Nat]| {
                let mut all: Vec<Rule> = Vec::new();
                for r in v.iter().filter_map(|n| ufw_route(n)) {
                    if !all.contains(&r) {
                        all.push(r);
                    }
                }
                all
            };
            let have = ufw_rules(&ctx.cmd(&["ufw", "show", "added"]).out);
            let now = ctx.file(UFW_AFTER_INIT).unwrap_or_default();
            let mut theirs: Vec<String> = now.lines().filter_map(|l| l.strip_prefix(UFW_THEIRS)).map(|r| r.trim().to_string()).collect();
            let (before, after) = (rules(&st.entries.iter().collect::<Vec<_>>()), rules(&new.iter().collect::<Vec<_>>()));
            let mut old = rules(&gone);
            old.retain(|r| !after.contains(r) && !theirs.contains(&r.text));
            theirs = after.iter().filter(|r| have.iter().any(|h| h.text == r.text) && (theirs.contains(&r.text) || !before.contains(r))).map(|r| r.text.clone()).collect();
            let init = ufw_after_init(new, &theirs);
            let routes = firewall::ufw_change(ctx, &have, &old, &rules(&added), false)?;
            let mut revert: Vec<String> = routes.cmds.iter().rev().map(|(_, back)| keep::line(back)).collect();
            p.steps.extend(routes.cmds.into_iter().map(|(go, back)| Step::Run { argv: go, undo: Some(back) }));
            p.notes.extend(routes.notes);
            p.steps.push(Step::Write { path: UFW_AFTER_INIT.into(), content: init, mode: 0o750 });
            // ufw ships the stub without the execute bit (ufw-init runs it only when executable),
            // and a rewrite keeps a file's mode
            p.steps.push(Step::Chmod { path: UFW_AFTER_INIT.into(), mode: 0o750 });
            // undone before the file goes back: the script takes its own chains away. ufw never
            // touches the nat table, and the stub it gets back isn't executable, so `ufw reload`
            // would leave the forward in place
            let stop = [UFW_AFTER_INIT, "stop"];
            p.steps.push(Step::Run { argv: owned(&["true"]), undo: Some([owned(&["sh"]), owned(&stop)].concat()) });
            if forwarding {
                ip_forward_steps(ctx, st, true, &mut p);
                revert.push(forward_off(ctx));
            }
            p.steps.push(Step::check(&["sh", "-n", UFW_AFTER_INIT]));
            if active {
                p.after.push(owned(&["ufw", "reload"]));
                revert.push("ufw reload".into());
            } else {
                p.notes.push("ufw is off: the rules load when it is turned on".into());
            }
            let touched = firewall::touched(ctx, &p.steps);
            keep::files_with(&mut p, "nat", &touched, &[format!("sh {}", stop.join(" "))], &revert, &label, systemd);
        }
        "nftables" => {
            let main = firewall::nft_main_conf(ctx.family);
            let conf = ctx.file(main).ok_or_else(|| format!("{main} doesn't exist: the ruleset was loaded some other way, so a NAT table of the panel's wouldn't last"))?;
            let text = nft_nat_text(new);
            p.steps.push(Step::Mkdir { path: "/etc/nftables.d".into(), mode: 0o755 });
            p.steps.push(Step::Write { path: NFT_NAT.into(), content: text, mode: 0o600 });
            let line = format!("include \"{NFT_NAT}\"");
            if !conf.lines().any(|l| l.trim() == line) {
                let mut c = conf.clone();
                if !c.ends_with('\n') {
                    c.push('\n');
                }
                c.push_str(&format!("\n# ctrlpanel's port forwards and masquerading (see {NFT_NAT})\n{line}\n"));
                p.steps.push(Step::Write { path: main.into(), content: c, mode: 0o644 });
            }
            p.steps.push(Step::check(&["nft", "-c", "-f", main]));
            // loads the table alone (the file makes it from scratch); after a rollback that
            // removed the file, the table goes
            let load = format!("if [ -e {f} ]; then nft -f {f}; else nft delete table ip ctrlpanel_nat 2>/dev/null || true; fi", f = keep::sq(NFT_NAT));
            p.after.push(vec!["sh".into(), "-c".into(), load.clone()]);
            let mut revert = vec![load];
            if forwarding {
                ip_forward_steps(ctx, st, true, &mut p);
                revert.push(forward_off(ctx));
            }
            // the main configuration too: an include line left for a file that is gone makes nft refuse
            // the whole ruleset at the next boot
            let touched = firewall::touched(ctx, &p.steps);
            keep::files(&mut p, "nat", &touched, &revert, &label, systemd);
            let drops = fw.ruleset.as_ref().is_some_and(|r| r.chains.iter().any(|c| c.hook.as_deref() == Some("forward") && c.policy.as_deref() == Some("drop") && c.owner() == firewall::Owner::Own));
            if drops && added.iter().any(|n| matches!(n, Nat::Forward { to_addr, .. } if !to_addr.is_empty())) {
                p.notes.push("your forward chain drops what nothing accepts: add `ct status dnat accept` to it, or the forwarded connections are dropped".into());
            }
        }
        t => return Err(format!("NAT through {t} isn't supported")),
    }
    if added.iter().any(|n| matches!(n, Nat::Forward { port: 22, .. })) {
        p.notes.push("port 22 is SSH: forwarding it elsewhere cuts off new SSH sessions to this machine".into());
    }
    if added.iter().any(|n| matches!(n, Nat::Forward { to_addr, .. } if to_addr.is_empty())) {
        p.notes.push("a forward to this machine applies to connections from other machines; this machine's own connections to the port aren't redirected".into());
    }
    if added.iter().any(|n| matches!(n, Nat::Forward { to_addr, .. } if !to_addr.is_empty())) && !st.entries.iter().chain(new.iter()).any(|n| matches!(n, Nat::Masquerade { .. })) {
        p.notes.push("the other machine answers through its own gateway: unless that is this machine, masquerade out of the interface toward it as well".into());
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What would save iptables rules is named as this distribution has it: Arch has neither of the two
    /// packages the note named.
    #[test]
    fn what_saves_iptables_rules() {
        assert!(saver_hint(Family::Debian).contains("iptables-persistent"));
        assert!(saver_hint(Family::Rhel).contains("iptables-services"));
        let arch = saver_hint(Family::Arch);
        assert!(arch.contains("iptables.service") && !arch.contains("iptables-persistent"), "{arch}");
    }
    use crate::distro::Family;
    use crate::fsys::Root;

    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn ctx(family: Family, files: &[(&str, &str)], cmds: &[(&str, i32, &str)]) -> Ctx {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-nat-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        Ctx::fake(root, family, cmds)
    }

    fn fwd(proto: &str, port: u16, iface: &str, to_addr: &str, to_port: u16) -> Nat {
        Nat::Forward { proto: proto.into(), port, iface: iface.into(), to_addr: to_addr.into(), to_port }
    }

    #[test]
    fn entries() {
        assert_eq!(forward("tcp", "8080", "10.0.0.5:80", "eth0").unwrap(), fwd("tcp", 8080, "eth0", "10.0.0.5", 80));
        assert_eq!(forward("TCP", "8080", ":8000", "").unwrap(), fwd("tcp", 8080, "", "", 8000));
        assert_eq!(forward("udp", "53", "8053", "").unwrap(), fwd("udp", 53, "", "", 8053));
        assert_eq!(forward("tcp", "443", "10.0.0.5", "").unwrap(), fwd("tcp", 443, "", "10.0.0.5", 443), "an address alone: the same port there");
        for (args, why) in [(("icmp", "1", ":2", ""), "tcp or udp"), (("tcp", "0", ":2", ""), "port"), (("tcp", "80", ":80", ""), "another port"), (("tcp", "80", "127.0.0.1:81", ""), "can't be"), (("tcp", "80", "2001:db8::1:80", ""), "IPv4"), (("tcp", "80", ":81", "eth 0"), "interface")] {
            let e = forward(args.0, args.1, args.2, args.3).unwrap_err();
            assert!(e.contains(why), "{args:?}: {e}");
        }
        for n in [fwd("tcp", 8080, "eth0", "10.0.0.5", 80), fwd("udp", 53, "", "", 8053), Nat::Masquerade { iface: "eth0".into() }, Nat::Masquerade { iface: String::new() }] {
            assert_eq!(Nat::parse(&n.text()), Some(n.clone()), "{}", n.text());
        }
        assert_eq!(fwd("tcp", 8080, "", "", 8000).text(), "forward tcp 8080 to :8000");
    }

    #[test]
    fn readers() {
        assert_eq!(firewalld_forwards("port=8080:proto=tcp:toport=8000:toaddr=\nport=8081:proto=tcp:toport=80:toaddr=172.17.0.99\n"), vec![fwd("tcp", 8080, "", "", 8000), fwd("tcp", 8081, "", "172.17.0.99", 80)]);
        let ipt = "-P PREROUTING ACCEPT\n-N DOCKER\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n-A PREROUTING -p tcp -m tcp --dport 8080 -m comment --comment \"ctrlpanel: forward tcp 8080 to :8000\" -j REDIRECT --to-ports 8000\n-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE\n-A POSTROUTING -o eth0 -m comment --comment \"ctrlpanel: masquerade out eth0\" -j MASQUERADE\n";
        assert_eq!(tagged(ipt), vec![fwd("tcp", 8080, "", "", 8000), Nat::Masquerade { iface: "eth0".into() }]);
        assert!(ufw_stub("#!/bin/sh\n# before.init: if executable...\nset -e\n\ncase \"$1\" in\nstart)\n    # typically required\n    ;;\nstop)\n    ;;\nstatus)\n    # optional\n    ;;\nflush-all)\n    ;;\n*)\n    echo \"'$1' not supported\"\n    echo \"Usage: after.init {start|stop|flush-all|status}\"\n    ;;\nesac\n"));
        assert!(!ufw_stub("#!/bin/sh\ncase \"$1\" in\nstart)\n    iptables -t nat -A POSTROUTING -j MASQUERADE\n    ;;\nesac\n"));
        assert_eq!(ufw_sysctl("# comment\n#net/ipv4/ip_forward=1\n#net/ipv6/conf/default/forwarding=1\n", true), "# comment\nnet/ipv4/ip_forward=1\n#net/ipv6/conf/default/forwarding=1\n");
        assert_eq!(ufw_sysctl("net/ipv4/tcp_syncookies=1\n", true), "net/ipv4/tcp_syncookies=1\nnet/ipv4/ip_forward=1\n");
    }

    #[test]
    fn generated_files() {
        let e = vec![fwd("tcp", 8080, "", "", 8000), fwd("tcp", 8081, "eth0", "10.0.0.5", 80), Nat::Masquerade { iface: "eth0".into() }];
        let init = ufw_after_init(&e, &[]);
        assert!(init.starts_with("#!/bin/sh\n") && init.contains("# ctrlpanel-nat: forward tcp 8081 in eth0 to 10.0.0.5:80\n"));
        assert!(init.contains("    'iptables' '-t' 'nat' '-A' 'ctrlpanel-PREROUTING' '-i' 'eth0' '-p' 'tcp' '--dport' '8081' '-m' 'comment' '--comment' 'ctrlpanel: forward tcp 8081 in eth0 to 10.0.0.5:80' '-j' 'DNAT' '--to-destination' '10.0.0.5:80'\n"), "{init}");
        assert!(init.contains("nat -C $c -j ctrlpanel-$c 2>/dev/null || nat -A $c -j ctrlpanel-$c"), "the jump only when missing");
        let ctx0 = ctx(Family::Debian, &[(UFW_AFTER_INIT, &init)], &[]);
        let st = read(&ctx0, &firewall::State { manager: Manager::Ufw, ..Default::default() });
        assert_eq!(st.entries, e, "read back from the marks");
        let none = ctx(Family::Debian, &[(UFW_AFTER_INIT, &ufw_after_init(&[], &[]))], &[]);
        let st0 = read(&none, &firewall::State { manager: Manager::Ufw, ..Default::default() });
        assert!(st0.entries.is_empty() && st0.blocked.is_none(), "with everything taken away it is still the panel's");
        let nft = nft_nat_text(&e);
        assert!(nft.contains("table ip ctrlpanel_nat\ndelete table ip ctrlpanel_nat\ntable ip ctrlpanel_nat {"));
        assert!(nft.contains("\t\ttcp dport 8080 redirect to :8000 comment \"ctrlpanel: forward tcp 8080 to :8000\"\n"));
        assert!(nft.contains("\t\tiifname \"eth0\" tcp dport 8081 dnat to 10.0.0.5:80 comment"));
        assert!(nft.contains("\t\toifname \"eth0\" masquerade comment \"ctrlpanel: masquerade out eth0\""));
        assert_eq!(tagged(&nft), e);
        assert_eq!(nft_nat_text(&[]), "# ctrlpanel's port forwards and masquerading, loaded by the main nftables configuration.\n# Written by ctrlpanel (Network › Forwarding); check a hand edit with nft -c -f.\ntable ip ctrlpanel_nat\ndelete table ip ctrlpanel_nat\n", "none: the table goes");
    }

    /// Each command of a plan that changes rules with `tool`, and its undo.
    fn cmds(p: &Plan, tool: &str) -> Vec<(String, String)> {
        p.steps.iter().filter_map(|s| if let Step::Run { argv, undo } = s { Some((argv.join(" "), undo.clone().unwrap_or_default().join(" "))) } else { None }).filter(|(a, _)| a.starts_with(tool)).collect()
    }

    /// The keep timer's script.
    fn timer(p: &Plan) -> String {
        p.steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last().cloned() } else { None }).unwrap_or_default()
    }

    /// ufw has one route rule for a destination, however many forwards go there: it goes with the last
    /// of them. (Taking away one of two left the other without it: its packets were dropped.) A route
    /// rule that was there before the panel's first forward to it stays for good.
    #[test]
    fn ufw_routes_that_are_still_needed_stay() {
        let fw = firewall::State { manager: Manager::Ufw, ..Default::default() };
        let (a, b, other) = (fwd("tcp", 8080, "", "10.0.0.5", 80), fwd("tcp", 8081, "", "10.0.0.5", 80), fwd("tcp", 8443, "", "10.0.0.5", 443));
        let route = "ufw route allow to 10.0.0.5 port 80 proto tcp";
        let on = |init: &str, added: &str| {
            let c = ctx(Family::Debian, &[(UFW_AFTER_INIT, init)], &[("ufw status", 0, "Status: active\n"), ("ufw show added", 0, added), ("systemd-run", 0, "")]);
            let st = State { ip_forward: true, ..read(&c, &fw) };
            (c, st)
        };
        let go = |init: &str, added: &str, new: &[Nat]| {
            let (c, st) = on(init, added);
            let p = plan(&c, &fw, &st, new, true).unwrap();
            let init = p.steps.iter().find_map(|s| if let Step::Write { path, content, .. } = s { (path == UFW_AFTER_INIT).then(|| content.clone()) } else { None }).unwrap();
            (cmds(&p, "ufw").into_iter().map(|c| c.0).collect::<Vec<_>>(), init)
        };
        // the panel's own rule: added once for the two, and deleted with the second
        let (run, init) = go("", "", &[a.clone(), b.clone()]);
        assert_eq!(run, [route]);
        let (run, init) = go(&init, route, std::slice::from_ref(&b));
        assert!(run.is_empty(), "{run:?}");
        let (run, _) = go(&init, route, &[]);
        assert_eq!(run, [route.replace("ufw route", "ufw route delete")]);
        // both at once: deleted once
        let (run, _) = go(&ufw_after_init(&[a.clone(), b.clone(), other.clone()], &[]), route, std::slice::from_ref(&other));
        assert_eq!(run, [route.replace("ufw route", "ufw route delete")]);
        // the administrator's: not added, and not deleted either, however the forwards come and go
        let (run, init) = go("", route, std::slice::from_ref(&a));
        assert!(run.is_empty(), "{run:?}");
        let (run, init) = go(&init, route, &[a.clone(), b.clone()]);
        assert!(run.is_empty(), "{run:?}");
        let (run, init) = go(&init, route, std::slice::from_ref(&b));
        assert!(run.is_empty(), "{run:?}");
        let (run, init) = go(&init, route, &[]);
        assert!(run.is_empty() && read(&on(&init, route).0, &fw).entries.is_empty(), "{run:?}");
        // forgotten once no forward goes there: a rule the panel adds later is the panel's
        let (_, init) = go(&init, "", std::slice::from_ref(&a));
        assert_eq!(go(&init, route, &[]).0, [route.replace("ufw route", "ufw route delete")]);
    }

    /// iptables: a forward that comes back goes to its place. (It went last, behind one for every
    /// interface, which then took its connections to another machine.)
    #[test]
    fn ipt_nat_rules_come_back_to_their_place() {
        let (eth0, every, last) = (fwd("tcp", 80, "eth0", "10.0.0.5", 80), fwd("tcp", 80, "", "10.0.0.6", 80), fwd("udp", 53, "", "", 8053));
        let line = |n: &Nat, chain: &str| format!("-A {chain} -m comment --comment \"{}\" -j X\n", n.tag());
        let nat = format!("-P PREROUTING ACCEPT\n-N DOCKER\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n{}{}{}-A POSTROUTING -o eth1 -j MASQUERADE\n", line(&eth0, "PREROUTING"), line(&every, "PREROUTING"), line(&last, "PREROUTING"));
        let forward = format!("-P FORWARD DROP\n{}{}", line(&every, "FORWARD"), line(&eth0, "FORWARD"));
        let c = ctx(Family::Debian, &[], &[("iptables -S FORWARD", 0, &forward), ("iptables -S", 0, &forward), ("iptables -t nat -S", 0, &nat), ("systemd-run", 0, "")]);
        let fw = firewall::State { manager: Manager::Iptables, ..Default::default() };
        let st = State { ip_forward: true, ..read(&c, &fw) };
        assert_eq!(st.entries, [eth0.clone(), every.clone(), last.clone()]);
        let p = plan(&c, &fw, &st, &[every.clone(), last.clone()], true).unwrap();
        let v = cmds(&p, "iptables");
        assert!(v[0].1.starts_with("sh -c iptables -t nat -I PREROUTING 2 -i eth0 ") && v[0].1.contains("|| iptables -t nat -A PREROUTING -i eth0 "), "{v:?}");
        assert!(v[1].1.starts_with("sh -c iptables -I FORWARD 2 -p tcp ") && v[1].1.contains("|| iptables -I FORWARD -p tcp "), "{v:?}");
        // both of them: each place is where the rule goes back once the ones after it are back
        let p = plan(&c, &fw, &st, std::slice::from_ref(&last), true).unwrap();
        let nat_undo: Vec<String> = cmds(&p, "iptables -t nat").into_iter().map(|c| c.1).collect();
        assert!(nat_undo.len() == 2 && nat_undo.iter().all(|u| u.contains("-I PREROUTING 2 ")), "{nat_undo:?}");
        let t = timer(&p);
        assert!(t.find("in eth0 to 10.0.0.5") > t.find("to 10.0.0.6"), "the timer undoes the last first: {t}");
        // the last of the chain is appended as before
        let p = plan(&c, &fw, &st, &[eth0, every], true).unwrap();
        assert!(cmds(&p, "iptables")[0].1.starts_with("iptables -t nat -A PREROUTING -p udp "), "{:?}", cmds(&p, "iptables"));
    }

    #[test]
    fn plans() {
        // firewalld: runtime and permanent, undone the other way; no interface
        let st = State { tool: "firewalld".into(), zone: "public".into(), ip_forward: false, ..Default::default() };
        let c = ctx(Family::Rhel, &[], &[("systemd-run", 0, "")]);
        let fw = firewall::State { manager: Manager::Firewalld, ..Default::default() };
        let p = plan(&c, &fw, &st, &[fwd("tcp", 8081, "", "10.0.0.5", 80)], true).unwrap();
        let runs: Vec<String> = p.steps.iter().filter_map(|s| if let Step::Run { argv, undo: Some(u) } = s { (argv[0] == "firewall-cmd").then(|| format!("{} | {}", argv.join(" "), u.join(" "))) } else { None }).collect();
        assert_eq!(runs, ["firewall-cmd --add-forward-port=port=8081:proto=tcp:toport=80:toaddr=10.0.0.5 | firewall-cmd --remove-forward-port=port=8081:proto=tcp:toport=80:toaddr=10.0.0.5", "firewall-cmd --permanent --add-forward-port=port=8081:proto=tcp:toport=80:toaddr=10.0.0.5 | firewall-cmd --permanent --remove-forward-port=port=8081:proto=tcp:toport=80:toaddr=10.0.0.5"]);
        assert!(p.keep.is_some() && p.notes.iter().any(|n| n.contains("turns IPv4 forwarding on itself")));
        assert!(plan(&c, &fw, &st, &[fwd("tcp", 8081, "eth0", "10.0.0.5", 80)], true).unwrap_err().contains("per zone"));
        let m = plan(&c, &fw, &st, &[Nat::Masquerade { iface: String::new() }], true).unwrap();
        assert!(m.steps.iter().any(|s| matches!(s, Step::Run { argv, .. } if argv.join(" ") == "firewall-cmd --permanent --add-masquerade")));
        // iptables: DNAT and its FORWARD accept (policy DROP), IP forwarding turned on, saved
        let ist = State { tool: "iptables".into(), ..Default::default() };
        let c = ctx(Family::Debian, &[], &[("iptables -S FORWARD", 0, "-P FORWARD DROP\n"), ("iptables -S", 0, "-P INPUT ACCEPT\n"), ("iptables -t nat -S", 0, "-P PREROUTING ACCEPT\n"), ("netfilter-persistent", 0, ""), ("systemd-run", 0, "")]);
        let fw = firewall::State { manager: Manager::Iptables, ..Default::default() };
        let p = plan(&c, &fw, &ist, &[fwd("tcp", 8081, "eth0", "10.0.0.5", 80)], true).unwrap();
        let cmds: Vec<String> = p.steps.iter().filter_map(|s| if let Step::Run { argv, .. } = s { Some(argv.join(" ")) } else { None }).collect();
        assert!(cmds.contains(&"iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 8081 -m comment --comment ctrlpanel: forward tcp 8081 in eth0 to 10.0.0.5:80 -j DNAT --to-destination 10.0.0.5:80".to_string()), "{cmds:?}");
        assert!(cmds.iter().any(|c| c.starts_with("iptables -I FORWARD -p tcp -m conntrack --ctstate DNAT --ctproto tcp --ctorigdstport 8081 --ctreplsrc 10.0.0.5 --ctreplsrcport 80 ")), "{cmds:?}");
        // the engine's own step, which puts back what the kernel changes along with it
        assert!(p.steps.iter().any(|s| matches!(s, Step::Sysctl { key, value } if key == "net.ipv4.ip_forward" && value == "1")) && cmds.last().unwrap() == "netfilter-persistent save");
        assert!(!cmds.iter().any(|c| c.starts_with("sysctl")), "{cmds:?}");
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, .. } if path == SYSCTL_FILE)));
        assert!(p.notes.iter().any(|n| n.contains("masquerade")), "a DNAT without masquerading: the return path is said");
        // ufw: after.init written executable, the route rule, sysctl.conf; a stub of the admin's refused
        let ust = State { tool: "ufw".into(), ..Default::default() };
        let c = ctx(Family::Debian, &[(UFW_SYSCTL, "#net/ipv4/ip_forward=1\n")], &[("ufw status", 0, "Status: active\n"), ("systemd-run", 0, "")]);
        let fw = firewall::State { manager: Manager::Ufw, ..Default::default() };
        let p = plan(&c, &fw, &ust, &[fwd("tcp", 8081, "", "10.0.0.5", 80), Nat::Masquerade { iface: "eth0".into() }], true).unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, mode: 0o750, content } if path == UFW_AFTER_INIT && content.contains("MASQUERADE"))));
        assert!(p.steps.iter().any(|s| matches!(s, Step::Chmod { path, mode: 0o750 } if path == UFW_AFTER_INIT)), "the stub isn't executable, and a rewrite keeps the mode");
        assert!(p.steps.iter().any(|s| matches!(s, Step::Run { argv, undo: Some(u) } if argv.join(" ") == "ufw route allow to 10.0.0.5 port 80 proto tcp" && u.join(" ") == "ufw route delete allow to 10.0.0.5 port 80 proto tcp")));
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == UFW_SYSCTL && content == "net/ipv4/ip_forward=1\n")));
        assert_eq!(p.after, [owned(&["ufw", "reload"])]);
        // the first forward: the stub that comes back isn't executable, so the script takes its own
        // chains away before it goes (undone before the chmod and the write), and the timer does so too
        let undo_at = |f: &dyn Fn(&Step) -> bool| p.steps.iter().position(f).unwrap();
        let stop = undo_at(&|s| matches!(s, Step::Run { undo: Some(u), .. } if u.join(" ") == "sh /etc/ufw/after.init stop"));
        assert!(stop > undo_at(&|s| matches!(s, Step::Chmod { .. })));
        let timer = |p: &Plan| p.steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last().cloned() } else { None }).unwrap();
        let t = timer(&p);
        assert!(t.find("sh /etc/ufw/after.init stop") < t.find("rm -f -- '/etc/ufw/after.init'") && t.contains("rm -f -- '/etc/ufw/after.init'"), "{t}");
        assert!(t.contains("sysctl -w net.ipv4.ip_forward=0") && t.contains("/etc/ufw/sysctl.conf"), "{t}");
        // the kernel turns ICMP redirects on with it: the timer puts them back as they are
        let (was, off, back) = (t.find("r=$(cat /proc/sys/net/ipv4/conf/all/accept_redirects)"), t.find("sysctl -w net.ipv4.ip_forward=0"), t.find("echo \"$r\" > /proc/sys/net/ipv4/conf/all/accept_redirects"));
        assert!(was.is_some() && was < off && off < back, "{t}");
        // a route rule the administrator has already isn't added, so a rollback leaves it
        let c2 = ctx(Family::Debian, &[(UFW_SYSCTL, "")], &[("ufw status", 0, "Status: active\n"), ("ufw show added", 0, "ufw route allow to 10.0.0.5 port 80 proto tcp\n"), ("systemd-run", 0, "")]);
        let p2 = plan(&c2, &fw, &ust, &[fwd("tcp", 8081, "", "10.0.0.5", 80)], true).unwrap();
        assert!(!p2.steps.iter().any(|s| matches!(s, Step::Run { argv, .. } if argv[0] == "ufw")), "{:?}", p2.steps);
        assert!(plan(&c, &fw, &ust, &[Nat::Masquerade { iface: String::new() }], true).unwrap_err().contains("interface"));
        let mine = ctx(Family::Debian, &[(UFW_AFTER_INIT, "#!/bin/sh\niptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE\n")], &[]);
        let st2 = read(&mine, &fw);
        assert!(st2.blocked.as_ref().unwrap().contains("commands of your own"));
        // nftables: the include file, the include line once, the check, the live load
        let nst = State { tool: "nftables".into(), ip_forward: true, ..Default::default() };
        let c = ctx(Family::Debian, &[("/etc/nftables.conf", "flush ruleset\ntable inet filter {\n}\n")], &[("systemd-run", 0, "")]);
        let fw = firewall::State { manager: Manager::Nftables, ..Default::default() };
        let p = plan(&c, &fw, &nst, &[fwd("tcp", 8080, "", "", 8000)], true).unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == "/etc/nftables.conf" && content.ends_with("include \"/etc/nftables.d/ctrlpanel-nat.nft\"\n"))));
        assert!(p.steps.iter().any(|s| matches!(s, Step::Check { argv } if argv.join(" ") == "nft -c -f /etc/nftables.conf")));
        assert!(p.after[0][2].starts_with("if [ -e '/etc/nftables.d/ctrlpanel-nat.nft' ]; then nft -f"));
        assert!(!p.steps.iter().any(|s| matches!(s, Step::Sysctl { .. }) || matches!(s, Step::Run { argv, .. } if argv[0] == "sysctl")), "forwarding on already; a local redirect doesn't need it");
        // the timer puts back every file the change writes: an include line left for a file that is
        // gone, and nft loads nothing at the next boot
        let p = plan(&c, &fw, &State { ip_forward: false, ..nst.clone() }, &[fwd("tcp", 8080, "", "10.0.0.5", 80)], true).unwrap();
        let t = timer(&p);
        for f in ["/etc/nftables.conf", NFT_NAT, SYSCTL_FILE] {
            assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, .. } if path == f)) && t.contains(&format!("sha256sum < '{f}'")), "{f}: {t}");
        }
        // nothing in charge
        let none = read(&c, &firewall::State::default());
        assert!(plan(&c, &firewall::State::default(), &none, &[fwd("tcp", 8080, "", "", 8000)], true).unwrap_err().contains("no firewall"));
        // IP forwarding alone
        let p = ip_forward_plan(&c, &State { tool: "nftables".into(), ip_forward: false, ..Default::default() }, true).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { path, content, .. } if path == SYSCTL_FILE && content.contains("net.ipv4.ip_forward = 1")));
    }
}
