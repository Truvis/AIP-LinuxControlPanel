// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network: interfaces (and who configures them, with changes through that tool), listening
//! sockets with their process, connections, routes and DNS, the host firewall status, and its
//! rules (ufw or firewalld), which can be added and deleted.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};

use crate::app::{Act, Field, Loader, Shared, View};
use crate::distro::Family;
use crate::security::Ctx;
use crate::sys::ifaces::{self, Cfg, Net, Owner};
use crate::sys::manage::{self, Rule};
use crate::sys::net::{self, Iface, Listener};
use crate::ui::*;
use crate::util::fmt_bytes;

/// The sub-views, cycled with v.
const SUBS: [&str; 22] = ["Interfaces", "Listening", "Connections", "Routes & DNS", "Firewall", "Rules", "Traffic", "Tools", "Processes", "Forwarding", "Diagnose", "Speed test", "Path", "Compare", "LAN test", "Live rates", "TCP health", "History", "Usage", "Alerts", "Egress", "Capture"];
/// Traffic: which processes use the network and how much, with a drill-down to one's connections.
const TRAFFIC: usize = 6;
/// Tools: ping, the route, DNS, a TCP port.
const TOOLS: usize = 7;
/// Processes: the tree of processes with sockets (see views::ptree).
const PROCS: usize = 8;
/// Forwarding: port forwards, masquerading and IP forwarding (see sys::nat).
const FORWARDING: usize = 9;
/// Diagnose and the pages under it (views::netdiag), from here to MON.
const DIAG: usize = 10;
/// Usage and Alerts, the network monitor (views::netmon), from here to the end of SUBS.
const MON: usize = 18;
/// Capture: packets live or from a file (views::netcap), after the monitor's tabs.
const CAP: usize = 21;

/// Everything but interface ownership, loaded together in the background.
struct Data {
    /// Interfaces with their state, addresses and counters.
    ifaces: Vec<Iface>,
    /// Listening sockets with their process.
    listening: Vec<Listener>,
    /// Connections with their state and process.
    conns: Vec<Listener>,
    /// The routing table, as lines.
    routes: Vec<String>,
    /// The resolver configuration, as lines.
    dns: Vec<String>,
    /// The firewall in use and its status lines.
    fw: crate::sys::firewall::State,
    /// The firewall manager's own view (a heading and its lines).
    fw_detail: (String, Vec<String>),
    /// The tool (ufw or firewalld) and the rules added to it, or why there are none.
    rules: Result<(String, Vec<Rule>), String>,
    /// Port forwards, masquerading and IP forwarding.
    nat: crate::sys::nat::State,
    /// Every packet filter rule, placed by interface and direction (Rules).
    snap: crate::sys::fwrules::Snapshot,
}

impl Default for Data {
    /// Nothing loaded yet; the rules start as an empty Ok (Result has no Default to derive).
    fn default() -> Self {
        Data { ifaces: vec![], listening: vec![], conns: vec![], routes: vec![], dns: vec![], fw: Default::default(), fw_detail: Default::default(), rules: Ok(Default::default()), nat: Default::default(), snap: Default::default() }
    }
}

/// Which parts of [`Data`] a load read. The costly ones are read only for the tabs that show them;
/// a load without them leaves them as they were.
#[derive(Clone, Copy)]
struct Got {
    /// Sockets and who holds them (every process's open files): `listening` and `conns`.
    sockets: bool,
    /// The firewall: `fw`, `fw_detail`, `rules`, `nat` and `snap`.
    firewall: bool,
}

/// The Network section.
#[derive(Default)]
pub struct Network {
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The table of the table sub-views (interfaces, listening, connections, rules).
    table: TableView,
    /// The text of Routes & DNS and Firewall.
    text: TextPane,
    /// Loads `Data` in the background, and says which parts of it.
    loader: Loader<(Data, Got)>,
    /// What was loaded last.
    data: Data,
    /// Works out who configures each interface (netplan, NetworkManager, ...), in the background.
    disc: Loader<Net>,
    /// The ownership found last.
    net: Net,
    /// Seconds visible so far: paces the refreshes.
    ticks: u32,
    /// the interface a form or an edit is for
    target: String,
    /// the firewall rule the open Edit form changes
    editing_rule: Option<manage::Rule>,
    /// A rule set being chosen: its title, the ports proposed, the source, and whether the other
    /// allow rules go.
    fw_set: Option<(String, Vec<crate::sys::fwpresets::Want>, String, bool)>,
    /// Traffic: samples of the TCP byte counters, and the rates between them.
    traffic: crate::sys::traffic::Tracker,
    /// Takes a Traffic sample in the background (TCP connections, UDP holders).
    tloader: Loader<(Vec<crate::sys::traffic::Conn>, std::collections::HashMap<u32, usize>)>,
    /// Traffic: the process drilled into (pid and name), or the list of processes.
    drill: Option<(Option<u32>, String)>,
    /// Tools: what the last tool printed.
    tool_out: Vec<String>,
    /// Runs a tool in the background (a route can take half a minute).
    tool_loader: Loader<Vec<String>>,
    /// Tools: the last tool and target, to start the form from.
    tool_last: (String, String),
    /// Processes: the processes with sockets, as a tree; made when first shown.
    ptree: Option<crate::views::ptree::ProcTree>,
    /// Rules: the interface shown (0: all interfaces), whether the tools' own housekeeping rules
    /// are shown, and whether the list of rules the tool in charge manages is shown instead.
    fw_tab: usize,
    fw_auto: bool,
    fw_managed: bool,
    /// Diagnose, Speed test, Path, Compare, LAN test, Live rates, TCP health, History.
    diag: crate::views::netdiag::Diag,
    mon: crate::views::netmon::Mon,
    cap: crate::views::netcap::Cap,
    /// GeoIP labels for the Connections table's remote ends.
    labels: crate::sys::geo::Labels,
}

/// The interfaces Rules has tabs for: every one a rule names, and the host's own, apart from
/// the per-container and per-VM ones (veth, vnet, tap) no rule names.
fn fw_tabs(s: &crate::sys::fwrules::Snapshot) -> Vec<String> {
    let named = |t: &str| s.placed.iter().any(|p| [&p.iif, &p.oif].iter().any(|i| !i.is_empty() && !i.starts_with('!') && crate::sys::fwrules::if_matches(i, t)));
    s.tabs.iter().filter(|t| named(t) || !(t.starts_with("veth") || t.starts_with("vnet") || t.starts_with("tap"))).cloned().collect()
}

/// Where to change a rule that ctrlpanel didn't add, by who it belongs to.
fn owner_hint(owner: &str) -> &'static str {
    match owner {
        o if o.starts_with("wg-quick") => "the PostUp or PreUp lines of that file in /etc/wireguard, applied when the tunnel comes up",
        o if o.starts_with("saved rules") => "that file, loaded at boot; ctrlpanel changes only the rules it added",
        "Docker" => "Docker makes and remakes these; rules of your own for container traffic go in DOCKER-USER",
        "ufw" => "ufw's own rules; ufw's housekeeping rules aren't edited",
        "firewalld" => "firewall-cmd, or its zones and policies",
        "fail2ban" => "fail2ban's bans: Security > Controls > fail2ban",
        _ => "the tool or script that loads it",
    }
}

/// The rows of Rules on one tab: per direction a heading, the rules in the order they are
/// checked (rules in a chain jumped to indented under the jump), and the policy for what none
/// of them decided.
fn rule_rows(s: &crate::sys::fwrules::Snapshot, tab: Option<String>, auto: bool) -> Vec<TRow> {
    use crate::sys::fwrules::{Dir, on_tab};
    let mut rows = Vec::new();
    let shown = on_tab(&s.placed, tab.as_deref());
    for dir in [Dir::In, Dir::Through, Dir::Out] {
        let here: Vec<_> = shown.iter().filter(|p| p.dir == dir && (auto || !p.automatic)).collect();
        let policy = s.policies.get(&dir).cloned().unwrap_or_default();
        if here.is_empty() && (policy.is_empty() || tab.is_some()) {
            continue;
        }
        let arrow = match dir {
            Dir::In => "▼",
            Dir::Through => "⇄",
            Dir::Out => "▲",
        };
        rows.push(TRow::new(format!("h{dir:?}"), vec![format!("{arrow} {}", dir.label())]).color(0, CYAN));
        for p in here {
            let r = &p.rule;
            let i = s.placed.iter().position(|q| std::ptr::eq(q, *p)).unwrap_or(0);
            let ifs = match (p.iif.as_str(), p.oif.as_str()) {
                ("", "") => String::new(),
                (a, "") => format!("in {a}"),
                ("", b) => format!("out {b}"),
                (a, b) => format!("in {a} → out {b}"),
            };
            let action = format!("{}{}{}", "  ".repeat(p.depth), if p.depth > 0 { "↳ " } else { "" }, r.verdict());
            let note = [r.comment.as_str(), r.other.as_str()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" · ");
            let colour = match r.action.as_str() {
                "accept" => GREEN,
                "drop" | "reject" => RED,
                a if a.starts_with('→') => CYAN,
                _ => MUTED,
            };
            let any = |v: &str| if v.is_empty() { "any".to_string() } else { v.to_string() };
            let ip = match r.family.as_str() {
                "ipv4" => "4",
                "ipv6" => "6",
                _ => "4+6",
            };
            rows.push(
                TRow::new(format!("r{i}"), vec![action, ip.into(), any(&r.proto), any(&r.src), r.sport.clone(), any(&r.dst), r.dport.clone(), ifs, r.state.clone(), crate::sys::fwrules::hits(r.packets), p.owner.clone(), note])
                    .color(0, colour)
                    .color(1, MUTED)
                    .color(10, if p.owner == "ctrlpanel" { CYAN } else { MUTED })
                    .color(11, MUTED),
            );
        }
        if tab.is_none() {
            for pol in policy {
                let verdict = pol.split_whitespace().next().unwrap_or("").to_string();
                let c = match (dir, verdict.as_str()) {
                    (Dir::In, "drop" | "reject") => GREEN,
                    (Dir::In, _) => YELLOW,
                    _ => MUTED,
                };
                // "accept INPUT (IPv4 and IPv6)": the verdict, then where
                let at = pol.split_once(' ').map_or(String::new(), |(_, r)| r.to_string());
                let mut cells = vec![format!("policy: {verdict}")];
                cells.extend(std::iter::repeat_n(String::new(), 10));
                cells.push(format!("{at}: for what no rule above decided"));
                rows.push(TRow::new(format!("p{dir:?}{pol}"), cells).color(0, c).color(11, MUTED));
            }
        }
    }
    if rows.is_empty() {
        rows.push(TRow::new("none", vec![if tab.is_some() { "no rule names this interface: the rules on All interfaces apply to it".into() } else { "no packet filter rules: everything is allowed".into() }]).color(0, MUTED));
    }
    rows
}

/// A context for the real system, for the interface plans.
fn ctx(sh: &Shared) -> Ctx {
    Ctx::system(sh.distro.family)
}

impl Network {
    /// Whether the current sub-view is a table (else a text pane).
    fn is_table(&self) -> bool {
        matches!(self.sub, 0 | 1 | 2 | 5 | TRAFFIC | FORWARDING)
    }

    /// Start a Traffic sample unless one is running.
    fn sample(&mut self) {
        if !self.tloader.busy() {
            self.tloader.start(|| (crate::sys::traffic::sample(), crate::sys::traffic::udp_holders()));
        }
    }

    /// Traffic rows: processes busiest first, or the drilled-into process's connections.
    fn traffic_rows(&self) -> Vec<TRow> {
        use crate::sys::traffic::fmt_rate;
        let t = &self.traffic;
        match &self.drill {
            None => t
                .by_process()
                .into_iter()
                .map(|p| {
                    let key = format!("{}:{}", p.pid.map(|x| x.to_string()).unwrap_or_default(), p.name);
                    let remote = if p.remotes > 1 { format!("{} (+{} more)", p.top_remote, p.remotes - 1) } else { p.top_remote.clone() };
                    let busy = p.rx_rate + p.tx_rate >= 1.0;
                    TRow::new(
                        key,
                        vec![p.name.clone(), p.pid.map(|x| x.to_string()).unwrap_or_else(|| "?".into()), fmt_rate(p.rx_rate), fmt_rate(p.tx_rate), fmt_bytes(p.rx), fmt_bytes(p.tx), p.conns.to_string(), if p.udp > 0 { p.udp.to_string() } else { String::new() }, remote],
                    )
                    .color(0, if busy { CYAN } else { FG })
                    .color(1, MUTED)
                    .color(2, GREEN)
                    .color(3, YELLOW)
                    .color(4, MUTED)
                    .color(5, MUTED)
                })
                .collect(),
            Some((pid, name)) => t
                .of(*pid, name)
                .into_iter()
                .map(|r| {
                    let c = &r.conn;
                    TRow::new(format!("{}>{}", c.local, c.remote), vec![c.remote.clone(), c.local.clone(), c.state.clone(), fmt_rate(r.rx_rate), fmt_rate(r.tx_rate), fmt_bytes(c.rx), fmt_bytes(c.tx)])
                        .color(0, if r.rx_rate + r.tx_rate >= 1.0 { CYAN } else { FG })
                        .color(1, MUTED)
                        .color(2, if c.state == "ESTAB" { GREEN } else { YELLOW })
                        .color(3, GREEN)
                        .color(4, YELLOW)
                })
                .collect(),
        }
    }

    /// The interface Rules shows (None: all interfaces).
    fn fw_tab_name(&self) -> Option<String> {
        (self.fw_tab > 0).then(|| fw_tabs(&self.data.snap).get(self.fw_tab - 1).cloned()).flatten()
    }

    /// The rule selected in Rules' interface view.
    fn selected_placed(&self) -> Option<crate::sys::fwrules::Placed> {
        let k = self.table.selected()?.key.strip_prefix('r')?.parse::<usize>().ok()?;
        self.data.snap.placed.get(k).cloned()
    }

    /// Refill the current sub-view from the loaded data.
    fn rebuild(&mut self) {
        // Tools shows the last tool's output, set when it finishes; Processes has its own table
        if self.sub == TOOLS || self.sub == PROCS {
            return;
        }
        if self.sub == TRAFFIC {
            let rows = self.traffic_rows();
            self.table.set_rows(rows);
            return;
        }
        let d = &self.data;
        match self.sub {
            0 => self.table.set_rows(
                d.ifaces
                    .iter()
                    .map(|i| {
                        let m = self.net.get(&i.name);
                        let owner = m.map(|m| if m.via.is_empty() { m.owner.label().to_string() } else { format!("{} → {}", m.owner.label(), m.via) }).unwrap_or_default();
                        // a locked interface (one ctrlpanel won't change) shows as locked, except loopback
                        let cfg = m.map(|m| if !m.block.is_empty() && m.name != "lo" { "locked".to_string() } else { ifaces::bridge::config_text(m) }).unwrap_or_default();
                        TRow::new(i.name.clone(), vec![i.name.clone(), i.state.clone(), owner, cfg, i.addrs.join("  "), i.mac.clone(), i.mtu.clone(), fmt_bytes(i.rx), fmt_bytes(i.tx)])
                            .color(1, if i.state == "UP" { GREEN } else if i.state == "DOWN" { RED } else { DIM })
                            .color(2, if m.is_some_and(|m| m.owner == Owner::None) { DIM } else { FG })
                    })
                    .collect(),
            ),
            1 | 2 => {
                let list = if self.sub == 1 { &d.listening } else { &d.conns };
                let mut labels = std::mem::take(&mut self.labels);
                self.table.set_rows(
                    list.iter()
                        .map(|l| {
                            let exposed = if l.exposed { "network" } else { "local only" };
                            let cells = if self.sub == 1 {
                                vec![l.proto.clone(), l.local.clone(), exposed.into(), l.process.clone()]
                            } else {
                                vec![l.proto.clone(), l.local.clone(), l.remote.clone(), labels.of(&l.remote), l.state.clone(), l.process.clone()]
                            };
                            let who = l.process.split_once('/').map_or("a program", |(_, n)| n);
                            let r = TRow::new(format!("{}{}{}", l.proto, l.local, l.remote), cells).named(if l.state == "LISTEN" || l.remote.ends_with(":0") || l.remote.ends_with(":*") { format!("{who} on {}", l.local) } else { format!("{who} to {}", l.remote) });
                            if self.sub == 1 { r.color(2, if l.exposed { YELLOW } else { GREEN }) } else { r.color(3, MUTED).color(4, if l.state == "ESTAB" { GREEN } else { DIM }) }
                        })
                        .collect(),
                );
                self.labels = labels;
            }
            FORWARDING => {
                let n = &d.nat;
                let mut rows = vec![TRow::new("ipfwd", vec!["IPv4 forwarding".into(), if n.ip_forward { "on".into() } else { "off (f turns it on; forwards to other machines and masquerading need it)".into() }]).color(0, MUTED).color(1, if n.ip_forward { GREEN } else { DIM })];
                if let Some(b) = &n.blocked {
                    rows.push(TRow::new("blocked", vec![String::new(), b.clone()]).color(1, YELLOW));
                }
                for (i, e) in n.entries.iter().enumerate() {
                    rows.push(TRow::new(format!("e{i}"), vec![if matches!(e, crate::sys::nat::Nat::Masquerade { .. }) { "masquerade".into() } else { "port forward".into() }, e.text()]).color(0, CYAN).named(e.text()));
                }
                for (i, o) in n.others.iter().enumerate() {
                    rows.push(TRow::new(format!("o{i}"), vec!["not ctrlpanel's".into(), o.clone()]).color(0, DIM).color(1, DIM));
                }
                self.table.set_rows(rows);
            }
            5 if self.fw_managed => self.table.set_rows(match &d.rules {
                Ok((_, v)) => v.iter().enumerate().map(|(n, r)| TRow::new(n.to_string(), vec![r.text.clone()]).color(0, if r.text.starts_with("deny") || r.text.starts_with("reject") || r.text.contains(" drop") { YELLOW } else { FG })).collect(),
                Err(e) => vec![TRow::new("err", vec![e.clone()]).color(0, DIM)],
            }),
            5 => {
                let rows = rule_rows(&d.snap, self.fw_tab_name(), self.fw_auto);
                self.table.set_rows(rows);
            }
            3 => {
                let mut lines = vec![heading("Routes")];
                lines.extend(crate::views::plain(&d.routes, FG));
                lines.push(Line::from(""));
                lines.push(heading("DNS"));
                lines.extend(crate::views::plain(&d.dns, FG));
                self.text.set(lines);
            }
            _ => {
                // is there a firewall, who runs it, and why the answer is what it is
                let f = &d.fw;
                let c = if f.v4 && f.v6 { GREEN } else if f.v4 || f.v6 { YELLOW } else { RED };
                let mut lines = vec![heading("Firewall"), Line::from(Span::styled(format!("  {}", f.summary()), fg(c)))];
                if f.manager == crate::sys::firewall::Manager::None {
                    lines.push(Line::from(Span::styled("  s sets one up: it keeps SSH reachable first, and undoes itself unless you keep it", fg(MUTED))));
                }
                let mut part = |title: &str, v: &[String], color| {
                    if !v.is_empty() {
                        lines.push(Line::from(""));
                        lines.push(heading(title));
                        lines.extend(v.iter().map(|x| Line::from(Span::styled(format!("  {x}"), fg(color)))));
                    }
                };
                part("Needs attention", &f.warnings, YELLOW);
                part("What drops incoming traffic", &f.why, FG);
                part("Installed", &f.tools, FG);
                part("Services", &f.services, FG);
                part("Other software's rules (left alone)", &f.others, MUTED);
                if let Some(e) = &f.read_error {
                    part("Couldn't read the rules", std::slice::from_ref(e), YELLOW);
                }
                part(&d.fw_detail.0, &d.fw_detail.1, FG);
                self.text.set(lines);
            }
        }
    }

    /// Load interfaces, sockets, routes, DNS and the firewall in the background, in place of a load
    /// under way. The sockets and the firewall only where the tab needs them (see [`Got`]).
    fn load(&mut self, sh: &Shared) {
        let fam: Family = sh.distro.family;
        // the firewall's state and rules come from ufw, firewall-cmd, nft and systemctl (firewall-cmd
        // is a Python program, slow to start): only for the tabs that show them, and once at first
        let rules = (4..DIAG).contains(&self.sub) || self.ticks == 0;
        // Interfaces, read again every 5 seconds, shows no sockets
        let sockets = self.sub > 0 || self.ticks == 0;
        self.loader.start(move || {
            // one context, so the firewall's commands run once for the state, the rules and the view
            let c = Ctx::system(fam);
            let fw = if rules { crate::sys::firewall::state(&c) } else { Default::default() };
            // listening and connected from one walk of every process's descriptors
            let both = if sockets { net::sockets_both() } else { Default::default() };
            let d = Data {
                ifaces: net::interfaces(),
                listening: both.0,
                conns: both.1,
                routes: net::routes(),
                dns: net::dns(),
                fw_detail: if rules { crate::sys::firewall::detail(&c, &fw) } else { Default::default() },
                rules: if rules { crate::sys::firewall::rules(&c, &fw) } else { Ok(Default::default()) },
                nat: if rules { crate::sys::nat::read(&c, &fw) } else { Default::default() },
                snap: if rules { crate::sys::fwrules::read(&c) } else { Default::default() },
                fw,
            };
            (d, Got { sockets, firewall: rules })
        });
    }

    /// Work out interface ownership in the background, unless that's already running.
    fn discover(&mut self, sh: &Shared) {
        if self.disc.fresh() {
            return;
        }
        let fam = sh.distro.family;
        self.disc.start(move || {
            let names: Vec<String> = net::interfaces().into_iter().map(|i| i.name).collect();
            ifaces::discover(&Ctx::system(fam), &names)
        });
    }

    /// The selected interface with its ownership and settings.
    fn selected(&self) -> Option<ifaces::Iface> {
        let name = self.table.selected()?.key.clone();
        self.net.get(&name).cloned()
    }

    /// The interface this SSH session runs over, if it does: changes to it get extra care.
    fn session(&self) -> Option<String> {
        ifaces::session_iface(&self.data.ifaces.iter().map(|i| (i.name.clone(), i.addrs.clone())).collect::<Vec<_>>())
    }

    /// The settings window for an interface, always: its tool's settings ("set"); for one that
    /// nothing configures yet, a new configuration with the system's tool ("add"), filled in
    /// from what the interface has now; with no tool at all, the same window, which says on
    /// Preview why it can't apply ("none"). A locked interface (Proxmox VE pending changes)
    /// says why instead.
    fn settings_window(&mut self, i: &ifaces::Iface) -> Act {
        if !i.block.is_empty() {
            return Act::warn(i.block.clone());
        }
        if !i.port_of.is_empty() {
            return Act::info(format!("{} is in {}: its addresses are {}'s (x on {} takes the {} apart)", i.name, i.port_of, i.port_of, i.port_of, self.net.get(&i.port_of).map(|g| g.group.as_str()).unwrap_or("bridge")));
        }
        if i.owner != Owner::None && i.cfg.is_some() {
            return self.form(i, "set");
        }
        if i.owner != Owner::None {
            return Act::warn(format!("{}'s settings can't be read: {}; Edit file (e) opens its configuration", i.name, i.notes.join("; ")));
        }
        self.form(i, if self.net.default == Owner::None { "none" } else { "add" })
    }

    /// What an interface has now, for a window on one that nothing configures: its IPv4
    /// addresses, the default route through it, the resolver's servers.
    fn live_cfg(&self, name: &str) -> Cfg {
        let addrs: Vec<String> = self.data.ifaces.iter().find(|x| x.name == name).map(|x| x.addrs.iter().filter(|a| a.contains('.')).cloned().collect()).unwrap_or_default();
        let gateway = self.data.routes.iter().find(|l| l.starts_with("default") && l.contains(&format!(" dev {name}"))).and_then(|l| l.split(" via ").nth(1)).and_then(|g| g.split_whitespace().next()).unwrap_or("").to_string();
        let dns: Vec<String> = self.data.dns.iter().filter_map(|l| l.strip_prefix("nameserver")).map(|v| v.trim().to_string()).filter(|v| !v.starts_with("127.")).collect();
        // nothing configures it: no static routes to keep
        Cfg { dhcp: addrs.is_empty(), addrs, gateway, dns, routes: Some(vec![]), ..Default::default() }
    }

    /// The address form for an interface, filled with its current settings (what it has now,
    /// for one nothing configures). `tag` is set, add or none.
    fn form(&mut self, i: &ifaces::Iface, tag: &'static str) -> Act {
        let c = i.cfg.clone().unwrap_or_else(|| self.live_cfg(&i.name));
        let routes = routes_field(&c);
        self.target = i.name.clone();
        let now6: Vec<&String> = self.data.ifaces.iter().find(|x| x.name == i.name).map(|x| x.addrs.iter().filter(|a| a.contains(':') && !a.starts_with("fe80")).collect()).unwrap_or_default();
        // what it has now first: a long hint is cut at the dialog's edge
        let v6_hint = format!(
            "now {} · keep leaves it · auto: router advertisements (and DHCPv6) · off: none",
            if now6.is_empty() { "no global address".to_string() } else { now6.iter().map(|a| a.as_str()).collect::<Vec<_>>().join(", ") }
        );
        let title = if tag == "add" {
            format!("{} · new configuration ({})", i.name, self.net.default.label())
        } else if tag == "none" {
            format!("{} · no network tool installed", i.name)
        } else {
            format!(" {} ({}) ", i.name, if i.via.is_empty() { i.owner.label().to_string() } else { format!("netplan → {}", i.via) })
        };
        Act::Form {
            title,
            tag,
            fields: vec![
                Field::choice("Method", if c.dhcp { "dhcp" } else { "static" }, &["dhcp", "static"], "dhcp: a DHCP server hands out the address; static: the addresses below"),
                Field::new("Addresses", c.addrs.join(", "), "IPv4 with prefix length, comma-separated: 192.0.2.10/24").when(0, "static"),
                Field::new("Gateway", c.gateway, "IPv4 default gateway; empty for none").when(0, "static"),
                Field::new("DNS servers", c.dns.join(", "), "IPv4 or IPv6, comma-separated; empty for none"),
                Field::new("MTU", c.mtu, "empty for the default (usually 1500)"),
                Field::choice("IPv6", "keep", &["keep", "auto", "static", "off"], &v6_hint),
                Field::new("IPv6 addresses", String::new(), "IPv6 with prefix length, comma-separated: 2001:db8::10/64").when(5, "static"),
                Field::new("IPv6 gateway", String::new(), "IPv6 default gateway, often a link-local fe80:: address; empty for none").when(5, "static"),
                Field::new("Static routes", routes, "NETWORK/PREFIX via ROUTER [metric N], comma-separated: 10.20.0.0/16 via 192.0.2.1; empty for none"),
            ],
        }
    }
}

impl Network {
    /// The form for a new bridge or bond. The selected interface, if it can join one, is the
    /// first member, and its addressing is the new one's (so its address moves with it).
    fn group_form(&mut self, sel: Option<&ifaces::Iface>) -> Act {
        use ifaces::bridge;
        let first = sel.filter(|i| bridge::can_join(i));
        let c = first.and_then(|i| i.cfg.clone().or_else(|| Some(self.live_cfg(&i.name)))).unwrap_or(Cfg { dhcp: true, ..Default::default() });
        let method = if c.dhcp { "dhcp" } else if c.addrs.is_empty() { "none" } else { "static" };
        Act::Form {
            title: format!(" New bridge or bond ({}) ", self.net.default.label()),
            tag: "group",
            fields: vec![
                Field::choice("Kind", "bridge", &["bridge", "bond"], "bridge: the members are switch ports (VMs, containers); bond: they carry one link together, or stand by"),
                Field::new("Name", "", "empty for the first free br0, br1... or bond0, bond1..."),
                Field::new("Members", first.map(|i| i.name.clone()).unwrap_or_default(), "the interfaces that go in it, comma-separated; they lose their own addresses"),
                Field::choice("Bond mode", bridge::BOND_MODES[0], &bridge::BOND_MODES, "active-backup: one member at a time, needs nothing from the switch; 802.3ad: LACP, the switch ports must be set up for it").when(0, "bond"),
                Field::choice("Method", method, &["dhcp", "static", "none"], "its own address: from DHCP, static, or none (a bridge only for VMs or containers)"),
                Field::new("Addresses", c.addrs.join(", "), "IPv4 with prefix length, comma-separated: 192.0.2.10/24").when(4, "static"),
                Field::new("Gateway", c.gateway, "IPv4 default gateway; empty for none").when(4, "static"),
                Field::new("DNS servers", c.dns.join(", "), "IPv4 or IPv6, comma-separated; empty for none"),
            ],
        }
    }
}

/// The rule set built from the listening sockets, first in the rule set form's list.
const LISTENING_SET: &str = "What listens now (allow only those)";

/// The firewall rule form: action and protocol as options, port and source as text.
fn rule_form(tool: &str, title: String, tag: &'static str, (action, port, proto, from): (&str, &str, &str, &str), iface: &str) -> Act {
    Act::Form {
        title,
        tag,
        fields: vec![
            Field::choice("Action", action, if tool == "ufw" { &["allow", "deny", "reject", "limit"] } else { &["allow", "deny", "reject"] }, "limit: allow, but block an address that connects 6 times in 30 seconds (ufw)"),
            Field::new("Port", port, "a number, a range like 6000:6007, or a service name (ssh, http)"),
            Field::choice("Protocol", proto, &["tcp", "udp", "any"], "the transport protocol"),
            Field::new("From", from, "any, an address, or a network like 192.0.2.0/24"),
            Field::new("Interface", if iface.is_empty() { "any" } else { iface }, if tool == "firewalld" { "any, or an interface in the default zone (firewalld groups interfaces in zones)" } else { "any, or the interface the traffic comes in on (eth0, wg0; eth+ for every eth)" }),
        ],
    }
}

/// Where the resolver settings are edited: systemd-resolved's own file when /etc/resolv.conf
/// is its link (an edit there would be written over), else /etc/resolv.conf.
fn dns_file() -> String {
    match std::fs::read_link("/etc/resolv.conf") {
        Ok(t) if t.to_string_lossy().contains("systemd/resolve") => "/etc/systemd/resolved.conf".into(),
        _ => "/etc/resolv.conf".into(),
    }
}

/// Open a file in the editor (empty when it doesn't exist yet).
fn edit_file(path: &str) -> Act {
    let exists = crate::fsys::Root::default().exists(path);
    Act::Edit { path: path.to_string(), initial: if exists { None } else { Some(String::new()) } }
}

impl View for Network {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Network"
    }

    /// Load what the tab shows in the background, unless that is under way.
    fn activate(&mut self, sh: &Shared) {
        if !self.loader.fresh() {
            self.load(sh);
        }
    }

    /// After a change: reload everything, ownership included.
    fn applied(&mut self, sh: &Shared) {
        self.activate(sh);
        self.discover(sh);
    }

    /// Take in finished loads; what wasn't read this time keeps its previous value.
    fn poll(&mut self, _sh: &Shared) {
        self.diag.poll();
        self.mon.poll();
        if let Some(t) = &mut self.ptree {
            t.poll();
        }
        if let Some(out) = self.tool_loader.poll() {
            self.tool_out = out;
            if self.sub == TOOLS {
                self.text.set(crate::views::plain(&self.tool_out, FG));
            }
        }
        if let Some((mut d, got)) = self.loader.poll() {
            let old = std::mem::take(&mut self.data);
            if !got.sockets {
                (d.listening, d.conns) = (old.listening, old.conns);
            }
            if !got.firewall {
                (d.fw, d.fw_detail, d.rules, d.nat, d.snap) = (old.fw, old.fw_detail, old.rules, old.nat, old.snap);
            }
            self.data = d;
            self.rebuild();
        }
        if let Some(n) = self.disc.poll() {
            self.net = n;
            self.rebuild();
        }
        if let Some((conns, udp)) = self.tloader.poll() {
            self.traffic.update(conns, udp, std::time::Instant::now());
            if self.sub == TRAFFIC {
                self.rebuild();
            }
        }
    }

    /// Refresh the first three sub-views every 5 seconds, and ownership at the start and every
    /// 30 seconds on Interfaces.
    fn tick(&mut self, sh: &Shared) {
        self.ticks += 1;
        if self.sub >= CAP {
            // takes in its packets as it draws
        } else if self.sub >= MON {
            self.mon.tick(sh);
        } else if self.sub >= DIAG {
            self.diag.tick();
        }
        // Traffic samples every second while it is shown
        if self.sub == TRAFFIC {
            self.sample();
        }
        // Processes: a new sample every other second
        if self.sub == PROCS
            && self.ticks.is_multiple_of(2)
            && let Some(t) = &mut self.ptree
        {
            t.refresh();
        }
        if self.ticks.is_multiple_of(5) && self.sub < 3 {
            self.activate(sh);
        }
        if self.ticks == 1 || (self.ticks.is_multiple_of(30) && self.sub == 0) {
            self.discover(sh);
        }
    }

    /// The sub-view tabs, with a note when something is locked or needs root, and the current
    /// table or text.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let body = area;
        if self.sub >= CAP {
            self.cap.draw(f, body);
            return;
        }
        if self.sub >= MON {
            self.mon.draw(f, body);
            return;
        }
        if self.sub >= DIAG {
            self.diag.draw(f, body);
            return;
        }
        if self.sub == PROCS {
            if let Some(t) = &mut self.ptree {
                t.draw(f, body, "Processes on the network: what each listens on and talks to, under what started it");
            }
            return;
        }
        if self.sub == TOOLS {
            let (t, target) = &self.tool_last;
            let title = if self.tool_loader.busy() { format!("{t} {target} {}", spinner()) } else if t.is_empty() { "Tools: ping, the route, DNS, a TCP port (f: run one)".into() } else { format!("{t} {target} (f: run another)") };
            if self.tool_out.is_empty() && !self.tool_loader.busy() {
                placeholder(f, body, "Tools", "f runs ping, the route (tracepath), a DNS lookup or a TCP port check", MUTED);
            } else {
                self.text.render(f, body, &title, true);
            }
            return;
        }
        let title = if self.loader.busy() && self.data.ifaces.is_empty() { format!("{} {}", SUBS[self.sub], spinner()) } else { SUBS[self.sub].to_string() };
        match self.sub {
            0 => {
                let title = if self.net.tools.is_empty() { title } else { format!("{title} · configured by {}", self.net.tools.join(", ")) };
                self.table.render(
                    f,
                    body,
                    &title,
                    &["NAME", "STATE", "MANAGED BY", "CONFIG", "ADDRESSES", "MAC", "MTU", "RX", "TX"],
                    &[Constraint::Length(14), Constraint::Length(8), Constraint::Length(22), Constraint::Length(13), Constraint::Min(22), Constraint::Length(18), Constraint::Length(6), Constraint::Length(9), Constraint::Length(9)],
                    true,
                )
            }
            1 => self.table.render(f, body, &title, &["PROTO", "ADDRESS", "REACHABLE FROM", "PROCESS"], &[Constraint::Length(6), Constraint::Length(30), Constraint::Length(15), Constraint::Min(20)], true),
            2 => self.table.render(f, body, &title, &["PROTO", "LOCAL", "REMOTE", "WHERE", "STATE", "PROCESS"], &[Constraint::Length(6), Constraint::Length(28), Constraint::Length(28), Constraint::Length(28), Constraint::Length(11), Constraint::Min(16)], true),
            TRAFFIC => {
                let wait = if self.traffic.rated() { String::new() } else { format!(" {} measuring…", spinner()) };
                match &self.drill {
                    None => self.table.render(
                        f,
                        body,
                        &format!("Traffic by process: TCP byte counters, live (Enter: the process · o: its connections){wait}"),
                        &["PROCESS", "PID", "↓ IN/S", "↑ OUT/S", "IN", "OUT", "TCP", "UDP", "TALKS TO MOST"],
                        &[Constraint::Length(18), Constraint::Length(8), Constraint::Length(11), Constraint::Length(11), Constraint::Length(10), Constraint::Length(10), Constraint::Length(4), Constraint::Length(4), Constraint::Min(16)],
                        true,
                    ),
                    Some((pid, name)) => self.table.render(
                        f,
                        body,
                        &format!("{name} (pid {}): its TCP connections, live (Esc: all processes){wait}", pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into())),
                        &["REMOTE", "LOCAL", "STATE", "↓ IN/S", "↑ OUT/S", "IN", "OUT"],
                        &[Constraint::Min(24), Constraint::Length(24), Constraint::Length(11), Constraint::Length(11), Constraint::Length(11), Constraint::Length(10), Constraint::Length(10)],
                        true,
                    ),
                }
            }
            5 if self.fw_managed => {
                let tool = self.data.rules.as_ref().map(|(t, _)| t.clone()).unwrap_or_default();
                let title = if tool.is_empty() { "Rules".to_string() } else { format!("Rules {tool} manages  (n adds, e edits, x deletes; every change waits to be kept · m: by interface)") };
                self.table.render(f, body, &title, &["RULE"], &[Constraint::Min(20)], true)
            }
            5 => {
                let s = &self.data.snap;
                let on = self.fw_tab_name().map_or("all interfaces (rules that name none)".to_string(), |t| format!("interface {t}"));
                // a note's own "(run ctrlpanel with sudo)" would nest inside the title's parentheses
                let from = if s.sources.is_empty() { s.notes.first().map(|n| n.replace(" (", ": ").replace(')', "")).unwrap_or_else(|| "no packet filter rules could be read".into()) } else { s.sources.join(", ") };
                let title = format!("Rules on {on}, in the order the kernel checks them  ({from}; i/I interface · a {} automatic rules · m managed list)", if self.fw_auto { "hide" } else { "show" });
                self.table.render(
                    f,
                    body,
                    &title,
                    &["ACTION", "IP", "PROTO", "SOURCE", "SPORT", "DESTINATION", "DPORT", "INTERFACES", "STATE", "HITS", "FROM", "NOTE"],
                    &[Constraint::Length(22), Constraint::Length(4), Constraint::Length(5), Constraint::Length(18), Constraint::Length(6), Constraint::Length(16), Constraint::Length(11), Constraint::Length(30), Constraint::Length(13), Constraint::Length(6), Constraint::Length(20), Constraint::Min(16)],
                    true,
                )
            }
            FORWARDING => {
                let n = &self.data.nat;
                let title = if n.tool.is_empty() || n.tool == "none" { "Forwarding (port forwards and masquerading need a firewall in charge)".to_string() } else { format!("Forwarding through {}  (n port forward · m masquerade · x take away · f IP forwarding; every change waits to be kept)", n.tool) };
                self.table.render(f, body, &title, &["KIND", "WHAT"], &[Constraint::Length(18), Constraint::Min(30)], true)
            }
            _ => self.text.render(f, body, &title, true),
        }
    }

    /// v switches sub-view. On Interfaces: Enter details, s set addresses, a add a
    /// configuration, e edit its file, x remove it, u/d up and down. On Rules: n adds, x deletes.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        // the GeoIP databases, from the sub-views that show places
        if k.code == KeyCode::Char('G') && (self.sub == 2 || self.sub >= CAP || self.sub == MON + 2) {
            return crate::views::geo_form(sh.is_root);
        }
        if self.sub == 2 && k.code == KeyCode::Char('w') {
            let Some(remote) = self.table.selected().and_then(|r| r.cells.get(2).cloned()) else { return Act::info("no connection is selected") };
            return match crate::sys::geo::addr_in(&remote) {
                Some(ip) => crate::views::whois(&ip.to_string()),
                None => Act::info("this connection's remote end has no address to look up"),
            };
        }
        if self.sub >= CAP {
            return self.cap.key(k, sh);
        }
        if self.sub >= MON {
            return self.mon.key(k, sh);
        }
        if self.sub >= DIAG {
            return self.diag.key(k, sh);
        }
        if self.sub == PROCS {
            return self.ptree.as_mut().and_then(|t| t.key(k)).unwrap_or(Act::None);
        }
        if self.sub == TOOLS {
            if k.code == KeyCode::Char('f') {
                let (t, target) = &self.tool_last;
                return Act::Form {
                    title: " Network tool ".into(),
                    tag: "tool",
                    fields: vec![
                        Field::choice("Tool", if t.is_empty() { "ping" } else { t }, &crate::sys::diag::TOOLS, "ping: reachable and how fast; route: each hop on the way; DNS: what the name resolves to; TCP port: whether it accepts a connection"),
                        Field::new("Target", target.clone(), "a host name or address; for TCP port, HOST:PORT"),
                    ],
                };
            }
            self.text.nav(k.code);
            return Act::None;
        }
        if self.sub == TRAFFIC {
            match (k.code, &self.drill) {
                // a process row: the process popup, the same as everywhere (views::procpop)
                (KeyCode::Enter, None) => {
                    let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::info("no process is using TCP right now") };
                    return match key.split_once(':').and_then(|(p, _)| p.parse::<i32>().ok()) {
                        Some(pid) => Act::Process(pid),
                        None => Act::info("this process's PID isn't known (it belongs to another user: run with sudo)"),
                    };
                }
                // o: its connections, one row each
                (KeyCode::Char('o'), None) => {
                    let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return Act::info("no process is using TCP right now") };
                    let (pid, name) = key.split_once(':').unwrap_or(("", &key));
                    self.drill = Some((pid.parse().ok(), name.to_string()));
                    self.table = TableView::default();
                    self.rebuild();
                    return Act::None;
                }
                (KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('b'), Some(_)) => {
                    let back = self.drill.take().map(|(p, n)| format!("{}:{n}", p.map(|x| x.to_string()).unwrap_or_default()));
                    self.table = TableView::default();
                    self.rebuild();
                    if let Some(k) = back {
                        self.table.select_key(&k);
                    }
                    return Act::None;
                }
                // the process popup's actions on a process row
                (code, None) if crate::views::procpop::is_action(code) => {
                    let pid = self.table.selected().and_then(|r| r.key.split_once(':').and_then(|(p, _)| p.parse::<i32>().ok()));
                    return crate::views::procpop::key(code, pid.and_then(crate::views::procpop::ProcRef::now)).unwrap_or(Act::None);
                }
                (KeyCode::Enter, Some(_)) => {
                    let Some(row) = self.table.selected() else { return Act::None };
                    let lines = ["Remote", "Local", "State", "In now", "Out now", "In total", "Out total"].iter().zip(row.cells.iter()).map(|(k, v)| kv(k, if v.is_empty() { "0".to_string() } else { v.clone() }, FG)).collect();
                    return Act::Detail("Connection".into(), lines);
                }
                _ => {}
            }
        }
        if self.sub == 0 {
            let sel = self.selected();
            let session = self.session();
            match (k.code, sel) {
                // Enter (or a double click) and s: the settings window, whatever manages the interface
                (KeyCode::Enter | KeyCode::Char('s'), Some(i)) => return self.settings_window(&i),
                (KeyCode::Char('i'), Some(i)) => {
                    let mut lines = vec![heading(&format!("{} ({})", i.name, i.owner.label()))];
                    let row = |k: &str, v: &str| (!v.is_empty()).then(|| kv(k, v.to_string(), FG));
                    lines.extend(
                        [
                            row("renderer", &i.via),
                            row(if i.owner == Owner::NetworkManager { "profile" } else { "id" }, &if i.profile.is_empty() { i.id.clone() } else { format!("{} ({})", i.profile, i.id) }),
                            row("kind", &i.kind),
                            row("file", &i.file),
                            row("state", &i.state),
                            row("IPv4", &i.cfg.as_ref().map(|c| format!("{}  {}  gateway {}  DNS {}  MTU {}", c.summary(), c.addrs.join(", "), if c.gateway.is_empty() { "-" } else { &c.gateway }, if c.dns.is_empty() { "-".into() } else { c.dns.join(", ") }, if c.mtu.is_empty() { "default" } else { &c.mtu })).unwrap_or_default()),
                            row("routes", &i.cfg.as_ref().map(|c| match &c.routes { Some(r) if r.is_empty() => String::new(), Some(r) => ifaces::routes_text(r), None => "set in the file, with settings the panel doesn't model".into() }).unwrap_or_default()),
                            row("locked", &i.block),
                        ]
                        .into_iter()
                        .flatten(),
                    );
                    lines.extend(ifaces::bridge::group_rows(&i).into_iter().map(|(k, v)| kv(k, v, FG)));
                    lines.extend(i.notes.iter().map(|n| Line::from(format!("  · {n}"))));
                    if session.as_deref() == Some(i.name.as_str()) {
                        lines.push(Line::from("  · your SSH session runs over this interface"));
                    }
                    lines.push(Line::from(""));
                    lines.push(heading(match i.owner {
                        Owner::NetworkManager => "nmcli",
                        Owner::Netplan => "netplan get",
                        Owner::Networkd => "networkctl status",
                        Owner::Ifupdown | Owner::Ifupdown2 => "ifquery",
                        Owner::None => "ip address",
                    }));
                    lines.extend(crate::views::plain(&ifaces::details(&ctx(sh), &i), FG));
                    lines.push(Line::from(""));
                    lines.push(Line::from(if i.group.is_empty() { "Enter or s: the settings window   e: edit the file   x: remove the configuration   u/d: up/down" } else { "Enter or s: the settings window   e: edit the file   x: remove it   u/d: up/down" }));
                    return Act::Detail(format!("Interface {}", i.name), lines);
                }
                (KeyCode::Char('a'), Some(i)) => return self.settings_window(&i),
                (KeyCode::Char('e'), Some(i)) => {
                    return match ifaces::edit_target(&ctx(sh), &i) {
                        Ok((path, initial)) => {
                            self.target = i.name.clone();
                            Act::Edit { path, initial }
                        }
                        Err(e) => Act::warn(e),
                    };
                }
                (KeyCode::Char('x'), Some(i)) => return Act::plan(ifaces::remove_plan(&ctx(sh), &self.net, &i, session.as_deref())),
                (KeyCode::Char('u'), Some(i)) => return Act::plan(ifaces::updown_plan(&self.net, &i, true, session.as_deref())),
                (KeyCode::Char('d'), Some(i)) => return Act::plan(ifaces::updown_plan(&self.net, &i, false, session.as_deref())),
                (KeyCode::Char('b'), sel) => return self.group_form(sel.as_ref()),
                _ => {}
            }
        }
        // Routes & DNS: e edits the resolver settings, r the file of the interface the default
        // route goes through (persistent routes live in the interface's configuration)
        if self.sub == 3 {
            match k.code {
                KeyCode::Char('e') => return edit_file(&dns_file()),
                KeyCode::Char('h') => return edit_file("/etc/hosts"),
                KeyCode::Char('r') => {
                    let Some(dev) = self.data.routes.iter().find(|l| l.starts_with("default")).and_then(|l| l.split(" dev ").nth(1)).and_then(|d| d.split_whitespace().next()).map(str::to_string) else {
                        return Act::info("there is no default route");
                    };
                    let Some(i) = self.net.get(&dev).cloned() else { return Act::info(format!("{dev} carries the default route, but its configuration isn't known yet")) };
                    return match ifaces::edit_target(&ctx(sh), &i) {
                        Ok((path, initial)) => {
                            self.target = dev;
                            Act::Edit { path, initial }
                        }
                        Err(e) => Act::warn(e),
                    };
                }
                _ => {}
            }
        }
        // Firewall: s turns one on where none is in charge (or installs the family's usual one)
        // (in the background: installing one previews with the package manager's dry run, which
        // takes seconds, and the panel must not freeze meanwhile)
        if self.sub == 4 && k.code == KeyCode::Char('s') {
            let (fam, st) = (sh.distro.family, self.data.fw.clone());
            return Act::Prepare { title: "Setting up a firewall".into(), job: Box::new(move || crate::sys::firewall::setup_plan(&Ctx::system(fam), &st)) };
        }
        // e: a hand-written ruleset's file, in the editor (checked, not applied on save)
        if self.sub == 4 && k.code == KeyCode::Char('e') {
            return match crate::sys::firewall::config_file(&ctx(sh), &self.data.fw) {
                Some(path) => {
                    let missing = !std::path::Path::new(&path).exists();
                    Act::Edit { path, initial: missing.then(String::new) }
                }
                // ufw and firewalld: their rules are edited one by one, in Rules
                None => self.set_tab(5, sh),
            };
        }
        // r: the rules, to add, edit or delete
        if self.sub == 4 && k.code == KeyCode::Char('r') {
            return self.set_tab(5, sh);
        }
        if self.sub == FORWARDING
            && let Some(a) = self.nat_key(k.code, sh)
        {
            return a;
        }
        if self.sub == 5 {
            let tabs = fw_tabs(&self.data.snap).len();
            let moved = match k.code {
                KeyCode::F(n) if (1..=11).contains(&n) && (n as usize - 1) <= tabs => Some(n as usize - 1),
                KeyCode::Char('i') if !self.fw_managed => Some((self.fw_tab + 1) % (tabs + 1)),
                KeyCode::Char('I') if !self.fw_managed => Some((self.fw_tab + tabs) % (tabs + 1)),
                _ => None,
            };
            if let Some(t) = moved {
                self.fw_tab = t;
                self.rebuild();
                return if tabs == 0 { Act::info("no interface to show the rules of") } else { Act::None };
            }
            match k.code {
                KeyCode::Char('a') if !self.fw_managed => {
                    self.fw_auto = !self.fw_auto;
                    self.rebuild();
                    return Act::info(if self.fw_auto { "the firewall's housekeeping rules shown, if it has any" } else { "the firewall's housekeeping rules hidden" });
                }
                KeyCode::Char('m') => {
                    self.fw_managed = !self.fw_managed;
                    self.table = TableView::default();
                    self.rebuild();
                    return Act::None;
                }
                // e and x act on the rules the tool in charge manages: from the interface view, a
                // rule ctrlpanel added is found in that list by its comment
                KeyCode::Char('e' | 'x') if !self.fw_managed => {
                    let Some(p) = self.selected_placed() else { return Act::info("select a rule") };
                    let tag = crate::sys::firewall::TAG;
                    let mine = p.rule.comment.strip_prefix(tag).map(str::to_string);
                    let found = mine.and_then(|text| self.data.rules.as_ref().ok().and_then(|(_, v)| v.iter().position(|r| r.text == text)));
                    match found {
                        Some(i) => {
                            self.fw_managed = true;
                            self.rebuild();
                            self.table.select_key(&i.to_string());
                        }
                        None => return Act::info(format!("this rule comes from {}: change it there ({}); m shows the rules the panel manages", p.owner, owner_hint(&p.owner))),
                    }
                }
                _ => {}
            }
            let tool = self.data.rules.as_ref().map(|(t, _)| t.clone()).unwrap_or_default();
            if tool.is_empty() && matches!(k.code, KeyCode::Char('n' | 'e' | 'x' | 'p')) {
                return Act::info(self.data.rules.as_ref().err().cloned().filter(|e| !e.is_empty()).unwrap_or_else(|| "no firewall is in charge here: s in Network > Firewall sets one up".into()));
            }
            match k.code {
                KeyCode::Char('n') if !tool.is_empty() => {
                    // on an interface's tab, the rule is for that interface
                    let on = if self.fw_managed { String::new() } else { self.fw_tab_name().unwrap_or_default() };
                    return rule_form(&tool, format!(" New {tool} rule{} ", if on.is_empty() { String::new() } else { format!(" on {on}") }), "rule", ("allow", "", "tcp", "any"), &on);
                }
                // a rule set: a preset by task, or what listens now
                KeyCode::Char('p') if !tool.is_empty() => {
                    let mut names: Vec<&str> = vec![LISTENING_SET];
                    names.extend(crate::sys::fwpresets::PRESETS.iter().map(|p| p.title));
                    return Act::Form {
                        title: format!(" Firewall rule set ({tool}) "),
                        tag: "fw-set",
                        fields: vec![
                            Field::choice("Rule set", LISTENING_SET, &names, "what to allow; SSH is always allowed. Next: the ports, to tick or untick"),
                            Field::new("From", "any", "any, or the network the rest is allowed from (192.0.2.0/24); SSH stays open from anywhere"),
                            Field::check("Only these", false, "remove the other allow rules too, so everything else incoming is denied (SSH and the DHCP client ports stay)"),
                        ],
                    };
                }
                // Edit: the same form, filled from the selected rule; the change deletes it and adds
                // the new one together
                KeyCode::Char('e') if !tool.is_empty() => {
                    let r = self.table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|n| self.data.rules.as_ref().ok().and_then(|(_, v)| v.get(n).cloned()));
                    let Some(r) = r else { return Act::info("select a rule to edit it") };
                    let Some((a, p, pr, fr)) = manage::fw_fields(&r.text) else {
                        // an app profile, an interface rule, a rich rule with logging or a limit:
                        // edited as the tool writes it
                        self.editing_rule = Some(r.clone());
                        let hint = if tool == "firewalld" { "port P/PROTO, service NAME, or the rich rule (rule family=\"ipv4\" ... accept); firewalld checks it" } else { "the rule as after `ufw` (allow in on eth0 to any port 80 proto tcp); ufw checks it" };
                        return Act::Form { title: format!(" Edit as {tool} writes it "), tag: "rule_raw", fields: vec![Field::new("Rule", r.text.clone(), hint)] };
                    };
                    self.editing_rule = Some(r.clone());
                    return rule_form(&tool, format!(" Edit: {} ", r.text), "rule_edit", (&a, &p, &pr, &fr), &manage::fw_iface(&r.text).unwrap_or_default());
                }
                KeyCode::Char('x') => {
                    let r = self.table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|n| self.data.rules.as_ref().ok().and_then(|(_, v)| v.get(n).cloned()));
                    if let Some(r) = r {
                        // every rule change waits to be kept; with systemd-run a timer also undoes
                        // it by itself if this session is cut off
                        return Act::plan(crate::sys::firewall::rule_plan(&ctx(sh), &self.data.fw, &r, false, crate::util::systemd_timer()));
                    }
                }
                _ => {}
            }
        }
        if self.is_table() {
            self.table.nav(k.code);
        } else {
            self.text.nav(k.code);
        }
        Act::None
    }

    /// A submitted form: a new firewall rule (refused if it is already there), or interface
    /// settings to set or add.
    fn form_file(&self, tag: &str) -> bool {
        matches!(tag, "set" | "add")
    }

    /// Edit file in the interface form: the file behind the interface, in the editor.
    fn form_edit(&mut self, _tag: &str, sh: &Shared) -> Act {
        let Some(i) = self.net.get(&self.target).cloned() else { return Act::None };
        match ifaces::edit_target(&ctx(sh), &i) {
            Ok((path, initial)) => Act::Edit { path, initial },
            Err(e) => Act::warn(e),
        }
    }

    fn form(&mut self, tag: &str, v: Vec<String>, sh: &Shared) -> Result<Act, String> {
        if tag.starts_with("nd-") {
            return self.diag.form(tag, v);
        }
        if tag.starts_with("nm-") {
            return self.mon.form(tag, v, sh);
        }
        if tag.starts_with("cap-") {
            return self.cap.form(tag, v);
        }
        if tag == "geo-db" {
            let remove = v.first().is_some_and(|x| x.starts_with("remove"));
            if sh.dry_run {
                return Ok(Act::info(if remove { "dry run: the panel's GeoIP databases would be removed" } else { "dry run: DB-IP's Country and ASN Lite databases would be downloaded into /var/lib/ctrlpanel-net/geoip" }));
            }
            return Ok(Act::Background {
                title: if remove { "Removing the panel's GeoIP databases".into() } else { "Downloading DB-IP Lite from download.db-ip.com".into() },
                note: if remove { format!("deleting them from {}", crate::sys::geo::GEO_DIR) } else { format!("into {}; until both are here, what is there stays, and Esc leaves it so", crate::sys::geo::GEO_DIR) },
                job: Box::new(move || if remove { crate::sys::geo::remove() } else { crate::sys::geo::update() }),
            });
        }
        let get = |i: usize| v.get(i).map(String::as_str).unwrap_or("");
        if tag == "nat-forward" || tag == "nat-masq" {
            use crate::sys::nat;
            let e = if tag == "nat-forward" { nat::forward(get(0), get(1), get(2), get(3))? } else { nat::masquerade(get(0))? };
            let d = &self.data;
            if d.nat.entries.contains(&e) {
                return Err(format!("{} is there already", e.text()));
            }
            let mut new = d.nat.entries.clone();
            new.push(e);
            return nat::plan(&ctx(sh), &d.fw, &d.nat, &new, crate::util::systemd_timer()).map(Act::Confirm);
        }
        if tag == "tool" {
            let (t, target) = (get(0).to_string(), get(1).trim().to_string());
            let host = if t == "TCP port" { target.rsplit_once(':').map_or(target.as_str(), |x| x.0).trim_matches(['[', ']']) } else { target.as_str() };
            if !crate::sys::diag::valid_host(host) {
                return Err("Target: a host name or address (letters, digits, . : -)".into());
            }
            self.tool_last = (t.clone(), target.clone());
            self.tool_out.clear();
            self.tool_loader.start(move || crate::sys::diag::tool(&t, &target));
            return Ok(Act::None);
        }
        if tag == "group" {
            use ifaces::bridge;
            // none: no address of its own (a bridge for VMs or containers)
            let cfg = if get(4) == "none" { Cfg::default() } else { Cfg::parse(get(4), get(5), get(6), get(7), "")? };
            let g = bridge::new_group(&self.net, get(0), get(1), get(2), get(3), cfg)?;
            return bridge::add_plan(&ctx(sh), &self.net, &g, self.session().as_deref()).map(Act::Confirm);
        }
        if tag == "none" {
            return Err("nothing here can save interface settings: install netplan, NetworkManager, systemd-networkd or ifupdown, or edit the configuration by hand".into());
        }
        if tag == "fw-set" {
            use crate::sys::fwpresets;
            let (listeners, conns) = crate::sys::net::sockets_both();
            let ssh = fwpresets::ssh_ports(&listeners, crate::sys::sshkeys::checked_connection(&conns).as_deref());
            let (title, wants) = if get(0) == LISTENING_SET {
                ("allow what listens now".to_string(), fwpresets::from_listening(&listeners, &ssh))
            } else {
                let p = fwpresets::PRESETS.iter().find(|p| p.title == get(0)).ok_or("choose a rule set")?;
                (p.title.to_string(), fwpresets::from_preset(p, &ssh))
            };
            let from = if get(1).trim().eq_ignore_ascii_case("any") { String::new() } else { get(1).trim().to_string() };
            let only = get(2) == "yes";
            let ssh_list = wants.iter().filter(|w| w.ssh).map(|w| format!("{}/tcp", w.port)).collect::<Vec<_>>().join(", ");
            let fields: Vec<Field> = wants.iter().filter(|w| !w.ssh).map(|w| Field::check(&format!("{}/{}", w.port, w.proto), w.on, &w.why)).collect();
            self.fw_set = Some((title.clone(), wants, from, only));
            if fields.is_empty() {
                // SSH only: nothing to tick
                let (t, w, f, o) = self.fw_set.clone().unwrap_or_default();
                return crate::sys::fwpresets::plan(&ctx(sh), &self.data.fw, &t, &w, &f, o, crate::util::systemd_timer()).map(Act::Confirm);
            }
            return Ok(Act::Form { title: format!(" {title}: SSH ({ssh_list}) always, and ticked "), tag: "fw-set-ports", fields });
        }
        if tag == "fw-set-ports" {
            let (title, mut wants, from, only) = self.fw_set.clone().ok_or("the rule set is gone: start again with p")?;
            for (i, w) in wants.iter_mut().filter(|w| !w.ssh).enumerate() {
                w.on = get(i) == "yes";
            }
            return crate::sys::fwpresets::plan(&ctx(sh), &self.data.fw, &title, &wants, &from, only, crate::util::systemd_timer()).map(Act::Confirm);
        }
        if tag == "rule_edit" {
            let tool = self.data.rules.as_ref().map(|(t, _)| t.clone()).unwrap_or_default();
            let old = self.editing_rule.clone().ok_or("the rule being edited is gone")?;
            let _ = tool;
            let c = ctx(sh);
            let new = crate::sys::firewall::rule_on(&c, &self.data.fw, get(0), get(1), get(2), get(3), get(4))?;
            if new.text == old.text {
                return Err("nothing changed".into());
            }
            return crate::sys::firewall::replace_plan(&c, &self.data.fw, &old, &new, crate::util::systemd_timer()).map(Act::Confirm);
        }
        if tag == "rule_raw" {
            let tool = self.data.rules.as_ref().map(|(t, _)| t.clone()).unwrap_or_default();
            let old = self.editing_rule.clone().ok_or("the rule being edited is gone")?;
            let new = manage::fw_raw_rule(&tool, get(0))?;
            if new.text == old.text {
                return Err("nothing changed".into());
            }
            return crate::sys::firewall::replace_plan(&ctx(sh), &self.data.fw, &old, &new, crate::util::systemd_timer()).map(Act::Confirm);
        }
        if tag == "rule" {
            let tool = self.data.rules.as_ref().map(|(t, _)| t.clone()).unwrap_or_default();
            let c = ctx(sh);
            let r = crate::sys::firewall::rule_on(&c, &self.data.fw, get(0), get(1), get(2), get(3), get(4))?;
            if self.data.rules.as_ref().is_ok_and(|(_, v)| v.iter().any(|x| x.text == r.text)) {
                return Err(format!("{tool} already has {}", r.text));
            }
            return crate::sys::firewall::rule_plan(&c, &self.data.fw, &r, true, crate::util::systemd_timer()).map(Act::Confirm);
        }
        let mut cfg = Cfg::parse(get(0), get(1), get(2), get(3), get(4))?.with_v6(get(5), get(6), get(7))?;
        let i = self.net.get(&self.target).cloned().ok_or_else(|| format!("{} is gone", self.target))?;
        // routes left as shown stay as they are
        let old = i.cfg.clone().unwrap_or_else(|| self.live_cfg(&i.name));
        cfg.routes = if get(8).trim() == routes_field(&old).trim() { old.routes.clone() } else { Some(ifaces::parse_routes(get(8))?) };
        let session = self.session();
        let c = ctx(sh);
        let mut plan = if tag == "add" { ifaces::add_plan(&c, &self.net, &i, &cfg, session.as_deref()) } else { ifaces::set_plan(&c, &self.net, &i, &cfg, session.as_deref()) }?;
        if ifaces::gateway_outside(&cfg) {
            plan.notes.push(format!("the gateway {} is outside the networks of the addresses: it needs an on-link route", cfg.gateway));
        }
        Ok(Act::Confirm(plan))
    }

    /// The editor closed: the resolver settings are written and checked like any configuration
    /// file; an interface's file goes through its tool (with the keep timer when it matters).
    fn edited(&mut self, path: &str, content: String, existed: bool, sh: &Shared) -> Act {
        let firewall = path.contains("nftables") || path.contains("iptables");
        if firewall || path == "/etc/resolv.conf" || path.starts_with("/etc/systemd/resolved.conf") {
            return Act::Confirm(crate::sys::confedit::plan(path, &content, existed));
        }
        let Some(i) = self.net.get(&self.target).cloned() else { return Act::warn(format!("{} is gone", self.target)) };
        Act::plan(ifaces::edit_plan(&ctx(sh), &self.net, &i, path, &content, existed, self.session().as_deref()))
    }

    /// The tabs.
    fn tabs(&self) -> &'static [&'static str] {
        &SUBS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.sub
    }

    /// Diagnose's pages sit under it in the sidebar.
    fn tab_depth(&self, i: usize) -> u8 {
        u8::from(i > DIAG && i < MON)
    }

    /// The answer to Diagnose's target question.
    fn input(&mut self, tag: &str, value: String, _sh: &Shared) -> Act {
        if tag.starts_with("nd-") { self.diag.input(tag, value) } else { Act::None }
    }

    /// Show tab `i`.
    fn set_tab(&mut self, i: usize, sh: &Shared) -> Act {
        self.sub = i;
        self.drill = None;
        if i >= CAP {
            self.cap.set_page(0);
            return Act::None;
        }
        if i >= MON {
            self.mon.set_page(i - MON, sh);
            return Act::None;
        }
        if i >= DIAG {
            self.diag.set_page(i - DIAG);
            return Act::None;
        }
        if self.sub == TRAFFIC {
            self.sample();
        }
        // the sockets and the firewall may not have been read for a while: what was read last shows
        // until the new answer is in (a load under way may be one without them)
        if matches!(i, 1 | 2 | 4 | 5 | FORWARDING) {
            self.load(sh);
        }
        self.table = TableView::default();
        self.text = TextPane::default();
        if i == TOOLS {
            self.text.set(crate::views::plain(&self.tool_out, FG));
            return Act::None;
        }
        if i == PROCS {
            self.ptree.get_or_insert_with(|| crate::views::ptree::ProcTree::new(crate::views::ptree::Scope::Network)).refresh();
            return Act::None;
        }
        self.rebuild();
        Act::None
    }

    /// Buttons: on Interfaces, what can be done to the selected one; on Routes & DNS, the files
    /// behind them.
    fn chips(&self) -> Vec<Chip> {
        if self.sub >= CAP {
            return self.cap.chips();
        }
        if self.sub >= MON {
            return self.mon.chips();
        }
        if self.sub >= DIAG {
            return self.diag.chips();
        }
        match self.sub {
            0 => vec![
                Chip::button("⚙ Settings… (Enter)", KeyCode::Enter),
                Chip::button("ℹ Info (i)", KeyCode::Char('i')),
                Chip::button("✎ Edit file (e)", KeyCode::Char('e')),
                Chip::button("▲ Up (u)", KeyCode::Char('u')),
                Chip::button("▼ Down (d)", KeyCode::Char('d')),
                Chip::button("⧉ Bridge or bond… (b)", KeyCode::Char('b')),
            ],
            3 => vec![Chip::button(format!("✎ DNS: {} (e)", dns_file()), KeyCode::Char('e')), Chip::button("✎ /etc/hosts (h)", KeyCode::Char('h')), Chip::button("✎ Routes: default route's interface file (r)", KeyCode::Char('r'))],
            5 => {
                let mut v = Vec::new();
                if !self.fw_managed {
                    // the interfaces: all (no interface named), then each, clicked by F1..F11
                    let s = &self.data.snap;
                    let n = |t: Option<&str>| crate::sys::fwrules::on_tab(&s.placed, t).iter().filter(|p| self.fw_auto || !p.automatic).count();
                    v.push(Chip::tab(1, format!("All interfaces {}", n(None)), KeyCode::F(1), self.fw_tab == 0));
                    for (i, t) in fw_tabs(s).iter().take(10).enumerate() {
                        v.push(Chip::tab(1, format!("{t} {}", n(Some(t))), KeyCode::F(i as u8 + 2), self.fw_tab == i + 1));
                    }
                    v.push(Chip::new("Automatic rules (a)", KeyCode::Char('a'), self.fw_auto));
                }
                v.push(Chip::new("Managed list (m)", KeyCode::Char('m'), self.fw_managed));
                v.extend([Chip::button("+ Add rule… (n)", KeyCode::Char('n')), Chip::button("✎ Edit rule… (e)", KeyCode::Char('e')), Chip::button("✕ Delete rule (x)", KeyCode::Char('x')), Chip::button("☰ Rule set… (p)", KeyCode::Char('p'))]);
                v
            }
            FORWARDING => vec![Chip::button("+ Port forward… (n)", KeyCode::Char('n')), Chip::button("⇄ Masquerade… (m)", KeyCode::Char('m')), Chip::button("✕ Take away (x)", KeyCode::Char('x')), Chip::button("↻ IP forwarding (f)", KeyCode::Char('f'))],
            TRAFFIC if self.drill.is_some() => vec![Chip::button("← All processes (Esc)", KeyCode::Char('b')), Chip::button("ⓘ Details (Enter)", KeyCode::Enter)],
            TRAFFIC => vec![Chip::button("ⓘ Process (Enter)", KeyCode::Enter), Chip::button("⤵ Connections (o)", KeyCode::Char('o'))],
            2 => vec![Chip::button("🔎 WHOIS (w)", KeyCode::Char('w')), Chip::button("🌐 GeoIP databases… (G)", KeyCode::Char('G'))],
            _ => Vec::new(),
        }
    }

    /// Why some of the tab's data or actions are missing.
    fn tab_note(&self, sh: &Shared) -> String {
        if self.sub >= CAP {
            return self.cap.note(sh.is_root);
        }
        if self.sub >= MON {
            return self.mon.note(sh.is_root);
        }
        if self.sub >= DIAG {
            return self.diag.note(sh.is_root);
        }
        match self.sub {
            0 if !self.net.pending.is_empty() => "changes are waiting in Proxmox VE: interfaces are locked",
            0 if !sh.is_root => "settings need root",
            1 | 2 | TRAFFIC if !sh.is_root => "processes of other users need root",
            TRAFFIC => "TCP only: UDP has no byte counters (shown as a socket count)",
            _ => "",
        }
        .to_string()
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        if self.sub >= CAP {
            return self.cap.hints();
        }
        if self.sub >= MON {
            return self.mon.hints();
        }
        if self.sub >= DIAG {
            return self.diag.hints();
        }
        match self.sub {
            0 => vec![("Enter", "settings"), ("i", "info"), ("e", "edit file"), ("x", "remove its configuration"), ("u/d", "up/down"), ("b", "new bridge or bond")],
            2 => vec![("w", "WHOIS of the remote end"), ("G", "GeoIP databases")],
            3 => vec![("e", "edit DNS settings"), ("h", "edit /etc/hosts"), ("r", "edit the routes' interface file")],
            4 => {
                let mut h = Vec::new();
                if self.data.fw.manager == crate::sys::firewall::Manager::None {
                    h.push(("s", "set up a firewall"));
                }
                if matches!(self.data.fw.manager, crate::sys::firewall::Manager::Nftables | crate::sys::firewall::Manager::Iptables) {
                    h.push(("e", "edit the ruleset file"));
                }
                if self.data.fw.manager != crate::sys::firewall::Manager::None {
                    h.push(("r", "rules: add, edit, delete"));
                }
                h
            }
            5 if self.fw_managed => vec![("n", "new rule"), ("e", "edit"), ("x", "delete"), ("p", "rule set: by task, or what listens"), ("m", "by interface")],
            5 => vec![("i/I", "interface"), ("n", "new rule here"), ("e", "edit"), ("x", "delete"), ("a", "automatic rules"), ("m", "managed list"), ("p", "rule set")],
            FORWARDING => vec![("n", "new port forward"), ("m", "masquerade out of an interface"), ("x", "take away"), ("f", "IP forwarding on/off"), ("i", "what is left alone")],
            TRAFFIC if self.drill.is_some() => vec![("Esc", "all processes"), ("Enter", "details")],
            TRAFFIC => {
                let mut h = vec![("Enter", "everything about it"), ("o", "its connections")];
                h.extend(crate::views::procpop::hints());
                h
            }
            TOOLS => vec![("f", "run a tool")],
            PROCS => self.ptree.as_ref().map(|t| t.hints()).unwrap_or_default(),
            _ => vec![],
        }
    }

    /// The table, for the / filter, in the table sub-views.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.sub >= CAP {
            return self.cap.table();
        }
        if self.sub >= MON {
            return self.mon.table();
        }
        if self.sub >= DIAG {
            return self.diag.table();
        }
        if self.sub == PROCS {
            return self.ptree.as_mut().map(|t| &mut t.table);
        }
        if self.is_table() { Some(&mut self.table) } else { None }
    }

    /// The text pane's every line, where the tab shown isn't a table.
    fn page_text(&mut self) -> Option<String> {
        if self.sub >= MON {
            return None;
        }
        if self.sub >= DIAG {
            return self.diag.page_text();
        }
        if self.table().is_some() {
            return None;
        }
        Some(self.text.plain()).filter(|t| !t.trim().is_empty())
    }
}

/// The routes as the form shows them; for routes the panel doesn't model, a word that says so
/// (left as it is, they stay).
fn routes_field(c: &Cfg) -> String {
    match &c.routes {
        Some(r) => ifaces::routes_text(r),
        None => "(kept: set in the file)".into(),
    }
}

impl Network {
    /// Keys of the Forwarding tab; None for keys it leaves to the table.
    fn nat_key(&mut self, k: KeyCode, sh: &Shared) -> Option<Act> {
        use crate::sys::nat;
        let d = &self.data;
        let n = &d.nat;
        let blocked = || Act::info(n.blocked.clone().unwrap_or_else(|| "the firewall's state is still loading".into()));
        Some(match k {
            KeyCode::Char('n') if n.blocked.is_some() || n.tool.is_empty() => blocked(),
            KeyCode::Char('n') => Act::Form {
                title: format!(" New port forward ({}) ", n.tool),
                tag: "nat-forward",
                fields: vec![
                    Field::choice("Protocol", "tcp", &["tcp", "udp"], "the connections' protocol"),
                    Field::new("Port", "", "the port connections arrive for, on this machine: 8080"),
                    Field::new("To", "", "ADDRESS:PORT of another machine (10.0.0.5:80), or :PORT on this one (:8000)"),
                    Field::new("Arriving on", "", if n.tool == "firewalld" { "leave empty: firewalld forwards for the zone" } else { "the interface they arrive on (eth0); empty for any" }),
                ],
            },
            KeyCode::Char('m') if n.blocked.is_some() || n.tool.is_empty() => blocked(),
            KeyCode::Char('m') => {
                // the default route's interface: the usual way out
                let out = d.routes.iter().find(|l| l.starts_with("default")).and_then(|l| l.split(" dev ").nth(1)).and_then(|r| r.split_whitespace().next()).unwrap_or("").to_string();
                Act::Form {
                    title: format!(" Masquerade ({}) ", n.tool),
                    tag: "nat-masq",
                    fields: vec![Field::new("Leaving through", if n.tool == "firewalld" { String::new() } else { out }, if n.tool == "firewalld" { "leave empty: firewalld masquerades the zone" } else { "the interface toward the Internet (the default route's)" })],
                }
            }
            KeyCode::Char('x') => {
                let i = self.table.selected().and_then(|r| r.key.strip_prefix('e').and_then(|x| x.parse::<usize>().ok()));
                match i.and_then(|i| n.entries.get(i).cloned()) {
                    Some(e) => {
                        let new: Vec<nat::Nat> = n.entries.iter().filter(|x| **x != e).cloned().collect();
                        Act::plan(nat::plan(&ctx(sh), &d.fw, n, &new, crate::util::systemd_timer()))
                    }
                    None => Act::info("select a port forward or a masquerade (rules not ctrlpanel's are left alone)"),
                }
            }
            KeyCode::Char('f') => Act::plan(nat::ip_forward_plan(&ctx(sh), n, !n.ip_forward)),
            KeyCode::Char('i') | KeyCode::Enter => {
                let mut lines = vec![heading("Forwarding"), Line::from(format!("  tool: {}{}", n.tool, if n.zone.is_empty() { String::new() } else { format!(" (zone {})", n.zone) })), Line::from(format!("  IPv4 forwarding: {}", if n.ip_forward { "on" } else { "off" }))];
                lines.extend(n.notes.iter().map(|x| Line::from(format!("  · {x}"))));
                if !n.others.is_empty() {
                    lines.push(Line::from(""));
                    lines.push(heading("NAT rules that aren't ctrlpanel's (left alone)"));
                    lines.extend(crate::views::plain(&n.others, MUTED));
                }
                Act::Detail("Forwarding".into(), lines)
            }
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keys of Rules say what they did where nothing on screen changes: no interface has rules of its own
    /// to step to, or no automatic rule to show.
    #[test]
    fn the_keys_of_rules_always_answer() {
        let sh = Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
        let mut n = Network { sub: 5, ..Default::default() };
        for c in ['i', 'I', 'a', 'a'] {
            assert!(matches!(n.key(KeyEvent::from(KeyCode::Char(c)), &sh), Act::Status(..)), "{c} does nothing");
        }
    }

    /// The refresh of Interfaces, which reads neither the sockets nor the firewall, leaves both as
    /// they were: it used to turn Forwarding to "IPv4 forwarding off" on a machine that forwards.
    #[test]
    fn a_light_refresh_keeps_what_it_didnt_read() {
        let sh = Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
        let mut n = Network::default();
        let sock = Listener { proto: "tcp".into(), local: "0.0.0.0:22".into(), remote: String::new(), state: "LISTEN".into(), process: "1/sshd".into(), port: 22, exposed: true };
        let load = |n: &mut Network, d: Data, sockets: bool, firewall: bool| {
            n.loader.start(move || (d, Got { sockets, firewall }));
            while n.loader.busy() {
                std::thread::sleep(std::time::Duration::from_millis(5));
                n.poll(&sh);
            }
        };
        let full = Data {
            listening: vec![sock.clone()],
            conns: vec![sock],
            nat: crate::sys::nat::State { ip_forward: true, tool: "ufw".into(), ..Default::default() },
            snap: crate::sys::fwrules::Snapshot { tabs: vec!["eth0".into()], ..Default::default() },
            rules: Err("why".into()),
            ..Default::default()
        };
        load(&mut n, full, true, true);
        load(&mut n, Data { routes: vec!["default via 10.0.0.1".into()], ..Default::default() }, false, false);
        assert_eq!((n.data.routes.len(), n.data.listening.len(), n.data.conns.len()), (1, 1, 1));
        assert!(n.data.nat.ip_forward && n.data.nat.tool == "ufw" && n.data.snap.tabs == ["eth0"]);
        assert_eq!(n.data.rules.as_ref().err().map(String::as_str), Some("why"));
        n.sub = FORWARDING;
        n.rebuild();
        assert_eq!(n.table.rows[0].cells[1], "on");
        // one that did read them replaces them
        load(&mut n, Data::default(), true, true);
        assert!(n.data.listening.is_empty() && !n.data.nat.ip_forward && n.data.rules.is_ok());
    }
}
