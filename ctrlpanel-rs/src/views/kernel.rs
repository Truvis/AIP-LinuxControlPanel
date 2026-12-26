// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Kernel internals: version and command line, taint, security modules, lockdown, Secure
//! Boot, CPU vulnerability mitigations, loaded modules, what else could load and what decides
//! it, preload libraries and other loader hijacks, every sysctl, cgroups and boot time.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;
use ratatui::text::Line;

use crate::app::{Act, Field, Loader, Shared, View};
use crate::fsys::Root;
use crate::security::{self, Ctx};
use crate::sys::kernel::{self, Cgroup, Module};
use crate::sys::modules::{self as kmods, Inventory, Prov, Trust, UseState, Verdict};
use crate::sys::preload::{self, Hit, Level, Scan};
use crate::sys::rootscan;
use crate::sys::systemd;
use crate::ui::*;
use crate::util::{ellipsize, fmt_bytes, run, which};

/// The sub-views, cycled with v.
const SUBS: [&str; 8] = ["Overview", "Modules", "Could load", "Rootkit scan", "sysctl", "cgroups", "Boot", "Hardware"];
/// What the machine is: maker, firmware, CPU, memory, PCI and USB devices.
const HARDWARE: usize = 7;
/// Modules: the loaded modules. This and the constants below are SUBS indexes.
const LOADED: usize = 1;
/// Could load: every module that is loaded or could load, and what decides it.
const COULD: usize = 2;
/// Rootkit scan: preload libraries and other loader hijacks, and the kernel-level cross-views
/// (sys::rootscan).
const PRELOAD: usize = 3;
/// sysctl: every kernel parameter under /proc/sys.
const SYSCTL: usize = 4;
/// cgroups: the cgroup v2 tree.
const CGROUPS: usize = 5;

/// The quicker facts, loaded together in the background.
struct Data {
    /// Version, command line, taint, security modules, lockdown, Secure Boot and the like.
    summary: Vec<(String, String)>,
    /// CPU vulnerabilities and their mitigation state.
    vulns: Vec<(String, String)>,
    /// Loaded modules (/proc/modules).
    modules: Vec<Module>,
    /// Every sysctl and its value.
    sysctls: Vec<(String, String)>,
    /// Per sysctl: its default where one is known, and the value set at boot with its file.
    sysctl_info: std::collections::HashMap<String, SysctlInfo>,
    /// The cgroup v2 tree three levels deep, or why it can't be read.
    cgroups: Result<Vec<Cgroup>, String>,
    /// Boot time lines from systemd-analyze.
    boot: Vec<String>,
}

impl Default for Data {
    /// Nothing loaded yet (cgroups start as an empty Ok).
    fn default() -> Self {
        Data { summary: vec![], vulns: vec![], modules: vec![], sysctls: vec![], sysctl_info: Default::default(), cgroups: Ok(vec![]), boot: vec![] }
    }
}

/// What is known about a sysctl besides its value now.
#[derive(Clone, Debug, Default)]
struct SysctlInfo {
    /// The default, for the table: the documented kernel default (and systemd's value) for the
    /// settings Tuning knows, else the distribution's own sysctl.d value; empty when unknown.
    default: String,
    /// The values that count as default (to tell a changed value).
    defaults: Vec<String>,
    /// The value set at boot and the file that sets it.
    boot: Option<(String, String)>,
}

/// Defaults and boot values for every key: the kernel documentation (through Tuning's list),
/// the distribution's sysctl.d files, then what all sysctl.d files set at boot.
fn sysctl_info(family: crate::distro::Family, keys: &[(String, String)]) -> std::collections::HashMap<String, SysctlInfo> {
    use crate::sys::tuning::{KNOBS, Source};
    let ctx = Ctx::system(family);
    let all = security::SysctlBoot::read(&ctx, false);
    let vendor = security::SysctlBoot::read(&ctx, true);
    let first = |d: &str| d.split(" (").next().unwrap_or(d).trim().to_string();
    keys.iter()
        .map(|(k, _)| {
            let knob = KNOBS.iter().find(|n| matches!(n.source, Source::Sysctl(s) if s == k.as_str()));
            let mut info = SysctlInfo { boot: all.get(k), ..Default::default() };
            if let Some(n) = knob {
                info.default = if n.systemd.is_empty() { n.default.to_string() } else { format!("{} · systemd {}", n.default, n.systemd) };
                info.defaults = [first(n.default), n.systemd.to_string()].into_iter().filter(|v| !v.is_empty()).collect();
            } else if let Some((v, _)) = vendor.get(k) {
                info.default = format!("{v} (distro)");
                info.defaults = vec![v];
            }
            (k.clone(), info)
        })
        .collect()
}

/// The slower scans: every module file, every process's environment and memory map.
struct Integ {
    /// Every module that is loaded or could load, modprobe.d's rules, and what looks wrong.
    inv: Inventory,
    /// Preload libraries and other loader hijacks found in files and processes.
    scan: Scan,
    /// The rootkit scan's quick checks.
    rk: rootscan::Report,
    /// Every loaded module with where it came from and a verdict, worst first.
    prov: Vec<Prov>,
}

/// The Kernel section.
#[derive(Default)]
pub struct Kernel {
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The table of the table sub-views.
    table: TableView,
    /// The text of Overview and Boot.
    text: TextPane,
    /// Loads `Data` in the background.
    loader: Loader<Data>,
    /// The quicker facts, once loaded.
    data: Option<Data>,
    /// Runs the slower scans in the background.
    iloader: Loader<Integ>,
    /// The slower scans, once done.
    integ: Option<Integ>,
    /// Modules: the group shown (see GROUPS).
    group: usize,
    /// sysctl: the parameter the open form sets.
    sysctl_key: String,
    /// Rootkit scan: the deep scan (every PID and port, the packages), once run with S.
    deep: Option<rootscan::Report>,
    /// Runs the deep scan in the background.
    dloader: Loader<rootscan::Report>,
}

impl Kernel {
    /// The sysctl form: the plan that sets the value now (and at boot when kept).
    fn sysctl_form(&self, v: &[String], sh: &Shared) -> Result<Act, String> {
        let persist = v.get(1).is_some_and(|x| x == "yes");
        security::set_sysctl_plan(&Ctx::system(sh.distro.family), &self.sysctl_key, v.first().map(String::as_str).unwrap_or(""), persist).map(Act::Confirm)
    }
}

/// The Modules groups: chip label, title text, key. "Needs a look" is every verdict worse than
/// third-party (hidden, a rootkit's name, no known file, odd taint).
const GROUPS: [(&str, &str, char); 5] = [
    ("All", "every one, worst first", 'a'),
    ("⚠ Check", "need a look: hidden, rootkit names, unknown files, odd taint", 'n'),
    ("Third-party", "third-party, built outside the kernel tree", 't'),
    ("With Linux", "ship with Linux, built with the kernel", 'k'),
    ("Idle", "nothing uses them and they drive no device: candidates to unload (x) or block (b)", 'i'),
];

/// Whether a module is in group `g` (see GROUPS).
fn in_group(g: usize, p: &Prov) -> bool {
    match g {
        1 => p.trust < Trust::ThirdParty,
        2 => p.trust == Trust::ThirdParty,
        3 => p.trust == Trust::Kernel,
        4 => p.usage.state == UseState::Idle,
        _ => true,
    }
}

/// The USE column: the verdict, with the reference count when it holds one.
fn use_cell(p: &Prov, m: Option<&Module>) -> String {
    match (p.usage.state, m) {
        (UseState::InUse, Some(m)) if m.used > 0 => format!("in use ({})", m.used),
        (st, _) => st.label().to_string(),
    }
}

/// The WITH LINUX column: yes, no, or a question for the verdicts that need a look.
fn ships(t: Trust) -> &'static str {
    match t {
        Trust::Kernel => "yes",
        Trust::ThirdParty => "no",
        _ => "check",
    }
}

/// The first column for a finding: ALERT in red, review in yellow, nothing for information.
fn level_cell(l: Level) -> (String, Color) {
    match l {
        Level::Alert => ("ALERT".into(), RED),
        Level::Review => ("review".into(), YELLOW),
        Level::Info => (String::new(), FG),
    }
}

/// A finding as a table row; its note is searchable.
fn hit_row(key: String, h: &Hit) -> TRow {
    let (lv, c) = level_cell(h.level);
    TRow::new(key, vec![lv, h.kind.to_string(), h.place.clone(), h.what.clone()]).color(0, c).color(3, if h.level == Level::Info { FG } else { c }).search(h.note.clone())
}

/// The detail dialog for a finding.
fn hit_detail(h: &Hit) -> Act {
    let mut lines = vec![kv("Level", h.level.label(), level_cell(h.level).1), kv("Kind", h.kind, FG), kv("Where", h.place.clone(), FG), kv("What", h.what.clone(), FG), Line::from("")];
    lines.push(Line::from(h.note.clone()));
    Act::Detail(ellipsize(&h.place, 60), lines)
}

impl Kernel {
    /// Whether the current sub-view is a table (else a text pane).
    fn is_table(&self) -> bool {
        matches!(self.sub, LOADED..=CGROUPS)
    }

    /// The selected loaded module: its verdict and why, origin, package, file and taint.
    fn module_detail(&self) -> Act {
        let Some(row) = self.table.selected() else { return Act::None };
        let Some((g, p)) = self.integ.as_ref().and_then(|g| g.prov.iter().find(|p| p.name == row.key).map(|p| (g, p))) else {
            return self.module_detail_early(row);
        };
        let c = match p.trust.level() {
            Level::Alert => RED,
            Level::Review => YELLOW,
            Level::Info => FG,
        };
        let dir = g.inv.dir.clone().unwrap_or_default();
        let mut lines = vec![
            kv("Module", p.name.clone(), CYAN),
            kv("Verdict", p.trust.label(), c),
            kv("Why", p.why.clone(), FG),
            kv("Origin", p.origin.clone(), FG),
            kv("File", if p.path.is_empty() { "none for this kernel".into() } else { format!("{dir}/{}", p.path) }, FG),
            kv("Package", if p.package.is_empty() { "none found".into() } else { p.package.clone() }, FG),
            kv("Taint", if p.taint.is_empty() { "none".into() } else { format!("{} ({})", p.taint, kmods::taint_words(&p.taint)) }, if p.taint.is_empty() { FG } else { YELLOW }),
            kv("On disk since", if p.on_disk > 0 { format!("{}  (the file's change time: when it was written here)", crate::util::fmt_local(p.on_disk)) } else { "unknown".into() }, FG),
            kv("Modified", if p.modified > 0 { format!("{}  (packages keep the build's time)", crate::util::fmt_local(p.modified)) } else { "unknown".into() }, MUTED),
            kv("Package installed", if p.pkg_installed > 0 { crate::util::fmt_local(p.pkg_installed) } else if p.package.is_empty() { "not from a package".into() } else { "unknown".into() }, FG),
        ];
        // a packaged file that changed well after its package was installed: a reinstall, a
        // chmod or chown, or a replacement
        let u = &p.usage;
        lines.push(kv("Use", format!("{}{}", u.state.label(), match u.state {
            UseState::InUse => ": something holds it (a module, a mount, an open device, or network interfaces of its kind)",
            UseState::Device => ": bound to a device, so its hardware needs it",
            UseState::OnDemand => ": nothing uses it now, but the kernel loads this kind itself when a rule, cipher, file system or socket asks for it",
            UseState::Idle => ": nothing references it and it drives no device; unloading (x) is undone by modprobe, blocking (b) by unblocking. A device plugged in later may need it",
            UseState::Fixed => ": no refcnt file, so the kernel won't unload it",
        }), match u.state { UseState::Idle => YELLOW, _ => FG }));
        if let Some(r) = u.refcnt {
            lines.push(kv("References", r.to_string(), FG));
        }
        if !u.holders.is_empty() {
            lines.push(kv("Needed by", u.holders.join(", "), FG));
        }
        if !u.devices.is_empty() {
            lines.push(kv("Drives", u.devices.join(", "), FG));
        }
        if !u.mounts.is_empty() {
            lines.push(kv("Mounted at", u.mounts.join(", "), FG));
        }
        if !u.ifaces.is_empty() {
            lines.push(kv("Interfaces", format!("{} (its link kind: unloading the module deletes them)", u.ifaces.join(", ")), FG));
        }
        if !u.at_boot.is_empty() {
            lines.push(kv("Loaded at boot by", u.at_boot.clone(), FG));
        }
        if p.pkg_installed > 0 && p.on_disk > p.pkg_installed + 86_400 {
            lines.push(kv("Note", "the file changed after its package was installed: a reinstall, a permission change, or a replaced file (compare with the package: dpkg -V / rpm -V)", YELLOW));
        }
        lines.extend(self.tree_lines(&p.name, true));
        lines.extend([
            Line::from(""),
            Line::from("A rootkit-name match is weak on its own: those names are chosen at build time. Hiding, a file no package"),
            Line::from("installed and an unexplained taint are stronger signs. modinfo NAME shows the signer and the source."),
        ]);
        Act::Detail(p.name.clone(), lines)
    }

    /// Refill the current sub-view.
    fn rebuild(&mut self) {
        // Space marks modules for one action on all of them, in the two module tabs
        self.table.multi = matches!(self.sub, LOADED | COULD);
        // Hardware is read when the tab opens
        if self.sub == HARDWARE {
            return;
        }
        if matches!(self.sub, COULD | PRELOAD) {
            self.rebuild_integ();
            return;
        }
        let Some(d) = &self.data else { return };
        match self.sub {
            0 => {
                let mut lines = vec![heading("Kernel")];
                for (k, v) in &d.summary {
                    let c = match (k.as_str(), v.as_str()) {
                        ("Taint", "not tainted") => GREEN,
                        ("Taint", _) => YELLOW,
                        ("Secure Boot", "enabled") => GREEN,
                        ("Secure Boot", _) => YELLOW,
                        ("Lockdown", v) if v.contains("[none]") => YELLOW,
                        _ => FG,
                    };
                    lines.push(kvw(k, v.clone(), 18, c));
                }
                lines.push(Line::from(""));
                lines.push(heading("CPU vulnerabilities (from /sys/devices/system/cpu/vulnerabilities)"));
                for (k, v) in &d.vulns {
                    let c = if v.starts_with("Vulnerable") { RED } else if v.starts_with("Not affected") { GREEN } else { FG };
                    lines.push(kvw(k, v.clone(), 28, c));
                }
                self.text.set(lines);
            }
            // With the scan done: every loaded module (hidden ones too) with its verdict, origin and
            // package, worst first. Before it: what /proc/modules says.
            LOADED => match &self.integ {
                Some(g) => {
                    let rows = g
                        .prov
                        .iter()
                        .filter(|p| in_group(self.group, p))
                        .map(|p| {
                            let m: Option<&Module> = d.modules.iter().find(|m| m.name == p.name);
                            let c = match p.trust.level() {
                                Level::Alert => RED,
                                Level::Review => YELLOW,
                                Level::Info if p.trust == Trust::ThirdParty => CYAN,
                                Level::Info => GREEN,
                            };
                            TRow::new(
                                p.name.clone(),
                                vec![
                                    p.name.clone(),
                                    p.trust.label().to_string(),
                                    ships(p.trust).into(),
                                    p.kind.into(),
                                    p.origin.clone(),
                                    p.package.clone(),
                                    crate::util::fmt_local(p.on_disk).get(..10).unwrap_or("").to_string(),
                                    p.taint.clone(),
                                    m.map(|m| fmt_bytes(m.size)).unwrap_or_default(),
                                    use_cell(p, m),
                                    m.map(|m| m.by.clone()).unwrap_or_default(),
                                ],
                            )
                            .color(1, c)
                            .color(2, match p.trust { Trust::Kernel => GREEN, Trust::ThirdParty => CYAN, _ => YELLOW })
                            .color(3, MUTED)
                            .color(6, if p.pkg_installed > 0 && p.on_disk > p.pkg_installed + 86_400 { YELLOW } else { MUTED })
                            .color(7, if p.taint.is_empty() { FG } else { YELLOW })
                            .color(9, match p.usage.state { UseState::InUse | UseState::Device => GREEN, UseState::Idle => YELLOW, _ => MUTED })
                            .search(format!("{} {}", p.why, p.usage.state.label()))
                        })
                        .collect();
                    self.table.set_rows(rows);
                }
                None => self.table.set_rows(
                    d.modules
                        .iter()
                        .map(|m| TRow::new(m.name.clone(), vec![m.name.clone(), "checking…".into(), String::new(), String::new(), String::new(), String::new(), String::new(), m.taint.clone(), fmt_bytes(m.size), m.used.to_string(), m.by.clone()]).color(1, DIM).color(7, if m.taint.is_empty() { FG } else { YELLOW }))
                        .collect(),
                ),
            },
            SYSCTL => self.table.set_rows(
                d.sysctls
                    .iter()
                    .map(|(k, v)| {
                        let info = d.sysctl_info.get(k).cloned().unwrap_or_default();
                        let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
                        // a known default that the value now differs from is marked
                        let changed = !info.defaults.is_empty() && !info.defaults.iter().any(|x| norm(x) == norm(v));
                        let (boot, file) = info.boot.clone().unwrap_or_default();
                        let what = crate::sys::sysctl_docs::describe(k).map(|(d, _)| d).unwrap_or("");
                        TRow::new(k.clone(), vec![k.clone(), v.clone(), info.default.clone(), boot, file, what.to_string()])
                            .color(0, MUTED)
                            .color(5, MUTED)
                            .color(1, if changed { YELLOW } else if info.defaults.is_empty() { FG } else { GREEN })
                            .color(2, DIM)
                            .color(4, DIM)
                    })
                    .collect(),
            ),
            CGROUPS => match &d.cgroups {
                Ok(v) => self.table.set_rows(
                    v.iter()
                        .enumerate()
                        .map(|(i, c)| TRow::new(i.to_string(), vec![format!("{}{}", "  ".repeat(c.depth), c.path), fmt_bytes(c.memory), c.pids.to_string(), format!("{:.1}s", c.cpu_usec as f64 / 1e6)]))
                        .collect(),
                ),
                Err(e) => self.table.set_rows(vec![TRow::new("err", vec![e.clone()]).color(0, YELLOW)]),
            },
            _ => self.text.set(crate::views::plain(&d.boot, FG)),
        }
    }

    /// Refill Could load (findings, settings, modprobe.d lines, then every module) or Preload.
    /// Row keys carry a letter for the list a row came from (p, f, s, c, m) and its index there.
    fn rebuild_integ(&mut self) {
        let Some(g) = &self.integ else { return };
        let mut rows = Vec::new();
        if self.sub == PRELOAD {
            // the deep scan's results replace the quick ones once it has run
            let rk = self.deep.as_ref().unwrap_or(&g.rk);
            let mut all: Vec<(String, &Hit)> = g.scan.hits.iter().enumerate().map(|(i, h)| (format!("p{i}"), h)).collect();
            all.extend(rk.hits.iter().enumerate().map(|(i, h)| (format!("r{i}"), h)));
            all.sort_by_key(|(_, h)| h.level);
            for (k, h) in all {
                rows.push(hit_row(k, h));
            }
        } else {
            let inv = &g.inv;
            for (i, h) in inv.findings.iter().enumerate() {
                rows.push(hit_row(format!("f{i}"), h));
            }
            for (i, h) in inv.settings.iter().enumerate() {
                rows.push(hit_row(format!("s{i}"), h));
            }
            for (i, d) in inv.config.iter().enumerate() {
                let (lv, c) = match d.verdict {
                    // an install or remove line that runs a command instead of loading: a persistence and
                    // hijack spot, unless a same-named file earlier in the search path hides it
                    Some(Verdict::Runs) if d.shadowed_by.is_none() => ("ALERT".to_string(), RED),
                    _ => (String::new(), FG),
                };
                let mut detail = format!("{} {}", d.cmd, d.args);
                if let Some(v) = d.verdict {
                    detail.push_str(&format!("  ({})", v.label()));
                }
                if let Some(by) = &d.shadowed_by {
                    detail = format!("{detail}  [ignored: {by} has the same name]");
                }
                rows.push(TRow::new(format!("c{i}"), vec![lv, "modprobe.d".into(), d.module.clone(), detail]).color(0, c).color(3, if d.shadowed_by.is_some() { DIM } else { FG }).search(d.place()));
            }
            for (i, m) in inv.modules.iter().enumerate() {
                let mut detail = format!("{} · {}", m.state, m.origin);
                if !m.by.is_empty() {
                    detail.push_str(&format!(" · by {}", m.by));
                }
                if !m.at_boot.is_empty() {
                    detail.push_str(&format!(" · at boot ({})", m.at_boot));
                }
                let c = match m.state {
                    "loaded" => GREEN,
                    "blocked" | "blacklisted" => MUTED,
                    "built in" => DIM,
                    _ => FG,
                };
                rows.push(TRow::new(format!("m{i}"), vec![String::new(), "module".into(), m.name.clone(), detail]).color(3, c).search(m.path.clone()));
            }
        }
        self.table.set_rows(rows);
    }

    /// The module of the selected row, if it is a module row.
    fn selected_module(&self) -> Option<&kmods::Avail> {
        let key = self.table.selected()?.key.clone();
        let i: usize = key.strip_prefix('m')?.parse().ok()?;
        self.integ.as_ref()?.inv.modules.get(i)
    }

    /// The modules an action applies to: the marked rows, or the selected one. In Loaded the
    /// rows are keyed by name; in Could load only the module rows (m0, m1...) count. Loaded's are there
    /// before the scan of every module's file and package ends, and can be acted on then too.
    fn picked_modules(&self) -> Vec<kmods::Avail> {
        let g = self.integ.as_ref();
        self.table
            .picked()
            .iter()
            .filter_map(|k| match self.sub {
                LOADED => g.and_then(|g| g.inv.modules.iter().find(|m| m.name == *k)).cloned().or_else(|| Some(kmods::Avail { name: k.clone(), state: "loaded", origin: "", path: String::new(), indexed: false, by: String::new(), at_boot: String::new() })),
                _ => k.strip_prefix('m').and_then(|i| i.parse::<usize>().ok()).and_then(|i| g?.inv.modules.get(i)).cloned(),
            })
            .collect()
    }

    /// The network interfaces that go with each module: the scan knows the running kernel's module
    /// directory, and before it ends it is looked up.
    fn module_ifaces(&self, root: &Root) -> std::collections::BTreeMap<String, Vec<String>> {
        let dir = self.integ.as_ref().and_then(|g| g.inv.dir.clone()).or_else(|| kmods::module_dir(root, &kmods::release(root)));
        kmods::system_ifaces(root, dir.as_deref().unwrap_or(""))
    }

    /// A module's state for the tree lines: loaded, built in, blocked...; empty when unknown.
    fn mod_state(&self, name: &str) -> String {
        self.integ.as_ref().and_then(|g| g.inv.modules.iter().find(|m| m.name == name)).map(|m| m.state.to_string()).unwrap_or_default()
    }

    /// A loaded module's popup while the scan of every module's file and package still runs
    /// (minutes with rpm in a slow machine): what /proc/modules and modinfo tell now, the trees
    /// included, and that the verdict comes with the scan.
    fn module_detail_early(&self, row: &TRow) -> Act {
        let name = row.key.clone();
        let cell = |i: usize| row.cells.get(i).cloned().unwrap_or_default();
        let mut lines = vec![
            kv("Module", name.clone(), CYAN),
            kv("Verdict", "checking: each module's file and package are still being read (Enter again once its row has a verdict)", DIM),
            kv("Size", cell(8), FG),
            kv("References", cell(9), FG),
        ];
        if !cell(10).is_empty() {
            lines.push(kv("Needed by", cell(10), FG));
        }
        lines.extend(self.tree_lines(&name, true));
        Act::Detail(name, lines)
    }

    /// The Requires and Used by trees of a module, as popup lines.
    fn tree_lines(&self, name: &str, with_users: bool) -> Vec<Line<'static>> {
        let root = Root::default();
        let mut out = vec![Line::from(""), heading("Requires (modinfo depends; loaded first)")];
        let req = kmods::dep_tree(name, &kmods::requires, 6);
        if req.is_empty() {
            out.push(Line::from("  nothing"));
        }
        out.extend(kmods::tree_lines(&req, &|m| self.mod_state(m)).into_iter().map(|l| Line::from(format!("  {l}"))));
        let (pre, post) = kmods::softdeps(name);
        if !pre.is_empty() || !post.is_empty() {
            out.push(kv("Soft dependencies", format!("{}{}", if pre.is_empty() { String::new() } else { format!("before: {}  ", pre.join(", ")) }, if post.is_empty() { String::new() } else { format!("after: {}", post.join(", ")) }), MUTED));
        }
        if with_users {
            out.push(Line::from(""));
            out.push(heading("Used by (modules holding it: unloading it unloads these first)"));
            let users = kmods::dep_tree(name, &|m| kmods::holders(&root, m), 6);
            if users.is_empty() {
                out.push(Line::from("  no module"));
            }
            out.extend(kmods::tree_lines(&users, &|m| self.mod_state(m)).into_iter().map(|l| Line::from(format!("  {l}"))));
            let ifs = self.module_ifaces(&root);
            if let Some(v) = ifs.get(&kmods::norm(name)) {
                out.push(kv("Network interfaces", format!("{} (unloading the module deletes them)", v.join(", ")), YELLOW));
            }
        } else if let Some(dir) = self.integ.as_ref().and_then(|g| g.inv.dir.clone()) {
            let need = kmods::needed_by(&root, &dir, name);
            out.push(Line::from(""));
            out.push(heading("Needed by (modules.dep: these can't load while it is blocked)"));
            out.push(Line::from(if need.is_empty() { "  no module".to_string() } else { format!("  {}{}", need.iter().take(24).cloned().collect::<Vec<_>>().join(", "), if need.len() > 24 { format!(" and {} more", need.len() - 24) } else { String::new() }) }));
        }
        out
    }

    /// The form that adds a module: name (the selected one to start with), parameters, now, at
    /// every boot. Its help lists the parameters the module takes.
    fn add_form(&self) -> Act {
        let name = match self.sub {
            LOADED => self.table.selected().map(|r| r.key.clone()).unwrap_or_default(),
            _ => self.selected_module().map(|m| m.name.clone()).unwrap_or_default(),
        };
        let parms = kmods::params(&name);
        let help = if name.is_empty() {
            "KEY=VALUE words, separated by spaces".to_string()
        } else if parms.is_empty() {
            format!("{name} takes no parameters")
        } else {
            format!("KEY=VALUE, separated by spaces. {name} takes: {}", parms.iter().map(|(k, d)| format!("{k} ({d})")).collect::<Vec<_>>().join("; "))
        };
        Act::Form {
            title: " Add a kernel module ".into(),
            tag: "addmod",
            fields: vec![
                Field::new("Module", name, "a module of this kernel (modinfo NAME must find it)"),
                Field::new("Parameters", String::new(), &help),
                Field::check("Load now", true, "modprobe it now"),
                Field::check("Load at every boot", false, "/etc/modules-load.d, with the parameters kept in /etc/modprobe.d"),
            ],
        }
    }

    /// The add form was submitted: the plan.
    fn add_submit(&self, v: &[String]) -> Result<Act, String> {
        let name = kmods::norm(v.first().map(|s| s.trim()).unwrap_or(""));
        let a = kmods::Add { name: name.clone(), params: v.get(1).map(|s| s.split_whitespace().map(str::to_string).collect()).unwrap_or_default(), now: v.get(2).is_some_and(|x| x == "yes"), boot: v.get(3).is_some_and(|x| x == "yes") };
        let root = Root::default();
        let known = kmods::valid_name(&name) && run(&["modinfo", "--", &name]).ok();
        let dir = self.integ.as_ref().and_then(|g| g.inv.dir.clone()).unwrap_or_default();
        let builtin = !dir.is_empty() && kmods::builtin(&root, &dir).contains(&name);
        let loaded = kmods::proc_modules(&root).contains(&name);
        let at_boot = self.integ.as_ref().and_then(|g| g.inv.modules.iter().find(|m| m.name == name)).map(|m| m.at_boot.clone()).unwrap_or_default();
        kmods::add_plan(&root, &a, known, builtin, &kmods::params(&name), loaded, &at_boot).map(Act::Confirm)
    }

    /// Block, unblock, load or unload the picked modules (marks cleared: the action took them).
    fn act_on_picked(&mut self, what: char, sh: &Shared) -> Act {
        let picked = self.picked_modules();
        if picked.is_empty() {
            return Act::info("select a module row (Space marks several)");
        }
        let ctx = Ctx::system(sh.distro.family);
        let root = Root::default();
        let builtin: Vec<&str> = picked.iter().filter(|m| m.state == "built in").map(|m| m.name.as_str()).collect();
        let names: Vec<String> = picked.iter().filter(|m| m.state != "built in").map(|m| m.name.clone()).collect();
        if names.is_empty() {
            return Act::warn(format!("{} built into the kernel: modprobe can't load, unload or block {}", builtin.join(", "), if builtin.len() == 1 { "it" } else { "them" }));
        }
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let plan = match what {
            'b' => security::block_modules_plan(&ctx, &refs),
            'u' => security::unblock_modules_plan(&ctx, &refs),
            'x' => {
                let ifs = self.module_ifaces(&root);
                kmods::unload_tree_plan(&names, &|m| kmods::holders(&root, m), &|m| kmods::refcnt(&root, m), &|m| ifs.get(m).cloned().unwrap_or_default(), &|m| kmods::system_devices(&root, m), &kmods::requires)
            }
            _ => {
                let blocked: Vec<String> = picked.iter().filter(|m| m.state == "blocked" || m.state == "blacklisted").map(|m| format!("{} ({})", m.name, m.by)).collect();
                if !blocked.is_empty() {
                    return Act::warn(format!("blocked, unblock first: {}", blocked.join(", ")));
                }
                let todo: Vec<String> = picked.iter().filter(|m| m.state != "built in" && m.state != "loaded").map(|m| m.name.clone()).collect();
                if todo.is_empty() {
                    return Act::info("loaded already");
                }
                kmods::load_many_plan(&todo, &|m| kmods::proc_modules(&root).contains(m), &kmods::requires)
            }
        };
        self.table.marked.clear();
        let mut plan = plan;
        if let Ok(p) = &mut plan
            && !builtin.is_empty()
        {
            p.notes.push(format!("left out, built into the kernel: {}", builtin.join(", ")));
        }
        Act::plan(plan)
    }

    /// The detail dialog for the selected row of Could load or Preload; for a module also what
    /// modinfo says, its signature included.
    fn detail(&self) -> Act {
        let (Some(g), Some(row)) = (&self.integ, self.table.selected()) else { return Act::None };
        let (kind, idx) = row.key.split_at(1);
        let Ok(i) = idx.parse::<usize>() else { return Act::None };
        match kind {
            "p" => g.scan.hits.get(i).map_or(Act::None, hit_detail),
            "r" => self.deep.as_ref().unwrap_or(&g.rk).hits.get(i).map_or(Act::None, hit_detail),
            "f" => g.inv.findings.get(i).map_or(Act::None, hit_detail),
            "s" => g.inv.settings.get(i).map_or(Act::None, hit_detail),
            "c" => {
                let Some(d) = g.inv.config.get(i) else { return Act::None };
                let mut lines = vec![kv("Line", d.place(), FG), kv("Command", d.cmd.clone(), FG), kv("Module", d.module.clone(), FG), kv("Arguments", d.args.clone(), FG)];
                if let Some(v) = d.verdict {
                    lines.push(kv("Does", v.label(), if v == Verdict::Runs { RED } else { FG }));
                }
                if let Some(by) = &d.shadowed_by {
                    lines.push(kv("Ignored", format!("{by} has the same name and comes first"), YELLOW));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(match d.cmd.as_str() {
                    "install" => "modprobe runs this through /bin/sh instead of loading the module (modprobe.d(5)).",
                    "remove" => "modprobe -r runs this through /bin/sh instead of unloading the module.",
                    "blacklist" => "Stops loading through the module's aliases (automatic loads); modprobe NAME still loads it.",
                    "mask" => "Stops loading by name and by alias (kmod after 34).",
                    "alias" => "Another name for the module; the kernel asks for aliases when it needs a driver.",
                    "options" => "Parameters passed when the module loads.",
                    "softdep" | "weakdep" => "Modules to load before or after this one.",
                    _ => "",
                }));
                Act::Detail(d.place(), lines)
            }
            "m" => {
                let Some(m) = g.inv.modules.get(i) else { return Act::None };
                let mut lines = vec![kv("Module", m.name.clone(), FG), kv("State", m.state, FG), kv("Origin", m.origin, FG)];
                let full = match (&g.inv.dir, m.path.is_empty()) {
                    (Some(d), false) => format!("{d}/{}", m.path),
                    _ => String::new(),
                };
                if !full.is_empty() {
                    lines.push(kv("File", full.clone(), FG));
                    lines.push(kv("In modules.dep", if m.indexed { "yes" } else { "no: added by hand after depmod ran" }, if m.indexed { FG } else { YELLOW }));
                }
                if !m.by.is_empty() {
                    lines.push(kv("Blocked by", m.by.clone(), FG));
                }
                if !m.at_boot.is_empty() {
                    lines.push(kv("Loads at boot", m.at_boot.clone(), FG));
                }
                if which("modinfo") {
                    let arg = if full.is_empty() { m.name.as_str() } else { full.as_str() };
                    if let Some(info) = kmods::parse_modinfo(&run(&["modinfo", arg]).out).into_iter().next() {
                        lines.push(Line::from(""));
                        for k in ["description", "author", "license", "version", "depends", "vermagic", "signer", "sig_key", "sig_hashalgo"] {
                            if let Some(v) = info.get(k) {
                                lines.push(kv(k, v.clone(), FG));
                            }
                        }
                        if !info.contains_key("signer") && !full.is_empty() {
                            lines.push(kv("signer", "none: unsigned (loading it taints the kernel with E)", YELLOW));
                        }
                    }
                    if m.state != "built in" {
                        lines.extend(self.tree_lines(&m.name, m.state == "loaded"));
                    }
                }
                Act::Detail(m.name.clone(), lines)
            }
            _ => Act::None,
        }
    }
}

impl View for Kernel {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Kernel"
    }

    /// Load the quicker facts, and start the slower scans (systemd's environment included, for
    /// LD_PRELOAD set there).
    fn activate(&mut self, sh: &Shared) {
        let family = sh.distro.family;
        self.loader.start(move || {
            let sysctls = kernel::sysctls();
            let sysctl_info = sysctl_info(family, &sysctls);
            Data { summary: kernel::summary(), vulns: kernel::vulnerabilities(), modules: kernel::modules(), sysctls, sysctl_info, cgroups: kernel::cgroups(3), boot: systemd::boot_times() }
        });
        self.iloader.start(move || {
            let root = Root::default();
            let env = if which("systemctl") { Some(run(&["systemctl", "show-environment"])).filter(|o| o.ok()).map(|o| o.out) } else { None };
            let mut inv = kmods::with_provenance(&root, family, kmods::inventory(&root));
            let prov = std::mem::take(&mut inv.loaded);
            let rk = rootscan::quick(&crate::security::Ctx::system(family));
            Integ { inv, scan: preload::scan(&root, env.as_deref()), rk, prov }
        });
    }

    /// Take in finished loads and scans.
    fn poll(&mut self, _sh: &Shared) {
        if let Some(d) = self.loader.poll() {
            self.data = Some(d);
            self.rebuild();
        }
        if let Some(r) = self.dloader.poll() {
            self.deep = Some(r);
            if self.sub == PRELOAD {
                self.rebuild();
            }
        }
        if let Some(g) = self.iloader.poll() {
            self.integ = Some(g);
            if matches!(self.sub, LOADED | COULD | PRELOAD) {
                self.rebuild();
            }
        }
    }

    /// The sub-view tabs and the current table or text.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let body = area;
        let busy = |b: bool| if b { format!(" {}", spinner()) } else { String::new() };
        let title = format!("{}{}", SUBS[self.sub], busy(self.data.is_none()));
        let integ_cols = [Constraint::Length(7), Constraint::Length(12), Constraint::Percentage(34), Constraint::Min(30)];
        match self.sub {
            LOADED => self.table.render(
                f,
                body,
                &format!("Loaded modules: {} (Enter: why)", GROUPS[self.group].1),
                &["MODULE", "VERDICT", "WITH LINUX", "KIND", "ORIGIN", "PACKAGE", "ON DISK", "TAINT", "SIZE", "USE", "USED BY"],
                &[Constraint::Length(20), Constraint::Length(16), Constraint::Length(10), Constraint::Length(14), Constraint::Length(8), Constraint::Length(18), Constraint::Length(10), Constraint::Length(5), Constraint::Length(9), Constraint::Length(4), Constraint::Min(8)],
                true,
            ),
            COULD => {
                let t = match &self.integ {
                    Some(g) => format!("Kernel {}: problems, settings, modprobe.d, then every module that is loaded or could load (/ to search; Enter: details)", g.inv.release),
                    None => format!("Kernel modules{}", busy(true)),
                };
                self.table.render(f, body, &t, &["", "KIND", "WHERE / NAME", "DETAIL"], &integ_cols, true)
            }
            PRELOAD => {
                let depth = if self.dloader.busy() { format!(" · deep scan running{}", busy(true)) } else if self.deep.is_some() { " · deep scan done".into() } else { " · S: deep scan".into() };
                let t = match &self.integ {
                    Some(g) if g.scan.unreadable > 0 => format!("Rootkit scan: {} processes, {} not readable (run as root to see them){depth}", g.scan.processes, g.scan.unreadable),
                    Some(g) => format!("Rootkit scan: loader hijacks in {} processes, and the kernel's views compared (Enter: details · c: what was checked){depth}", g.scan.processes),
                    None => format!("Rootkit scan{}", busy(true)),
                };
                self.table.render(f, body, &t, &["", "KIND", "WHERE", "WHAT"], &integ_cols, true)
            }
            SYSCTL => self.table.render(
                f,
                body,
                "Kernel parameters: now, the default (kernel docs, or the distribution's sysctl.d), and what boot sets (Enter: change)",
                &["KEY", "NOW", "DEFAULT", "AT BOOT", "SET BY", "WHAT IT DOES"],
                &[Constraint::Length(36), Constraint::Length(14), Constraint::Length(16), Constraint::Length(9), Constraint::Length(16), Constraint::Min(24)],
                true,
            ),
            CGROUPS => self.table.render(f, body, "cgroup v2 (3 levels)", &["CGROUP", "MEMORY", "TASKS", "CPU TIME"], &[Constraint::Min(30), Constraint::Length(10), Constraint::Length(7), Constraint::Length(12)], true),
            _ => self.text.render(f, body, &title, true),
        }
    }

    /// v switches sub-view; Enter shows details; in Could load b blocks and u unblocks a module;
    /// in Preload o turns /etc/ld.so.preload off.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        match k.code {
            KeyCode::Enter if self.sub == LOADED => self.module_detail(),
            // f steps through the groups; each group's chip has its own key too
            KeyCode::Char(c @ ('f' | 'a' | 'n' | 't' | 'k' | 'i')) if self.sub == LOADED => {
                self.group = match c {
                    'f' => (self.group + 1) % GROUPS.len(),
                    _ => GROUPS.iter().position(|g| g.2 == c).unwrap_or(0),
                };
                self.rebuild();
                Act::None
            }
            KeyCode::Enter if matches!(self.sub, COULD | PRELOAD) => self.detail(),
            // a built-in module never goes through the module loader, so modprobe.d (and the
            // module_blacklist= parameter, which works in that loader) can't block it; the kernel's
            // documented switch for built-in code is initcall_blacklist=, which takes init function
            // names (kernel-parameters.txt)
            KeyCode::Char('b') if self.sub == COULD && self.table.marked.is_empty() && self.selected_module().is_some_and(|m| m.state == "built in") => {
                let n = self.selected_module().map(|m| m.name.clone()).unwrap_or_default();
                Act::warn(format!("{n} is built into the kernel: modprobe.d can't block it; initcall_blacklist= on the kernel command line can skip its init function (by function name, not module name)"))
            }
            // Space marks several; these act on the marked rows, or the selected one
            KeyCode::Char(c @ ('b' | 'u' | 'l')) if self.sub == COULD => self.act_on_picked(c, sh),
            KeyCode::Char(c @ ('b' | 'u' | 'x')) if self.sub == LOADED => self.act_on_picked(c, sh),
            KeyCode::Char('m') if matches!(self.sub, LOADED | COULD) => self.add_form(),
            KeyCode::Char('o') if self.sub == PRELOAD => Act::plan(preload::off_plan(&Root::default())),
            // the deep scan: every PID and port probed, the system's files against their packages
            KeyCode::Char('S') if self.sub == PRELOAD => {
                if !self.dloader.busy() {
                    let family = sh.distro.family;
                    self.dloader.start(move || rootscan::deep(&crate::security::Ctx::system(family)));
                }
                Act::info("deep scan started: every PID and port, and the system's files against their packages (a minute or so)")
            }
            KeyCode::Char('c') if self.sub == PRELOAD => {
                let Some(g) = &self.integ else { return Act::None };
                let rk = self.deep.as_ref().unwrap_or(&g.rk);
                let mut lines: Vec<Line<'static>> = rk.ran.iter().map(|r| kv(r.check, r.summary.clone(), FG)).collect();
                lines.push(Line::from(""));
                lines.push(Line::from("Each check compares two views of the same thing; a rootkit that filters one shows as the difference. A clean scan is evidence, not proof: a rootkit that hooks both views agrees with itself."));
                Act::Detail("What the rootkit scan checked".into(), lines)
            }
            // sysctl: a form for the selected parameter's new value, and whether it lasts
            KeyCode::Enter | KeyCode::Char('e') if self.sub == SYSCTL => {
                let Some(row) = self.table.selected() else { return Act::info("select a parameter to change it") };
                let (key, cur) = (row.key.clone(), row.cells.get(1).cloned().unwrap_or_default());
                let default = row.cells.get(2).cloned().filter(|d| !d.is_empty()).unwrap_or_else(|| "not known".into());
                let boot = match (row.cells.get(3), row.cells.get(4)) {
                    (Some(v), Some(f)) if !v.is_empty() => format!(" · at boot {v} ({f})"),
                    _ => String::new(),
                };
                self.sysctl_key = key.clone();
                Act::Form {
                    title: format!(" {key} "),
                    tag: "sysctl",
                    fields: vec![
                        Field::new("New value", cur.clone(), &{
                            let what = crate::sys::sysctl_docs::describe(&key).map(|(d, u)| format!("{d}. ({u}) ")).unwrap_or_default();
                            format!("{what}now {cur} · default {default}{boot}")
                        }),
                        Field::check("Keep after reboot", true, "also set at boot (/etc/sysctl.d)"),
                    ],
                }
            }
            // (Modules and Could load: b, u, x and l are handled above, for the marked rows or the
            // selected one; each is previewed and recorded, with its opposite as undo.)
            code => {
                if self.is_table() {
                    self.table.nav(code);
                } else {
                    self.text.nav(code);
                }
                Act::None
            }
        }
    }

    /// The tabs.
    fn tabs(&self) -> &'static [&'static str] {
        &SUBS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.sub
    }

    /// Show tab `i`.
    fn set_tab(&mut self, i: usize, _sh: &Shared) -> Act {
        self.sub = i;
        self.table = TableView::default();
        self.text = TextPane::default();
        if i == HARDWARE {
            self.text.set(crate::views::plain(&crate::sys::diag::hardware(), FG));
            return Act::None;
        }
        self.rebuild();
        Act::None
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            COULD => vec![("Enter", "details"), ("Space", "mark"), ("l", "load now"), ("b", "block"), ("u", "unblock"), ("m", "add module")],
            PRELOAD => {
                let mut v = vec![("Enter", "details"), ("S", "deep scan"), ("c", "what was checked")];
                // only where that file is: beside any other finding the button would look like its fix
                // (always in the tests, which compare the guide's keys with these)
                if cfg!(test) || std::path::Path::new(crate::sys::preload::PRELOAD_FILE).exists() {
                    v.push(("o", "turn ld.so.preload off"));
                }
                v
            }
            LOADED => vec![("Enter", "why and tree"), ("Space", "mark"), ("f", "next group"), ("b", "block"), ("u", "unblock"), ("x", "unload now"), ("m", "add module")],
            SYSCTL => vec![("Enter", "change value")],
            _ => vec![],
        }
    }

    /// The sysctl form was submitted.
    fn form(&mut self, tag: &str, values: Vec<String>, sh: &Shared) -> Result<Act, String> {
        match tag {
            "sysctl" => self.sysctl_form(&values, sh),
            "addmod" => self.add_submit(&values),
            _ => Ok(Act::None),
        }
    }

    /// Modules: a chip for each group (f steps through them), then the actions.
    fn chips(&self) -> Vec<Chip> {
        match self.sub {
            LOADED => {
                // one chip per group, with how many modules are in it
                let mut chips: Vec<Chip> = GROUPS
                    .iter()
                    .enumerate()
                    .map(|(i, (label, _, key))| {
                        let n = self.integ.as_ref().map(|g| g.prov.iter().filter(|p| in_group(i, p)).count());
                        Chip::tab(1, match n { Some(n) => format!("{label} {n}"), None => label.to_string() }, KeyCode::Char(*key), self.group == i)
                    })
                    .collect();
                chips.extend([Chip::button("⊘ Block", KeyCode::Char('b')), Chip::button("✓ Unblock", KeyCode::Char('u')), Chip::button("⏏ Unload", KeyCode::Char('x')), Chip::button("＋ Add", KeyCode::Char('m'))]);
                chips
            }
            COULD => vec![Chip::button("▶ Load now (l)", KeyCode::Char('l')), Chip::button("⊘ Block (b)", KeyCode::Char('b')), Chip::button("✓ Unblock (u)", KeyCode::Char('u')), Chip::button("＋ Add module (m)", KeyCode::Char('m'))],
            _ => Vec::new(),
        }
    }

    /// The table, for the / filter, in the table sub-views.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.is_table() { Some(&mut self.table) } else { None }
    }

    /// The text pane's every line, where the tab shown isn't a table.
    fn page_text(&mut self) -> Option<String> {
        if self.table().is_some() {
            return None;
        }
        Some(self.text.plain()).filter(|t| !t.trim().is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rows are there minutes before the scan ends on a slow machine: an action answered "select a
    /// module row" to rows that were marked.
    #[test]
    fn marked_modules_are_acted_on_before_the_scan_ends() {
        let mut k = Kernel { sub: LOADED, ..Default::default() };
        k.table.set_rows(["vxlan", "wireguard", "fat"].iter().map(|n| TRow::new(*n, vec![n.to_string()])).collect());
        k.table.marked.extend(["vxlan".to_string(), "wireguard".to_string()]);
        assert_eq!(k.picked_modules().iter().map(|m| (m.name.as_str(), m.state)).collect::<Vec<_>>(), [("vxlan", "loaded"), ("wireguard", "loaded")]);
        // the tab of modules that could load has no rows before it
        k.sub = COULD;
        assert!(k.picked_modules().is_empty());
    }

    #[test]
    fn early_module_popup_has_the_trees() {
        // before the scan of every module's file and package: the row /proc/modules gives
        let mut k = Kernel { sub: LOADED, ..Default::default() };
        let cells = ["udp_tunnel", "checking…", "", "", "", "", "", "", "40.0 KiB", "2", "vxlan, wireguard"];
        k.table.set_rows(vec![TRow::new("udp_tunnel", cells.iter().map(|c| c.to_string()).collect::<Vec<String>>())]);
        let Act::Detail(title, lines) = k.module_detail() else { panic!("no popup before the scan") };
        let text: String = lines.iter().flat_map(|l| l.spans.iter().map(|s| s.content.to_string())).collect::<Vec<_>>().join(" ");
        assert_eq!(title, "udp_tunnel");
        assert!(text.contains("Enter again once its row has a verdict"), "{text}");
        assert!(text.contains("vxlan, wireguard") && text.contains("40.0 KiB"), "{text}");
        assert!(text.contains("Requires (modinfo depends") && text.contains("Used by (modules holding it"), "{text}");
    }
}
