//! Kernel internals: version and command line, taint, security modules, lockdown, Secure
//! Boot, CPU vulnerability mitigations, loaded modules, what else could load and what decides
//! it, preload libraries and other loader hijacks, every sysctl, cgroups and boot time.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Color;
use ratatui::text::Line;

use crate::app::{Act, Loader, Shared, View};
use crate::fsys::Root;
use crate::security::{self, Ctx};
use crate::sys::kernel::{self, Cgroup, Module};
use crate::sys::modules::{self as kmods, Inventory, Verdict};
use crate::sys::preload::{self, Hit, Level, Scan};
use crate::sys::systemd;
use crate::ui::*;
use crate::util::{ellipsize, fmt_bytes, run, which};

/// The sub-views, cycled with v.
const SUBS: [&str; 7] = ["Overview", "Modules", "Could load", "Preload", "sysctl", "cgroups", "Boot"];
/// Modules: the loaded modules. This and the constants below are SUBS indexes.
const LOADED: usize = 1;
/// Could load: every module that is loaded or could load, and what decides it.
const COULD: usize = 2;
/// Preload: preload libraries and other loader hijacks.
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
    /// The cgroup v2 tree three levels deep, or why it can't be read.
    cgroups: Result<Vec<Cgroup>, String>,
    /// Boot time lines from systemd-analyze.
    boot: Vec<String>,
}

impl Default for Data {
    /// Nothing loaded yet (cgroups start as an empty Ok).
    fn default() -> Self {
        Data { summary: vec![], vulns: vec![], modules: vec![], sysctls: vec![], cgroups: Ok(vec![]), boot: vec![] }
    }
}

/// The slower scans: every module file, every process's environment and memory map.
struct Integ {
    /// Every module that is loaded or could load, modprobe.d's rules, and what looks wrong.
    inv: Inventory,
    /// Preload libraries and other loader hijacks found in files and processes.
    scan: Scan,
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

    /// Refill the current sub-view.
    fn rebuild(&mut self) {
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
            LOADED => self.table.set_rows(
                d.modules
                    .iter()
                    .map(|m| TRow::new(m.name.clone(), vec![m.name.clone(), fmt_bytes(m.size), m.used.to_string(), m.by.clone(), m.taint.clone()]).color(4, if m.taint.is_empty() { FG } else { YELLOW }))
                    .collect(),
            ),
            SYSCTL => self.table.set_rows(d.sysctls.iter().map(|(k, v)| TRow::new(k.clone(), vec![k.clone(), v.clone()]).color(0, MUTED)).collect()),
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
            for (i, h) in g.scan.hits.iter().enumerate() {
                rows.push(hit_row(format!("p{i}"), h));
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

    /// The detail dialog for the selected row of Could load or Preload; for a module also what
    /// modinfo says, its signature included.
    fn detail(&self) -> Act {
        let (Some(g), Some(row)) = (&self.integ, self.table.selected()) else { return Act::None };
        let (kind, idx) = row.key.split_at(1);
        let Ok(i) = idx.parse::<usize>() else { return Act::None };
        match kind {
            "p" => g.scan.hits.get(i).map_or(Act::None, hit_detail),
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
    fn activate(&mut self, _sh: &Shared) {
        self.loader.start(|| Data {
            summary: kernel::summary(),
            vulns: kernel::vulnerabilities(),
            modules: kernel::modules(),
            sysctls: kernel::sysctls(),
            cgroups: kernel::cgroups(3),
            boot: systemd::boot_times(),
        });
        self.iloader.start(|| {
            let root = Root::default();
            let env = if which("systemctl") { Some(run(&["systemctl", "show-environment"])).filter(|o| o.ok()).map(|o| o.out) } else { None };
            Integ { inv: kmods::inventory(&root), scan: preload::scan(&root, env.as_deref()) }
        });
    }

    /// Take in finished loads and scans.
    fn poll(&mut self, _sh: &Shared) {
        if let Some(d) = self.loader.poll() {
            self.data = Some(d);
            self.rebuild();
        }
        if let Some(g) = self.iloader.poll() {
            self.integ = Some(g);
            if matches!(self.sub, COULD | PRELOAD) {
                self.rebuild();
            }
        }
    }

    /// The sub-view tabs and the current table or text.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let [t, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(area);
        crate::views::tabs(f, t, &SUBS, self.sub, "");
        let busy = |b: bool| if b { format!(" {}", spinner()) } else { String::new() };
        let title = format!("{}{}", SUBS[self.sub], busy(self.data.is_none()));
        let integ_cols = [Constraint::Length(7), Constraint::Length(12), Constraint::Percentage(34), Constraint::Min(30)];
        match self.sub {
            LOADED => self.table.render(f, body, "Loaded modules", &["MODULE", "SIZE", "USED", "USED BY", "TAINT"], &[Constraint::Length(24), Constraint::Length(10), Constraint::Length(5), Constraint::Min(20), Constraint::Length(8)], true),
            COULD => {
                let t = match &self.integ {
                    Some(g) => format!("Kernel {}: problems, settings, modprobe.d, then every module that is loaded or could load (/ to search; Enter: details)", g.inv.release),
                    None => format!("Kernel modules{}", busy(true)),
                };
                self.table.render(f, body, &t, &["", "KIND", "WHERE / NAME", "DETAIL"], &integ_cols, true)
            }
            PRELOAD => {
                let t = match &self.integ {
                    Some(g) if g.scan.unreadable > 0 => format!("Preload libraries and loader hijacks: {} processes, {} not readable (run as root to see them)", g.scan.processes, g.scan.unreadable),
                    Some(g) => format!("Preload libraries and loader hijacks: {} processes read (Enter: details)", g.scan.processes),
                    None => format!("Preload libraries and loader hijacks{}", busy(true)),
                };
                self.table.render(f, body, &t, &["", "KIND", "WHERE", "WHAT"], &integ_cols, true)
            }
            SYSCTL => self.table.render(f, body, "Kernel parameters (/proc/sys; / to search)", &["KEY", "VALUE"], &[Constraint::Percentage(55), Constraint::Percentage(45)], true),
            CGROUPS => self.table.render(f, body, "cgroup v2 (3 levels)", &["CGROUP", "MEMORY", "TASKS", "CPU TIME"], &[Constraint::Min(30), Constraint::Length(10), Constraint::Length(7), Constraint::Length(12)], true),
            _ => self.text.render(f, body, &title, true),
        }
    }

    /// v switches sub-view; Enter shows details; in Could load b blocks and u unblocks a module;
    /// in Preload o turns /etc/ld.so.preload off.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        match k.code {
            KeyCode::Char('v') => {
                self.sub = (self.sub + 1) % SUBS.len();
                self.table = TableView::default();
                self.text = TextPane::default();
                self.rebuild();
                Act::None
            }
            KeyCode::Enter if matches!(self.sub, COULD | PRELOAD) => self.detail(),
            KeyCode::Char('b') if self.sub == COULD => match self.selected_module() {
                // a built-in module never goes through the module loader, so modprobe.d can't block it.
                // Note: module_blacklist= works in that loader too; for built-in code the kernel documents
                // initcall_blacklist= (kernel-parameters), so this message names the wrong parameter.
                Some(m) if m.state == "built in" => Act::warn(format!("{} is built into the kernel: only module_blacklist= on the kernel command line can stop it", m.name)),
                Some(m) => {
                    let name = m.name.clone();
                    Act::plan(security::block_modules_plan(&Ctx::system(sh.distro.family), &[name.as_str()]))
                }
                None => Act::info("select a module row to block it"),
            },
            KeyCode::Char('u') if self.sub == COULD => match self.selected_module() {
                Some(m) => {
                    let name = m.name.clone();
                    Act::plan(security::unblock_module_plan(&Ctx::system(sh.distro.family), &name))
                }
                None => Act::info("select a module row to unblock it"),
            },
            KeyCode::Char('o') if self.sub == PRELOAD => Act::plan(preload::off_plan(&Root::default())),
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

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            COULD => vec![("v", "next view"), ("Enter", "details"), ("b", "block module"), ("u", "unblock")],
            PRELOAD => vec![("v", "next view"), ("Enter", "details"), ("o", "turn ld.so.preload off")],
            _ => vec![("v", "next view")],
        }
    }

    /// The table, for the / filter, in the table sub-views.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.is_table() { Some(&mut self.table) } else { None }
    }
}
