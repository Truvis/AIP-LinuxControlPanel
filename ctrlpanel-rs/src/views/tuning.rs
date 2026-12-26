// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Tuning: the kernel settings people change most, in one list with the value now, the
//! default, what each does and where it is documented; suggestions for this machine, each
//! with the advice it follows; and profiles (built-in and saved) that set many at once. Every
//! change is previewed, recorded and can be rolled back. System settings is the same list for the
//! system's own services: SSH, passwords, the journal, power, DNS, updates (sys::sysset).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;
use ratatui::text::{Line, Span};

use crate::app::{Act, Field, Loader, Shared, View};
use crate::engine::{Plan, Step};
use crate::fsys::Root;
use crate::security::Ctx;
use crate::sys::sysset;
use crate::sys::tuning::{self as tn, Facts, Profile, Row, Suggestion, KNOBS};
use crate::ui::*;

/// The tabs.
const SUBS: [&str; 4] = ["Settings", "Suggestions", "Profiles", "System settings"];
/// The Settings tab's index in SUBS.
const SETTINGS: usize = 0;
/// The Suggestions tab's index in SUBS.
const SUGGEST: usize = 1;
/// The Profiles tab's index in SUBS.
const PROFILES: usize = 2;
/// The System settings tab's index in SUBS.
const SYSTEM: usize = 3;

/// What the section shows, read together in the background.
#[derive(Default)]
struct Data {
    /// Every setting with its value now.
    rows: Vec<Row>,
    /// What was found about this machine (programs, hardware), which the suggestions rest on.
    facts: Facts,
    /// The suggestions for this machine.
    suggestions: Vec<Suggestion>,
    /// The built-in and saved profiles.
    profiles: Vec<Profile>,
}

/// The Tuning section.
#[derive(Default)]
pub struct Tuning {
    /// Which tab is shown (SETTINGS, SUGGEST or PROFILES).
    sub: usize,
    /// The table of the tab shown.
    table: TableView,
    /// Reads `Data` in the background.
    loader: Loader<Data>,
    /// What was read last; None until the first read finishes.
    data: Option<Data>,
    /// Settings: only those changed from the default.
    changed_only: bool,
    /// The setting the open form changes.
    editing: Option<usize>,
    /// The profile the open form applies.
    applying: Option<usize>,
    /// The services' settings, read when their tab is first shown.
    system: Vec<sysset::Row>,
    system_job: Loader<Vec<sysset::Row>>,
    /// System settings: also those this system doesn't have.
    all: bool,
    /// The distribution family, for the context plans are built in (known once activated).
    family: Option<crate::distro::Family>,
}

/// A group's colour, so the list reads in bands.
fn group_color(g: &str) -> Color {
    match g {
        "Memory" => GREEN,
        "Limits" => YELLOW,
        "Network" => CYAN,
        "Security" => RED,
        "Crashes" => PURPLE,
        "SSH server" | "Encryption" => RED,
        "Passwords" | "Updates" => YELLOW,
        "Journal" | "Crash dumps" => PURPLE,
        "Power" => GREEN,
        "Names and time" => CYAN,
        _ => ACCENT,
    }
}

impl Tuning {
    /// The context plans are built in: the running system, as this distribution family.
    fn ctx(&self) -> Ctx {
        Ctx::system(self.family.unwrap_or(crate::distro::Family::Other))
    }

    /// The settings as last read (none before the first read).
    fn rows(&self) -> &[Row] {
        self.data.as_ref().map_or(&[], |d| d.rows.as_slice())
    }

    /// Refill the table for the tab shown.
    fn rebuild(&mut self) {
        if self.sub == SYSTEM {
            let rows = self
                .system
                .iter()
                .enumerate()
                .filter(|(_, r)| (self.all || r.value.is_some()) && (!self.changed_only || r.changed()))
                .map(|(n, r)| {
                    let i = r.item();
                    TRow::new(n.to_string(), vec![i.group.into(), i.name.into(), r.value.clone().unwrap_or_else(|| "not here".into()), r.default.clone(), if r.value.is_none() { r.note.clone() } else { i.about.into() }])
                        .color(0, group_color(i.group))
                        .color(2, if r.value.is_none() { DIM } else if r.changed() { YELLOW } else { GREEN })
                        .color(3, MUTED)
                        .color(4, MUTED)
                        .search(format!("{} {}", r.id, r.from))
                        .named(i.name)
                })
                .collect();
            self.table.set_rows(rows);
            return;
        }
        let Some(d) = &self.data else { return };
        let rows = match self.sub {
            SETTINGS => d
                .rows
                .iter()
                .enumerate()
                .filter(|(_, r)| !self.changed_only || r.changed())
                .map(|(pos, r)| {
                    let k = r.knob();
                    let now = r.value.clone().unwrap_or_else(|| "not here".into());
                    let boot = r.boot.as_ref().map(|(v, _)| v.clone()).unwrap_or_default();
                    // on a systemd system its value is the one in effect unless something else sets one
                    let default = if k.systemd.is_empty() { k.default.to_string() } else { format!("{} (systemd)", k.systemd) };
                    // keyed by position: a per-disk setting has a row per disk
                    TRow::new(pos.to_string(), vec![k.category.into(), r.label(), now, default, boot, k.about.into()])
                        .color(0, group_color(k.category))
                        .color(2, if r.value.is_none() { DIM } else if r.changed() { YELLOW } else { GREEN })
                        .color(3, MUTED)
                        .color(5, MUTED)
                        .search(format!("{} {}", k.place(), k.values))
                })
                .collect(),
            SUGGEST => d
                .suggestions
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let k = &KNOBS[s.knob];
                    let now = d.rows.iter().find(|r| r.knob == s.knob && r.dev == s.dev).and_then(|r| r.value.clone()).unwrap_or_default();
                    let name = s.dev.as_ref().map_or(k.name.to_string(), |dv| format!("{} ({dv})", k.name));
                    TRow::new(i.to_string(), vec![k.category.into(), name, now, s.want.clone(), s.why.clone()])
                        .color(0, group_color(k.category))
                        .color(2, YELLOW)
                        .color(3, GREEN)
                        .search(format!("{} {}", k.place(), s.source))
                })
                .collect(),
            _ => d
                .profiles
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let differ = p.values.iter().filter(|(k, v)| d.rows.iter().find(|r| r.knob == *k).is_some_and(|r| r.value.as_deref().is_some_and(|now| !tn::meets(now, v)))).count();
                    let kind = if p.path.is_some() { "saved" } else if p.name == tn::recommended(&d.facts) { "★ suggested" } else { "built-in" };
                    let here = p.values.iter().filter(|(k, _)| d.rows.iter().any(|r| r.knob == *k && r.value.is_some())).count();
                    let count = if here == p.values.len() { format!("{here} settings, {differ} differ") } else { format!("{here} of {} here, {differ} differ", p.values.len()) };
                    TRow::new(i.to_string(), vec![p.name.clone(), kind.into(), count, p.about.clone()])
                        .color(0, if differ == 0 { GREEN } else { FG })
                        .color(1, if p.path.is_some() { CYAN } else if kind.starts_with('★') { YELLOW } else { MUTED })
                        .color(2, if differ == 0 { GREEN } else { YELLOW })
                        .search(p.source.clone())
                })
                .collect(),
        };
        self.table.set_rows(rows);
    }

    /// The selected row's key: a position in the rows read, or a suggestion's or a profile's
    /// index, by tab.
    fn selected_index(&self) -> Option<usize> {
        self.table.selected().and_then(|r| r.key.parse().ok())
    }

    /// The form that changes one setting.
    fn setting_form(&mut self, pos: usize) -> Act {
        let Some(row) = self.rows().get(pos).cloned() else { return Act::None };
        let k = row.knob();
        let Some(now) = row.value.clone() else { return Act::info(format!("{} isn't on this system", k.name)) };
        self.editing = Some(pos);
        let hint = value_hint(&row, &now);
        let choices: Vec<&str> = row.choices.iter().map(String::as_str).collect();
        let place = row.dev.as_ref().map_or(k.place(), |d| k.place().replace('*', d));
        let mut fields = vec![if choices.is_empty() { Field::new("Value", now.clone(), &hint) } else { Field::choice("Value", &now, &choices, &hint) }];
        // a sysctl takes what its kernel takes, also off the list: a distribution's own level,
        // a bitmask the list doesn't spell out
        if !choices.is_empty() && matches!(k.source, tn::Source::Sysctl(_)) {
            fields.push(Field::new("Or another value", "", "used instead of the choice above when filled in; the kernel refuses a value it doesn't take, and then nothing is changed"));
        }
        fields.push(Field::check("Keep after reboot", true, "also set at boot (sysctl.d, tmpfiles.d or a udev rule)"));
        Act::Form { title: format!(" {} ({place}) ", row.label()), fields, tag: "tuning-set" }
    }

    /// Details: what a setting does, its values, default, the file that sets it at boot, the doc.
    fn setting_detail(&self, pos: usize) -> Act {
        let Some(row) = self.rows().get(pos) else { return Act::None };
        let k = row.knob();
        let mut lines = vec![
            kv("Setting", row.dev.as_ref().map_or(k.place(), |d| k.place().replace('*', d)), FG),
            kv("Now", row.value.clone().unwrap_or_else(|| "not on this system".into()), if row.changed() { YELLOW } else { GREEN }),
            kv("Kernel default", k.default, FG),
        ];
        if !k.systemd.is_empty() {
            lines.push(kv("systemd sets", k.systemd, FG));
        }
        lines.push(kv("At boot", row.boot.as_ref().map_or("nothing sets it".to_string(), |(v, f)| format!("{v} (from {f})")), FG));
        lines.push(Line::from(""));
        lines.push(Line::from(format!("{}.", crate::app::sentence(k.about))));
        let now = row.value.clone().unwrap_or_default();
        let listed = value_list(row, &now);
        if listed.is_empty() {
            if !row.choices.is_empty() {
                lines.push(kv("Takes", row.choices.join(", "), FG));
            }
            lines.push(Line::from(format!("Values: {}.", k.values)));
        } else {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Values", bold(FG))));
            for (v, m, on) in listed {
                lines.push(Line::from(vec![Span::styled(format!("{}{v:>10}  ", if on { "▸" } else { " " }), if on { bold(ACCENT) } else { fg(FG) }), Span::styled(m, fg(if on { FG } else { MUTED }))]));
            }
            if let Some(a) = tn::advice(k) {
                lines.push(Line::from(""));
                lines.push(Line::from(format!("When to change it: {a}.")));
            }
        }
        lines.push(Line::from(""));
        lines.push(kv("Documented", k.doc, CYAN));
        Act::Detail(row.label(), lines)
    }

    /// Read the services' settings again.
    fn read_system(&mut self) {
        let family = self.family.unwrap_or(crate::distro::Family::Other);
        if !self.system_job.busy() {
            self.system_job.start(move || sysset::read(&Ctx::system(family)));
        }
    }

    /// The form that changes a service's setting.
    fn system_form(&mut self, n: usize) -> Act {
        let Some(r) = self.system.get(n).cloned() else { return Act::None };
        let i = r.item();
        let Some(now) = r.value.clone() else { return Act::warn(format!("{}: {}", i.name, r.note)) };
        // something else decides it: said before a value is typed, not after
        if !r.held.is_empty() {
            return Act::warn(format!("{}: {}", i.name, r.held));
        }
        self.editing = Some(n);
        let mut hint = format!("now {now} · default {}\n{}.", if r.default.is_empty() { "not set" } else { &r.default }, crate::app::sentence(i.about));
        let field = match i.takes {
            sysset::Takes::One(list) => {
                let w = list.iter().map(|(v, _)| v.chars().count()).max().unwrap_or(1);
                for (v, m) in list.iter().filter(|(_, m)| !m.is_empty()) {
                    hint.push_str(&format!("\n {} {v:<w$}  {m}", if *v == now { "▸" } else { " " }));
                }
                Field::choice("Value", &now, &list.iter().map(|(v, _)| *v).collect::<Vec<_>>(), &hint)
            }
            t => {
                hint.push_str(&format!("\nTakes {}.", takes_words(t)));
                Field::new("Value", if r.from.is_empty() { String::new() } else { now }, &hint)
            }
        };
        Act::Form { title: i.name.into(), fields: vec![field], tag: "system-set" }
    }

    /// What a service's setting is, where it comes from, and what each value means.
    fn system_detail(&self, n: usize) -> Act {
        let Some(r) = self.system.get(n) else { return Act::None };
        let i = r.item();
        let mut l = vec![
            kv("Now", r.value.clone().unwrap_or_else(|| "not on this system".into()), if r.value.is_none() { DIM } else if r.changed() { YELLOW } else { GREEN }),
            kv("Default", if r.default.is_empty() { "not set".to_string() } else { r.default.clone() }, FG),
            kv("Set by", if r.from.is_empty() { "nothing: the default applies".to_string() } else { r.from.clone() }, FG),
            kv("Written as", format!("{} ({})", i.key, r.id), FG),
        ];
        if !r.note.is_empty() {
            l.push(kv("Note", r.note.clone(), YELLOW));
        }
        l.extend([Line::from(""), Line::from(format!("{}.", crate::app::sentence(i.about))), Line::from("")]);
        match i.takes {
            sysset::Takes::One(list) => {
                l.push(heading("Values"));
                let w = list.iter().map(|(v, _)| v.chars().count()).max().unwrap_or(1);
                for (v, m) in list {
                    let on = r.value.as_deref() == Some(*v);
                    l.push(Line::from(vec![Span::styled(format!(" {} {v:<w$}  ", if on { "▸" } else { " " }), if on { bold(ACCENT) } else { fg(FG) }), Span::styled(*m, fg(if on { FG } else { MUTED }))]));
                }
            }
            t => l.push(kv("Takes", takes_words(t), FG)),
        }
        l.extend([Line::from(""), kv("Documented", i.manual(), CYAN)]);
        Act::Detail(i.name.into(), l)
    }

    /// Profile `i` of the last read.
    fn profile(&self, i: usize) -> Option<&Profile> {
        self.data.as_ref().and_then(|d| d.profiles.get(i))
    }
}

impl View for Tuning {
    fn name(&self) -> &'static str {
        "Tuning"
    }

    fn busy(&self) -> bool {
        self.loader.busy() || self.system_job.busy()
    }

    fn activate(&mut self, sh: &Shared) {
        let family = sh.distro.family;
        self.family = Some(family);
        self.loader.start(move || {
            let ctx = Ctx::system(family);
            let rows = tn::read(&ctx);
            let facts = Facts::gather(&Root::default());
            let suggestions = tn::suggest(&rows, &facts);
            let profiles = tn::profiles(&ctx);
            Data { rows, facts, suggestions, profiles }
        });
        if self.sub == SYSTEM || !self.system.is_empty() {
            self.read_system();
        }
    }

    fn poll(&mut self, _sh: &Shared) {
        if let Some(d) = self.loader.poll() {
            self.data = Some(d);
            self.rebuild();
        }
        if let Some(v) = self.system_job.poll() {
            self.system = v;
            self.rebuild();
        }
    }

    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let busy = if self.loader.busy() { format!(" {}", spinner()) } else { String::new() };
        match self.sub {
            SETTINGS => self.table.render(
                f,
                area,
                &format!("Common kernel settings: now, the default, what each does (Enter: change · i: details){busy}"),
                &["GROUP", "SETTING", "NOW", "DEFAULT", "AT BOOT", "WHAT IT DOES"],
                &[Constraint::Length(8), Constraint::Length(26), Constraint::Length(13), Constraint::Length(18), Constraint::Length(9), Constraint::Min(20)],
                true,
            ),
            SUGGEST => {
                let n = self.data.as_ref().map_or(0, |d| d.suggestions.len());
                let title = if let Some(d) = self.data.as_ref().filter(|_| n == 0) {
                    let kind = if d.facts.virt.is_some() { "a VM or container" } else if d.facts.battery { "a laptop" } else if d.facts.graphical { "a desktop" } else { "a server" };
                    format!("Suggestions: nothing to suggest for {kind} running what runs here (rules cover Redis, PostgreSQL, MongoDB, Elasticsearch, OpenSearch, Kubernetes, IDEs, games, laptops, servers){busy}")
                } else { format!("Suggestions for this machine, each from the software's own advice (Enter: preview · a: all · i: source){busy}") };
                self.table.render(f, area, &title, &["GROUP", "SETTING", "NOW", "SUGGESTED", "WHY"], &[Constraint::Length(8), Constraint::Length(26), Constraint::Length(12), Constraint::Length(12), Constraint::Min(30)], true)
            }
            SYSTEM if self.system.is_empty() => placeholder(f, area, "Settings of the system's services", "Reading them…", MUTED),
            SYSTEM => {
                let busy = if self.system_job.busy() { format!(" {}", spinner()) } else { String::new() };
                self.table.render(
                    f,
                    area,
                    &format!("Settings of the system's services: now, the default, what each does (Enter: change · i: details){busy}"),
                    &["GROUP", "SETTING", "NOW", "DEFAULT", "WHAT IT DOES"],
                    &[Constraint::Length(15), Constraint::Length(30), Constraint::Length(18), Constraint::Length(18), Constraint::Min(24)],
                    true,
                )
            }
            _ => self.table.render(
                f,
                area,
                &format!("Profiles: many settings at once (Enter: apply · n: save current · e: edit · x: delete · i: values){busy}"),
                &["PROFILE", "KIND", "SETTINGS", "FOR"],
                &[Constraint::Length(24), Constraint::Length(12), Constraint::Length(24), Constraint::Min(30)],
                true,
            ),
        }
    }

    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        match (self.sub, k.code) {
            (SETTINGS, KeyCode::Enter | KeyCode::Char('e')) => match self.selected_index() {
                Some(i) => self.setting_form(i),
                None => Act::info("select a setting to change it"),
            },
            (SYSTEM, KeyCode::Enter | KeyCode::Char('e')) => match self.selected_index() {
                Some(i) => self.system_form(i),
                None => Act::info("select a setting to change it"),
            },
            (SYSTEM, KeyCode::Char('i')) => self.selected_index().map_or(Act::None, |i| self.system_detail(i)),
            (SYSTEM, KeyCode::Char('x')) => match self.selected_index().and_then(|i| self.system.get(i)) {
                Some(r) => Act::plan(sysset::plan(&self.ctx(), r, None)),
                None => Act::info("select a setting"),
            },
            (SYSTEM, KeyCode::Char('a')) => {
                self.all = !self.all;
                self.rebuild();
                Act::None
            }
            (SYSTEM, KeyCode::Char('r')) => {
                self.read_system();
                Act::work("reading again")
            }
            (SETTINGS, KeyCode::Char('i')) => self.selected_index().map_or(Act::None, |i| self.setting_detail(i)),
            // TCP buffers sized for a link, from any of the kernel's tabs
            (SETTINGS | SUGGEST | PROFILES, KeyCode::Char('b')) => Act::Form {
                title: " TCP buffers for a link (ESnet's cases) ".into(),
                fields: vec![
                    Field::new("Link speed (Mbit/s)", "10000", "the slowest link on the path, in megabits per second (1 Gbit/s is 1000)"),
                    Field::new("Round-trip time (ms)", "50", "ping the far end: the avg in rtt min/avg/max"),
                ],
                tag: "tuning-bdp",
            },
            (SETTINGS | SYSTEM, KeyCode::Char('c')) => {
                self.changed_only = !self.changed_only;
                self.rebuild();
                Act::None
            }
            (SUGGEST, KeyCode::Enter) => {
                let Some(s) = self.selected_index().and_then(|i| self.data.as_ref()?.suggestions.get(i).cloned()) else { return Act::info("nothing to suggest") };
                let name = s.dev.as_ref().map_or(KNOBS[s.knob].name.to_string(), |dv| format!("{} ({dv})", KNOBS[s.knob].name));
                Act::plan(tn::suggestions_plan(&self.ctx(), self.rows(), std::slice::from_ref(&s), &format!("Set {name} = {} (now and at boot)", s.want)))
            }
            (SUGGEST, KeyCode::Char('a')) => {
                let Some(d) = &self.data else { return Act::None };
                if d.suggestions.is_empty() {
                    return Act::info("nothing to suggest");
                }
                Act::plan(tn::suggestions_plan(&self.ctx(), &d.rows, &d.suggestions, &format!("Apply {} tuning suggestions (now and at boot)", d.suggestions.len())))
            }
            (SUGGEST, KeyCode::Char('i')) => {
                let Some(s) = self.selected_index().and_then(|i| self.data.as_ref()?.suggestions.get(i)) else { return Act::None };
                let Some(pos) = self.rows().iter().position(|r| r.knob == s.knob && r.dev == s.dev) else { return Act::None };
                let mut a = self.setting_detail(pos);
                if let Act::Detail(_, lines) = &mut a {
                    lines.insert(0, Line::from(""));
                    lines.insert(0, kv("Advice from", s.source.clone(), CYAN));
                    lines.insert(0, kv("Why", s.why.clone(), FG));
                    lines.insert(0, kv("Suggested", s.want.clone(), GREEN));
                }
                a
            }
            (PROFILES, KeyCode::Enter) => {
                let Some((i, p)) = self.selected_index().and_then(|i| self.profile(i).map(|p| (i, p.clone()))) else { return Act::info("select a profile to apply it") };
                self.applying = Some(i);
                Act::Form { title: format!(" Apply profile {} ", p.name), fields: vec![Field::check("Keep after reboot", true, &format!("{}; {} settings", p.about, p.values.len()))], tag: "tuning-apply" }
            }
            (PROFILES, KeyCode::Char('n')) => {
                if self.data.is_none() {
                    return Act::None;
                }
                Act::Form {
                    title: " Save the current values as a profile ".into(),
                    fields: vec![Field::new("Name", "", "letters, digits, - and _; saved in /etc/ctrlpanel/profiles"), Field::new("What it is for", "", "a line of description")],
                    tag: "tuning-save",
                }
            }
            (PROFILES, KeyCode::Char('e')) => match self.selected_index().and_then(|i| self.profile(i)) {
                Some(Profile { path: Some(p), .. }) => Act::Edit { path: p.clone(), initial: None },
                Some(p) => Act::info(format!("{} is built in: n saves the current values as a profile you can edit", p.name)),
                None => Act::info("select a profile"),
            },
            (PROFILES, KeyCode::Char('x')) => match self.selected_index().and_then(|i| self.profile(i)) {
                Some(Profile { path: Some(path), name, .. }) => {
                    let mut plan = Plan::new(format!("Delete tuning profile {name}"), "tuning");
                    plan.steps.push(Step::Remove { path: path.clone() });
                    Act::Confirm(plan)
                }
                Some(p) => Act::info(format!("{} is built in and can't be deleted", p.name)),
                None => Act::info("select a profile"),
            },
            (PROFILES, KeyCode::Char('i')) => {
                let Some(p) = self.selected_index().and_then(|i| self.profile(i)) else { return Act::None };
                let mut lines = vec![kv("For", p.about.clone(), FG)];
                if !p.source.is_empty() {
                    lines.push(kv("Values from", p.source.clone(), CYAN));
                }
                if let Some(path) = &p.path {
                    lines.push(kv("File", path.clone(), FG));
                }
                lines.push(Line::from(""));
                for (k, v) in &p.values {
                    let now = self.rows().iter().find(|r| r.knob == *k).and_then(|r| r.value.clone()).unwrap_or_else(|| "not here".into());
                    let same = tn::meets(&now, v);
                    lines.push(kvw(KNOBS[*k].name, format!("{v}   (now {now})"), 30, if same { GREEN } else { YELLOW }));
                }
                if !p.unknown.is_empty() {
                    lines.push(kv("Unknown", p.unknown.join(", "), YELLOW));
                }
                Act::Detail(format!("Profile {}", p.name), lines)
            }
            (_, code) => {
                self.table.nav(code);
                let _ = sh;
                Act::None
            }
        }
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            SETTINGS => vec![("Enter", "change"), ("i", "details"), ("c", "changed only"), ("b", "TCP buffers for a link")],
            SUGGEST => vec![("Enter", "preview"), ("a", "apply all"), ("i", "why")],
            SYSTEM => {
                let mut v = vec![("Enter", "change"), ("i", "details")];
                // offered where there is something to take back
                if self.selected_index().and_then(|i| self.system.get(i)).is_some_and(|r| r.ours) {
                    v.push(("x", "remove the panel's value"));
                }
                v.extend([("c", "changed only"), ("a", "also what isn't here"), ("r", "read again")]);
                v
            }
            _ => vec![("Enter", "apply"), ("n", "save current"), ("e", "edit"), ("x", "delete"), ("i", "values")],
        }
    }

    fn table(&mut self) -> Option<&mut TableView> {
        Some(&mut self.table)
    }

    fn tabs(&self) -> &'static [&'static str] {
        &SUBS
    }

    fn tab(&self) -> usize {
        self.sub
    }

    fn set_tab(&mut self, i: usize, _sh: &Shared) -> Act {
        self.sub = i;
        self.table = TableView::default();
        if i == SYSTEM && self.system.is_empty() {
            self.read_system();
        }
        self.rebuild();
        Act::None
    }

    fn tab_note(&self, _sh: &Shared) -> String {
        if self.sub == SYSTEM {
            return format!("{} changed · {} not on this system", self.system.iter().filter(|r| r.changed()).count(), self.system.iter().filter(|r| r.value.is_none()).count());
        }
        match &self.data {
            Some(d) => {
                let changed = d.rows.iter().filter(|r| r.changed()).count();
                format!("{changed} changed · {} suggested · {} profiles", d.suggestions.len(), d.profiles.len())
            }
            None => String::new(),
        }
    }

    fn chips(&self) -> Vec<Chip> {
        match self.sub {
            SETTINGS => vec![Chip::new("Changed only", KeyCode::Char('c'), self.changed_only), Chip::button("ⓘ Details", KeyCode::Char('i')), Chip::button("⇄ TCP buffers… (b)", KeyCode::Char('b'))],
            SYSTEM => vec![Chip::new("Changed only", KeyCode::Char('c'), self.changed_only), Chip::new("Also what isn't here", KeyCode::Char('a'), self.all), Chip::button("ⓘ Details", KeyCode::Char('i')), Chip::button("✗ Remove the panel's value", KeyCode::Char('x'))],
            SUGGEST => vec![Chip::button("▶ Preview", KeyCode::Enter), Chip::button("▶▶ Apply all", KeyCode::Char('a')), Chip::button("ⓘ Why", KeyCode::Char('i'))],
            _ => vec![
                Chip::button("▶ Apply", KeyCode::Enter),
                Chip::button("💾 Save current", KeyCode::Char('n')),
                Chip::button("✎ Edit", KeyCode::Char('e')),
                Chip::button("✗ Delete", KeyCode::Char('x')),
                Chip::button("ⓘ Values", KeyCode::Char('i')),
            ],
        }
    }

    fn form(&mut self, tag: &str, values: Vec<String>, _sh: &Shared) -> Result<Act, String> {
        let keep = |i: usize| values.get(i).is_some_and(|v| v == "yes");
        match tag {
            "system-set" => {
                let r = self.editing.and_then(|n| self.system.get(n)).ok_or("no setting")?;
                sysset::plan(&self.ctx(), r, Some(values.first().map_or("", String::as_str))).map(Act::Confirm)
            }
            "tuning-set" => {
                let pos = self.editing.ok_or("no setting")?;
                let row = self.rows().get(pos).cloned().ok_or("no setting")?;
                // Value, then (a sysctl with choices) Or another value, then Keep after reboot
                let (other, keep_at) = if values.len() == 3 { (values[1].trim(), 2) } else { ("", 1) };
                let value = if other.is_empty() { values.first().map(String::as_str).unwrap_or("") } else { other };
                tn::set_plan(&self.ctx(), &row, value, keep(keep_at)).map(Act::Confirm)
            }
            "tuning-bdp" => {
                let num = |i: usize| values.get(i).and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
                let (mbit, rtt) = (num(0), num(1));
                let (bdp, changes) = tn::bdp_changes(mbit, rtt)?;
                let mb = bdp as f64 / 1_048_576.0;
                if changes.is_empty() {
                    return Ok(Act::info(format!("{mbit} Mbit/s at {rtt} ms needs {mb:.1} MiB of buffer: the kernel's defaults (up to 6 MiB) already cover it")));
                }
                let pairs: Vec<(usize, String)> = changes.iter().filter_map(|(k, v)| tn::knob_by_id(k).map(|i| (i, v.clone()))).collect();
                let mut plan = tn::set_many_plan(&self.ctx(), self.rows(), &pairs, true, &format!("TCP buffers for {mbit} Mbit/s at {rtt} ms (bandwidth-delay product {mb:.0} MiB)"))?;
                plan.notes.push(format!("values from ESnet's host tuning cases ({})", tn::ESNET));
                Ok(Act::Confirm(plan))
            }
            "tuning-apply" => {
                let p = self.applying.and_then(|i| self.profile(i)).cloned().ok_or("no profile")?;
                tn::apply_profile_plan(&self.ctx(), self.rows(), &p, keep(0)).map(Act::Confirm)
            }
            "tuning-save" => {
                let name = values.first().cloned().unwrap_or_default();
                if self.data.as_ref().is_some_and(|d| d.profiles.iter().any(|p| p.name == name && p.path.is_none())) {
                    return Err(format!("{name} is a built-in profile's name: pick another"));
                }
                tn::save_profile_plan(self.rows(), &name, values.get(1).map(String::as_str).unwrap_or("")).map(Act::Confirm)
            }
            _ => Ok(Act::None),
        }
    }

    fn edited(&mut self, path: &str, content: String, existed: bool, _sh: &Shared) -> Act {
        Act::Confirm(crate::sys::confedit::plan(path, &content, existed))
    }

    fn badge(&self, _sh: &Shared) -> Option<(String, Color)> {
        let n = self.data.as_ref()?.suggestions.len();
        (n > 0).then(|| (n.to_string(), YELLOW))
    }
}

/// What a setting takes, in words.
pub fn takes_words(t: sysset::Takes) -> String {
    use sysset::Takes as T;
    match t {
        T::One(l) => format!("one of {}", l.iter().map(|x| x.0).collect::<Vec<_>>().join(", ")),
        T::Number(a, b) => format!("a number from {a} to {b}"),
        T::Time => "a time: 90s, 15min, 2h, 1month".into(),
        T::Size => "a size: 500M, 2G".into(),
        T::Addresses => "IP addresses, with spaces between them".into(),
        T::Hosts => "names or addresses, with spaces between them".into(),
        T::Clock => "a time of day: 02:00".into(),
        T::Octal => "octal digits: 027".into(),
        T::File => "a file's whole path, or none".into(),
    }
}

/// Every value a setting takes with what it means (from the kernel's documentation, and a
/// distribution's own levels), the value it has now marked; one it has that isn't listed is
/// listed too. Empty when nothing is known value by value.
fn value_list(row: &tn::Row, now: &str) -> Vec<(String, String, bool)> {
    let k = row.knob();
    let tn::Source::Sysctl(key) = k.source else { return Vec::new() };
    let levels = tn::levels(key);
    if levels.is_empty() {
        return Vec::new();
    }
    let mut v: Vec<(String, String, bool)> = levels.iter().map(|(val, m)| (val.to_string(), m.to_string(), *val == now)).collect();
    if !now.is_empty() && !levels.iter().any(|(val, _)| *val == now) {
        v.push((now.to_string(), "not in the kernel's documentation: this kernel's own (a distribution patch, or a bitmask's combination)".into(), true));
    }
    v
}

/// The form's hint for a setting's value: now and the defaults, every value with what it
/// means (the one it has now marked), and when to change it.
fn value_hint(row: &tn::Row, now: &str) -> String {
    let k = row.knob();
    let mut h = format!("now {now} · kernel default {}{}", k.default, if k.systemd.is_empty() { String::new() } else { format!(" · systemd sets {}", k.systemd) });
    let listed = value_list(row, now);
    if listed.is_empty() {
        h.push_str(&format!("\n{}", k.values));
        return h;
    }
    let w = listed.iter().map(|(v, _, _)| v.chars().count()).max().unwrap_or(1);
    for (v, m, on) in &listed {
        h.push_str(&format!("\n {} {v:>w$}  {m}", if *on { "▸" } else { " " }));
    }
    if let Some(a) = tn::advice(k) {
        h.push_str(&format!("\nWhen to change it: {a}"));
    }
    h
}
