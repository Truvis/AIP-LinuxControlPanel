// Copyright (c) 2026 TRUValue Information Security
// SPDX-License-Identifier: MIT

//! Security > Access control: SELinux's mode and booleans, or AppArmor's profiles, with the
//! everyday changes (see sys::mac).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};

use crate::app::{Act, Field, Loader};
use crate::sys::mac::{self, Mac};
use crate::ui::*;

/// The Access control tab.
#[derive(Default)]
pub struct MacView {
    /// What was read.
    mac: Option<Mac>,
    /// Reads it in the background (getsebool -a takes a moment).
    loader: Loader<Mac>,
    /// The table of booleans or profiles.
    pub table: TableView,
}

impl MacView {
    /// Read again.
    pub fn activate(&mut self) {
        if !self.loader.busy() {
            self.loader.start(mac::read);
        }
    }

    /// Take in what was read.
    pub fn poll(&mut self) {
        if let Some(m) = self.loader.poll() {
            let rows = m
                .rules
                .iter()
                .map(|r| {
                    let c = match r.state.as_str() {
                        "on" | "enforce" => GREEN,
                        "complain" => YELLOW,
                        "off" => DIM,
                        _ => FG,
                    };
                    TRow::new(r.name.clone(), vec![r.name.clone(), r.state.clone(), r.file.clone()]).color(1, c)
                })
                .collect();
            self.table.set_rows(rows);
            self.mac = Some(m);
        }
    }

    /// The table, or why there is nothing.
    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let Some(m) = &self.mac else {
            placeholder(f, area, "Access control", &format!("{} reading SELinux or AppArmor…", spinner()), MUTED);
            return;
        };
        match m.kind.as_str() {
            "selinux" => {
                let t = format!("SELinux: {} now, {} at boot · booleans (Enter or space: on/off · m: mode)", m.mode, if m.boot_mode.is_empty() { "?" } else { &m.boot_mode });
                self.table.render(f, area, &t, &["BOOLEAN", "STATE", ""], &[Constraint::Min(40), Constraint::Length(8), Constraint::Length(1)], true);
            }
            "apparmor" => self.table.render(f, area, "AppArmor profiles (c: complain · e: enforce)", &["PROFILE", "MODE", "FILE"], &[Constraint::Length(48), Constraint::Length(12), Constraint::Min(20)], true),
            _ => placeholder(f, area, "Access control", "neither SELinux nor AppArmor is active in this kernel", MUTED),
        }
    }

    /// SELinux: Enter or space flips a boolean, m sets the mode. AppArmor: c complain, e enforce.
    pub fn key(&mut self, k: KeyEvent) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        let Some(m) = &self.mac else { return Act::None };
        let sel = self.table.selected().map(|r| r.key.clone());
        let rule = sel.and_then(|n| m.rules.iter().find(|r| r.name == n).cloned());
        match (m.kind.as_str(), k.code) {
            ("selinux", KeyCode::Enter | KeyCode::Char(' ')) => match rule {
                Some(r) => Act::plan(mac::boolean_plan(&r.name, r.state != "on")),
                None => Act::None,
            },
            ("selinux", KeyCode::Char('m')) => {
                let cur = m.boot_mode.to_lowercase();
                Act::Form { title: " SELinux mode ".into(), tag: "selinux-mode", fields: vec![Field::choice("Mode", if cur == "permissive" { "permissive" } else { "enforcing" }, &["enforcing", "permissive"], "now and at boot; off for good is the selinux=0 kernel parameter (Startup > Boot)")] }
            }
            ("apparmor", KeyCode::Char('c')) => rule.map_or(Act::None, |r| Act::plan(mac::profile_plan(&r, false))),
            ("apparmor", KeyCode::Char('e')) => rule.map_or(Act::None, |r| Act::plan(mac::profile_plan(&r, true))),
            _ => Act::None,
        }
    }

    /// The mode chosen.
    pub fn form(&mut self, tag: &str, v: &[String]) -> Result<Act, String> {
        if tag != "selinux-mode" {
            return Ok(Act::None);
        }
        let now = self.mac.as_ref().map(|m| m.mode.clone()).unwrap_or_default();
        mac::mode_plan(&now, &crate::util::read("/etc/selinux/config"), v.first().map_or("", String::as_str)).map(Act::Confirm)
    }

    /// The keys.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.mac.as_ref().map(|m| m.kind.as_str()) {
            Some("selinux") => vec![("Enter/space", "boolean on/off"), ("m", "mode")],
            Some("apparmor") => vec![("c", "complain"), ("e", "enforce")],
            _ => vec![],
        }
    }
}
