// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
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
    /// SELinux: the port labels are shown instead of the booleans (P switches).
    ports_view: bool,
    /// The port labels, once read.
    ports: Option<Result<Vec<mac::PortLabel>, String>>,
    /// Reads them in the background (semanage takes a second or two).
    port_loader: Loader<Result<Vec<mac::PortLabel>, String>>,
    /// The ports table.
    port_table: TableView,
}

impl MacView {
    /// Read again.
    pub fn activate(&mut self) {
        if !self.loader.busy() {
            self.loader.start(mac::read);
        }
        // the port labels too, when they are shown (after a change, say)
        if self.ports_view && !self.port_loader.busy() {
            self.port_loader.start(mac::ports);
        }
    }

    /// The table shown: the port labels or the booleans and profiles (for the / filter).
    pub fn table_mut(&mut self) -> &mut TableView {
        if self.ports_view { &mut self.port_table } else { &mut self.table }
    }

    /// Take in what was read.
    pub fn poll(&mut self) {
        if let Some(r) = self.port_loader.poll() {
            let rows = match &r {
                Ok(v) => v.iter().enumerate().map(|(i, l)| TRow::new(i.to_string(), vec![l.ty.clone(), l.proto.clone(), l.ports.clone(), l.local.clone()]).color(3, YELLOW)).collect(),
                Err(e) => vec![TRow::new("err", vec![e.clone()]).color(0, DIM)],
            };
            self.port_table.set_rows(rows);
            self.ports = Some(r);
        }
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
            "selinux" if self.ports_view => {
                let t = if self.port_loader.busy() { format!("SELinux port labels {} reading semanage", spinner()) } else { "SELinux port labels (n: label a port · x: remove a local one · P: booleans)".into() };
                self.port_table.render(f, area, &t, &["TYPE", "PROTO", "PORTS", "LOCAL"], &[Constraint::Length(34), Constraint::Length(6), Constraint::Min(30), Constraint::Length(16)], true);
            }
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
        let selinux = self.mac.as_ref().is_some_and(|m| m.kind == "selinux");
        // P: the port labels instead of the booleans, and back
        if selinux && k.code == KeyCode::Char('P') {
            self.ports_view = !self.ports_view;
            if self.ports_view && self.ports.is_none() && !self.port_loader.busy() {
                self.port_loader.start(mac::ports);
            }
            return Act::None;
        }
        if selinux && self.ports_view {
            if self.port_table.nav(k.code) {
                return Act::None;
            }
            let labels: Vec<mac::PortLabel> = self.ports.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default();
            let sel = self.port_table.selected().and_then(|r| r.key.parse::<usize>().ok()).and_then(|i| labels.get(i).cloned());
            return match k.code {
                KeyCode::Char('n') => Act::Form {
                    title: " Label a port for SELinux ".into(),
                    tag: "selinux-port",
                    fields: vec![
                        Field::new("Type", sel.as_ref().map(|l| l.ty.clone()).unwrap_or_else(|| "http_port_t".into()), "the port type a service is confined to: http_port_t, ssh_port_t, postgresql_port_t..."),
                        Field::choice("Protocol", "tcp", &["tcp", "udp", "dccp", "sctp"], "the transport protocol"),
                        Field::new("Port", "", "a number or a range, such as 8443 or 8080-8089"),
                    ],
                },
                KeyCode::Char('x') => match sel {
                    Some(l) if !l.local.is_empty() => {
                        // a type may have several local ports: the first is offered
                        let port = l.local.split(',').next().unwrap_or("").trim().to_string();
                        Act::plan(mac::port_plan(&labels, &l.ty, &l.proto, &port, false))
                    }
                    Some(_) => Act::info("that label is the policy's own: only local labels can be removed"),
                    None => Act::None,
                },
                _ => Act::None,
            };
        }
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
        if tag == "selinux-port" {
            let labels: Vec<mac::PortLabel> = self.ports.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default();
            let get = |i: usize| v.get(i).map(String::as_str).unwrap_or("");
            // the list is read again after the change
            self.ports = None;
            return mac::port_plan(&labels, get(0), get(1), get(2), true).map(Act::Confirm);
        }
        if tag != "selinux-mode" {
            return Ok(Act::None);
        }
        let now = self.mac.as_ref().map(|m| m.mode.clone()).unwrap_or_default();
        mac::mode_plan(&now, &crate::util::read("/etc/selinux/config"), v.first().map_or("", String::as_str)).map(Act::Confirm)
    }

    /// The keys.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.mac.as_ref().map(|m| m.kind.as_str()) {
            Some("selinux") if self.ports_view => vec![("n", "label a port"), ("x", "remove a local label"), ("P", "booleans")],
            Some("selinux") => vec![("Enter/space", "boolean on/off"), ("m", "mode"), ("P", "port labels")],
            Some("apparmor") => vec![("c", "complain"), ("e", "enforce")],
            _ => vec![],
        }
    }
}
