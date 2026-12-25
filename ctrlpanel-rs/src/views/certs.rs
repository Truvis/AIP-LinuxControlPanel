// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Security > Certificates: the TLS certificates this machine serves or keeps, soonest expiry
//! first, and the certificate authorities added to its trust store (see sys::certs).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};

use crate::app::{Act, Loader, Shared};
use crate::sys::certs::{self, Cert};
use crate::ui::*;

/// The Certificates tab.
#[derive(Default)]
pub struct Certs {
    /// The certificates, soonest expiry first.
    certs: Vec<Cert>,
    /// Finds them in the background (it probes listening ports).
    loader: Loader<Vec<Cert>>,
    /// The table.
    pub table: TableView,
    /// Loaded at least once.
    loaded: bool,
}

impl Certs {
    /// Look again, in the background.
    pub fn activate(&mut self, sh: &Shared) {
        if self.loader.fresh() {
            return;
        }
        let fam = sh.distro.family;
        self.loader.start(move || {
            let ports: Vec<u16> = crate::sys::net::sockets(true).iter().filter(|l| l.proto.starts_with("tcp")).map(|l| l.port).collect();
            certs::collect(fam, &ports)
        });
    }

    /// Take in a finished search.
    pub fn poll(&mut self) {
        if let Some(c) = self.loader.poll() {
            self.certs = c;
            self.loaded = true;
            self.rebuild();
        }
    }

    /// Refill the table: one row per certificate, the expiry coloured by how soon.
    fn rebuild(&mut self) {
        let now = crate::util::now_epoch() as i64;
        let rows = self
            .certs
            .iter()
            .map(|c| {
                let days = c.days_left(now);
                let dc = if days < 0 { RED } else if days < 21 { YELLOW } else { GREEN };
                let left = if c.expires == 0 { "?".to_string() } else if days < 0 { format!("expired {}d ago", -days) } else { format!("{days} days") };
                let chain = match &c.chain {
                    Ok(()) => "verifies".to_string(),
                    Err(e) => e.clone(),
                };
                let wher: Vec<String> = c.found.iter().map(|(p, w)| if p.starts_with("port ") { p.clone() } else { w.clone() }).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
                let key = c.fingerprint.clone();
                TRow::new(key, vec![crate::util::sanitize(&c.name), left, { let w: Vec<&str> = c.not_after.split_whitespace().collect(); if w.len() >= 4 { format!("{} {} {}", w[0], w[1], w[3]) } else { c.not_after.clone() } }, crate::util::sanitize(c.issuer.split(',').find_map(|p| p.strip_prefix("CN=").or_else(|| p.strip_prefix("O="))).unwrap_or(&c.issuer)), c.key.clone(), chain, wher.join(", ")])
                    .color(1, dc)
                    .color(5, if c.chain.is_ok() { GREEN } else { YELLOW })
                    .search(c.sans.join(" "))
            })
            .collect();
        self.table.set_rows(rows);
    }

    /// The table.
    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let title = if self.loader.busy() { format!("Certificates {}", spinner()) } else if !self.loaded { "Certificates (loading)".into() } else { "Certificates: served or kept here, soonest expiry first (Enter: details)".into() };
        self.table.render(
            f,
            area,
            &title,
            &["NAME", "LEFT", "EXPIRES", "ISSUER", "KEY", "CHAIN", "WHERE"],
            &[Constraint::Length(28), Constraint::Length(16), Constraint::Length(13), Constraint::Length(22), Constraint::Length(10), Constraint::Length(20), Constraint::Min(16)],
            true,
        );
    }

    /// The selected certificate.
    fn selected(&self) -> Option<&Cert> {
        let fp = self.table.selected()?.key.clone();
        self.certs.iter().find(|c| c.fingerprint == fp)
    }

    /// Enter: everything about it; n: trust a CA (a file path); x: stop trusting a CA added here.
    pub fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        match k.code {
            KeyCode::Enter => {
                let Some(c) = self.selected() else { return Act::None };
                let now = crate::util::now_epoch() as i64;
                let mut l = vec![heading("Certificate")];
                for (k, v) in [
                    ("Subject", c.subject.clone()),
                    ("Names", c.sans.join(", ")),
                    ("Issuer", c.issuer.clone()),
                    ("Expires", format!("{}  ({} days)", c.not_after, c.days_left(now))),
                    ("Key", c.key.clone()),
                    ("SHA-256", c.fingerprint.clone()),
                    ("CA", if c.ca { "yes: it can issue certificates".into() } else { "no".into() }),
                    ("Chain", match &c.chain {
                        Ok(()) => "verifies against this machine's trust store".into(),
                        Err(e) => e.clone(),
                    }),
                ] {
                    l.push(kv(k, crate::util::sanitize(&v), FG));
                }
                l.push(Line::from(""));
                l.push(heading("Where"));
                for (p, w) in &c.found {
                    l.push(Line::from(vec![Span::styled(format!("  {w:<24} "), fg(MUTED)), Span::styled(crate::util::sanitize(p), fg(FG))]));
                }
                if c.found.iter().any(|(_, w)| w == "Let's Encrypt") {
                    l.push(Line::from(""));
                    l.push(Line::from(Span::styled("  certbot renews it from its timer: systemctl list-timers certbot.timer; certbot renew --dry-run tests renewal", fg(DIM))));
                }
                Act::Detail(c.name.clone(), l)
            }
            KeyCode::Char('n') => Act::Input { title: "Trust a certificate authority", prompt: "Trust a certificate authority: the path of its certificate (PEM)".into(), initial: String::new(), tag: "trust-ca" },
            KeyCode::Char('x') => {
                let Some(c) = self.selected() else { return Act::None };
                match c.found.iter().find(|(_, w)| w.starts_with("trusted CA")) {
                    Some((path, _)) => Act::Confirm(certs::untrust_plan(sh.distro.family, path, &c.name)),
                    None => Act::warn("only a CA added to this machine's trust store can be removed here"),
                }
            }
            KeyCode::Char('r') => {
                self.activate(sh);
                Act::None
            }
            _ => Act::None,
        }
    }

    /// The path typed for n.
    pub fn input(&mut self, tag: &str, value: String, sh: &Shared) -> Act {
        if tag != "trust-ca" {
            return Act::None;
        }
        let path = value.trim();
        match certs::inspect(path) {
            Ok(c) => Act::plan(certs::trust_plan(sh.distro.family, path, &c)),
            Err(e) => Act::warn(e),
        }
    }

    /// The keys.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("Enter", "details"), ("n", "trust a CA"), ("x", "stop trusting"), ("r", "read again")]
    }
}
