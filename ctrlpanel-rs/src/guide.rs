// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The guide to every page of the panel: docs/GUIDE.md, compiled in. A `## Section` heading starts a
//! section and a `### Page` heading one of its pages; the text under them is Markdown. The Help box
//! (`?`) opens with the text of the page on screen, `ctrlpanel guide` prints it, and the file reads as
//! a manual by itself. What the text names (manual pages, ATT&CK techniques, addresses) becomes the
//! box's references (see [`crate::refs`]).

use ratatui::text::Line;

/// The whole guide.
pub const TEXT: &str = include_str!("../docs/GUIDE.md");

/// The text under section `section`'s page `page` (empty: the section itself, which has no pages),
/// without its heading; empty when the guide has none.
pub fn text(section: &str, page: &str) -> String {
    let mut out = String::new();
    let (mut in_section, mut in_page) = (false, false);
    for l in TEXT.lines() {
        if let Some(h) = l.strip_prefix("## ") {
            in_section = h.trim() == section;
            in_page = in_section && page.is_empty();
        } else if let Some(h) = l.strip_prefix("### ") {
            in_page = in_section && h.trim() == page;
        } else if in_page {
            out.push_str(l);
            out.push('\n');
        }
    }
    out.trim().to_string()
}

/// [`text`], formatted for a box.
pub fn lines(section: &str, page: &str) -> Vec<Line<'static>> {
    let t = text(section, page);
    if t.is_empty() { Vec::new() } else { crate::md::render(&t) }
}

/// The sections and their pages, in the order written.
pub fn contents() -> Vec<(String, Vec<String>)> {
    let mut v: Vec<(String, Vec<String>)> = Vec::new();
    for l in TEXT.lines() {
        if let Some(h) = l.strip_prefix("## ") {
            v.push((h.trim().to_string(), Vec::new()));
        } else if let Some(h) = l.strip_prefix("### ")
            && let Some((_, pages)) = v.last_mut()
        {
            pages.push(h.trim().to_string());
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pages whose keys depend on what is on the machine (a profile, a disk, a running monitor), and
    /// the source that has them.
    const LATER: [(&str, &str); 8] = [
        ("Network › Firewall", include_str!("views/network.rs")),
        ("Network › Processes", include_str!("views/network.rs")),
        ("Network › History", include_str!("views/netmon.rs")),
        ("Storage › Disks", include_str!("views/disks.rs")),
        ("Storage › Disk health", include_str!("views/diskhealth.rs")),
        ("Security › AppArmor", include_str!("views/mac.rs")),
        ("Security › SELinux", include_str!("views/mac.rs")),
        ("Troubleshoot › History", include_str!("views/troubleshoot.rs")),
    ];

    /// A key the guide tells to press on a page works on that page: it is among the page's own keys or the
    /// panel's.
    #[test]
    fn the_guide_names_keys_that_exist() {
        let sh = crate::app::Shared { distro: crate::distro::detect(), is_root: true, dry_run: true, summary: Default::default(), notice: None };
        let mut wrong = Vec::new();
        for v in &mut crate::views::all(&sh) {
            let tabs: Vec<&str> = v.tabs().to_vec();
            for i in 0..tabs.len().max(1) {
                if !tabs.is_empty() {
                    v.set_tab(i, &sh);
                }
                let mut keys: Vec<String> = v.hints().iter().flat_map(|(k, _)| k.split(['/', ' ']).map(String::from).collect::<Vec<_>>()).collect();
                keys.extend(v.chips().iter().filter_map(|c| match c.key { ratatui::crossterm::event::KeyCode::Char(k) => Some(k.to_string()), _ => None }));
                let page = tabs.get(i).copied().unwrap_or("");
                // pages whose keys come with what they find on the machine: any key their source offers there
                let name = format!("{} › {page}", v.name());
                if let Some((_, src)) = LATER.iter().find(|(p, _)| *p == name) {
                    keys.extend(src.split("(\"").skip(1).filter_map(|s| s.split_once("\", \"")).flat_map(|(k, _)| k.split(['/', ' ']).map(String::from).collect::<Vec<_>>()));
                }
                let t = text(v.name(), page);
                let Some(d) = t.split("**Do.**").nth(1).map(|d| d.split("\n\n").next().unwrap_or("")) else { continue };
                for k in d.split('`').skip(1).step_by(2).filter(|k| k.chars().count() == 1 && *k != "/") {
                    if !keys.iter().any(|h| h == k) {
                        wrong.push(format!("{} › {page}: `{k}`, but the page's keys are {}", v.name(), keys.join(" ")));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "docs/GUIDE.md:\n  {}", wrong.join("\n  "));
    }

    /// Every page of every section has a guide that says something and names at least one reference,
    /// the guide has no page the panel lacks, and every address in it is one a click opens.
    #[test]
    fn every_page_has_a_guide() {
        let sh = crate::app::Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
        let mut pages: Vec<(String, Vec<String>)> = crate::views::all(&sh).iter().map(|v| (v.name().to_string(), v.tabs().iter().map(|t| t.to_string()).collect())).collect();
        let app = crate::sys::apps::App { id: "x".into(), title: "x".into(), package: String::new(), version: String::new(), units: vec![], profile: None, confs: vec![], dirs: vec![] };
        pages.push(("Apps".into(), crate::app::View::tabs(&crate::views::AppView::new(app)).iter().map(|t| t.to_string()).collect()));
        let mut wrong = Vec::new();
        for (s, tabs) in &pages {
            let tabs: Vec<&str> = if tabs.is_empty() { vec![""] } else { tabs.iter().map(String::as_str).collect() };
            for t in tabs {
                let g = text(s, t);
                let words = g.split_whitespace().count();
                if words < 35 {
                    wrong.push(format!("{s} › {t}: {words} words"));
                } else if crate::refs::find(&g, true).is_empty() {
                    wrong.push(format!("{s} › {t}: no reference"));
                }
            }
        }
        for (s, tabs) in contents() {
            match pages.iter().find(|(n, _)| *n == s) {
                None => wrong.push(format!("the guide has a section the panel hasn't: {s}")),
                Some((_, have)) => wrong.extend(tabs.iter().filter(|t| !have.contains(t)).map(|t| format!("the guide has a page the panel hasn't: {s} › {t}"))),
            }
        }
        for l in TEXT.lines() {
            for w in l.split("https://").skip(1) {
                let u = format!("https://{}", w.split([')', '>', ' ', '"']).next().unwrap_or("").trim_end_matches(['.', ',', ';']));
                if !crate::refs::trusted(&u) {
                    wrong.push(format!("not a documentation site of refs::HOSTS: {u}"));
                }
            }
        }
        assert!(wrong.is_empty(), "docs/GUIDE.md:\n  {}", wrong.join("\n  "));
    }
}
