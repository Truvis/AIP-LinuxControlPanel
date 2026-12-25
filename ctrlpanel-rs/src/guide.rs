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

    /// Keys that a page offers only with something on the machine (a profile, a disk, sysstat), or on
    /// another view of it that a key opens: the page, that key as the guide names it (empty: the page as
    /// it opens), and the part of a source that lists the keys, from one text to the next.
    const LATER: [(&str, &str, &str, &str, &str); 13] = [
        ("Network › Firewall", "", include_str!("views/network.rs"), "4 => {\n                let mut h", "5 if self.fw_managed"),
        ("Network › Processes", "", include_str!("views/ptree.rs"), "pub fn hints", "\n    }"),
        ("Network › Processes", "", include_str!("views/procpop.rs"), "pub fn hints", "\n}"),
        ("Storage › Disks", "", include_str!("views/disks.rs"), "pub fn hints", "\n    }"),
        ("Storage › Disk health", "", include_str!("views/diskhealth.rs"), "pub fn hints", "\n    }"),
        ("Security › AppArmor", "", include_str!("views/mac.rs"), "(\"apparmor\", Page::Overview) => vec", "\n"),
        ("Security › AppArmor", "P", include_str!("views/mac.rs"), "(\"apparmor\", _) => vec", "\n"),
        ("Security › SELinux", "", include_str!("views/mac.rs"), "(\"selinux\", Page::Overview) => vec", "\n"),
        ("Security › SELinux", "", include_str!("views/mac.rs"), "\"selinux\" => &[(Page::Overview", "\n"),
        ("Security › SELinux", "B", include_str!("views/mac.rs"), "(\"selinux\", _) => vec", "\n"),
        ("Security › SELinux", "B", include_str!("views/mac.rs"), "\"selinux\" => &[(Page::Overview", "\n"),
        ("Security › SELinux", "P", include_str!("views/mac.rs"), "(\"selinux\", Page::Ports) => vec", "\n"),
        ("Troubleshoot › History", "", include_str!("views/troubleshoot.rs"), "HISTORY => match &self.hist", "None => vec!"),
    ];

    /// The keys in a list of a source's: `("e/d", "what they do")`, or a page's `'B')`.
    fn listed(src: &str, from: &str, to: &str) -> Vec<String> {
        let part = src.split_once(from).unwrap_or_else(|| panic!("{from:?} isn't in the source any more")).1;
        let part = part.split_once(to).unwrap_or_else(|| panic!("{to:?} doesn't follow {from:?}")).0;
        let hints = part.split("(\"").skip(1).filter_map(|s| s.split_once("\", ")).flat_map(|(k, _)| k.split(['/', ' ']));
        let pages = part.split(", '").skip(1).filter_map(|s| s.split_once("')")).map(|(k, _)| k);
        hints.chain(pages).filter(|k| !k.is_empty()).map(String::from).collect()
    }

    /// A key the guide tells to press on a page works on that page, as it opens or after the key named
    /// before it: it is among the page's own keys or the panel's. Enter is only promised where there is a
    /// row to open or a hint that says what it does, and a search with / where there is a list.
    #[test]
    fn the_guide_names_keys_that_exist() {
        let sh = crate::app::Shared { distro: crate::distro::detect(), is_root: true, dry_run: true, summary: Default::default(), notice: None };
        let app = crate::sys::apps::App { id: "x".into(), title: "x".into(), package: String::new(), version: String::new(), units: vec![], profile: None, confs: vec![], dirs: vec![] };
        let mut views = crate::views::all(&sh);
        views.push(Box::new(crate::views::AppView::new(app)));
        let mut wrong = Vec::new();
        for v in &mut views {
            let section = if v.name() == "App" { "Apps" } else { v.name() };
            let tabs: Vec<&str> = v.tabs().to_vec();
            for i in 0..tabs.len().max(1) {
                if !tabs.is_empty() {
                    v.set_tab(i, &sh);
                }
                let mut own: Vec<String> = v.hints().iter().flat_map(|(k, _)| k.split(['/', ' ']).map(String::from).collect::<Vec<_>>()).collect();
                own.extend(v.chips().iter().filter_map(|c| match c.key { ratatui::crossterm::event::KeyCode::Char(k) => Some(k.to_string()), _ => None }));
                // copy works on every page, and sorting on every list
                own.extend(["y", "<", ">"].map(String::from));
                let page = tabs.get(i).copied().unwrap_or("");
                let name = format!("{section} › {page}");
                let later = |key: &str| -> Vec<String> { LATER.iter().filter(|l| l.0 == name && l.1 == key).flat_map(|l| listed(l.2, l.3, l.4)).collect() };
                own.extend(later(""));
                let t = text(section, page);
                let Some(d) = t.split("**Do.**").nth(1).map(|d| d.split("\n\n").next().unwrap_or("")) else { continue };
                let mut keys = own.clone();
                for k in d.split('`').skip(1).step_by(2).filter(|k| k.chars().count() == 1) {
                    if k == "/" {
                        if v.table().is_none() {
                            wrong.push(format!("{name}: `/`, but there is no list to search"));
                        }
                        continue;
                    }
                    if !keys.iter().any(|h| h == k) {
                        wrong.push(format!("{name}: `{k}`, but the page's keys are {}", keys.join(" ")));
                    }
                    // a key that opens another view of the page: from here on that view's keys
                    let there = later(k);
                    if !there.is_empty() {
                        keys = [there, vec!["Enter".into()]].concat();
                    }
                }
                let opens = own.iter().any(|k| k == "Enter") || v.table().is_some();
                if d.contains("Enter ") && !d.contains("Enter there") && !opens {
                    wrong.push(format!("{name}: Enter, but the page has nothing it opens"));
                }
            }
        }
        assert!(wrong.is_empty(), "docs/GUIDE.md:\n  {}", wrong.join("\n  "));
        // and the check itself knows one page of a file from another
        let mac = include_str!("views/mac.rs");
        assert!(!listed(mac, "(\"apparmor\", Page::Overview) => vec", "\n").contains(&"d".to_string()));
        assert!(listed(mac, "(\"apparmor\", _) => vec", "\n").contains(&"d".to_string()));
    }

    /// Two promises the guide made that nothing kept: that a journald or auditd file is checked before it is
    /// saved, and that an alert runs a command.
    #[test]
    fn the_guide_promises_what_is_there() {
        let overview = text("Logs", "Overview");
        for (says, file, checked) in [("journald and auditd have no checker", "/etc/systemd/journald.conf", false), ("journald and auditd have no checker", "/etc/audit/auditd.conf", false), ("syslog and logrotate are checked", "/etc/rsyslog.conf", true), ("syslog and logrotate are checked", "/etc/logrotate.conf", true)] {
            assert!(overview.contains(says), "{overview}");
            assert_eq!(crate::sys::confedit::handling(file, |_| true).check.is_some(), checked, "{file}");
        }
        let alerts = text("Network", "Alerts");
        assert!(alerts.contains("journalctl -t ctrlpanel-netmon") && !crate::sys::netmon::DEFAULT_RULES.contains("command"), "{alerts}");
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
