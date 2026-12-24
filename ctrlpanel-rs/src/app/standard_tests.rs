// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The panel's one standard for keys, buttons and boxes, held by every page. What it says is in
//! docs/UI-STANDARD.md; tests/e2e/popup_audit.py checks the boxes themselves on a real system.

use super::*;

/// The key bar's items for every page of every section, as (page, key, label).
fn bars() -> Vec<(String, Vec<(String, String)>)> {
    let mut out = Vec::new();
    for root in [true, false] {
        let sh = Shared { distro: crate::distro::detect(), is_root: root, dry_run: true, summary: Default::default(), notice: None };
        let app = crate::sys::apps::App { id: "x".into(), title: "x".into(), package: String::new(), version: String::new(), units: vec![], profile: None, confs: vec![], dirs: vec![] };
        let mut views = crate::views::all(&sh);
        views.push(Box::new(crate::views::AppView::new(app)));
        for v in &mut views {
            for t in 0..v.tabs().len().max(1) {
                if !v.tabs().is_empty() {
                    v.set_tab(t, &sh);
                }
                let mut items: Vec<(String, String)> = v.hints().iter().flat_map(|(k, d)| pair_up(k, d)).collect();
                let listed: Vec<KeyCode> = items.iter().flat_map(|(k, _)| hint_keys(k)).collect();
                items.extend(v.chips().iter().filter(|c| c.button && !listed.contains(&c.key)).map(|c| (key_name(c.key), chip_text(&c.label))));
                out.push((format!("{} › {}", v.name(), v.tabs().get(t).unwrap_or(&"")), items));
            }
        }
    }
    out
}

/// One word for one thing, and one key for one thing, on every page.
#[test]
fn keys_follow_the_standard() {
    let mut wrong = Vec::new();
    for (page, items) in bars() {
        for (i, (k, l)) in items.iter().enumerate() {
            if l.trim().is_empty() || l.chars().next().is_some_and(|c| c.is_uppercase()) && !l.chars().nth(1).is_some_and(|c| c.is_uppercase() || c == 'P') && !["Prometheus", "Samba password", "GeoIP databases"].contains(&l.as_str()) {
                wrong.push(format!("{page}: {k} = {l:?}: say what it does, in lower case"));
            }
            if matches!(l.as_str(), "refresh" | "reload" | "look again" | "check again" | "again" | "rescan" | "measure again") {
                wrong.push(format!("{page}: {k} = {l:?}: reading the page again is called \"read again\""));
            }
            if k == "space" || k == "enter" || k == "esc" || k == "Return" {
                wrong.push(format!("{page}: the key {k:?} is written as on the key cap: Space, Enter, Esc"));
            }
            for (k2, l2) in &items[i + 1..] {
                if k2 == k && l2 != l {
                    wrong.push(format!("{page}: {k} is offered twice, as {l:?} and {l2:?}"));
                }
                if l2 == l && k2 != k {
                    wrong.push(format!("{page}: {l:?} is offered twice, on {k} and {k2}"));
                }
            }
        }
        // a key means the same thing wherever it means a common thing
        for (key, words) in [("n", &["new", "add", "label", "make", "connect", "export", "trust", "save", "every", "ntp"][..]), ("x", &["remove", "delete", "stop", "leave", "abort", "enforce", "unload", "disconnect", "take", "built-in", "term", "unmount"][..])] {
            for (_, l) in items.iter().filter(|(k, _)| k == key) {
                if !words.iter().any(|w| l.to_lowercase().starts_with(w)) {
                    wrong.push(format!("{page}: {key} = {l:?}: that key {}", if key == "n" { "makes something new" } else { "takes something away or stops it" }));
                }
            }
        }
    }
    wrong.sort();
    wrong.dedup();
    assert!(wrong.is_empty(), "docs/UI-STANDARD.md:\n  {}", wrong.join("\n  "));
}

/// A box's values stand in one column, whatever width each line was written with.
#[test]
fn values_stand_in_one_column() {
    let l = aligned(vec![kv("Now", "60", FG), kv("Kernel default", "60", FG), Line::from("text"), kvw("A", "b", 4, FG)]);
    let at = |l: &Line| l.spans[0].width();
    assert_eq!((at(&l[0]), at(&l[1]), at(&l[3])), (16, 16, 12));
    assert_eq!(sentence("how readily memory goes"), "How readily memory goes");
    for s in ["vm.swappiness is", "sshd_config(5) says", "eBPF programs", "IPv6"] {
        assert_eq!(sentence(s), s, "a name keeps its spelling");
    }
    assert_eq!(button_text("e", "edit its file"), "e  Edit its file");
}

/// A tab of the Show bar names its key in brackets, as the bar says: "Logins (l)".
#[test]
fn tabs_name_their_keys() {
    let sh = Shared { distro: crate::distro::detect(), is_root: true, dry_run: true, summary: Default::default(), notice: None };
    for mut v in crate::views::all(&sh) {
        for t in 0..v.tabs().len().max(1) {
            if !v.tabs().is_empty() {
                v.set_tab(t, &sh);
            }
            for c in v.chips().iter().filter(|c| c.tab > 0) {
                if let KeyCode::Char(k) = c.key {
                    assert!(c.label.ends_with(&format!("({k})")), "{} › {}: {:?} is chosen with {k}", v.name(), v.tabs().get(t).unwrap_or(&""), c.label);
                }
            }
        }
    }
}

/// A page's name fits the sidebar of a wide screen: cut names look alike and can't be searched for.
#[test]
fn page_names_fit_the_sidebar() {
    let sh = Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
    let room = usize::from(super::side_width(120)) - 2;
    for v in crate::views::all(&sh) {
        for (t, name) in v.tabs().iter().enumerate() {
            let used = super::tree_branch(v.as_ref(), t).chars().count() + 2 + name.chars().count();
            assert!(used <= room, "{} › {name}: {used} columns, and there are {room}", v.name());
        }
    }
}

/// The values a form lists stand in columns, and what each means is continued under itself.
#[test]
fn a_form_s_values_keep_their_columns() {
    let t = "Whether root may log in.\n   no                 never: log in as yourself, then sudo\n ▸ prohibit-password  only with a key";
    assert_eq!(super::wrap_hint(t, 48), ["Whether root may log in.", "   no                 never: log in as yourself,", "                      then sudo", " ▸ prohibit-password  only with a key"]);
    // no columns, or a first column too wide for the box: words, as before
    assert_eq!(super::wrap_hint("  a b c", 10), ["  a b c"]);
    assert_eq!(super::wrap_hint("   a-very-long-value  its meaning", 24), ["   a-very-long-value its", "     meaning"]);
}

/// What happened to a file isn't the file: its box has the references of its text. A file's own
/// content has only the addresses in it.
#[test]
fn an_event_about_a_file_has_its_references() {
    let links = |title: &str, text: &'static str| match super::detail(title.into(), vec![Line::from(text)], Vec::new(), None) {
        Dialog::Detail { links, .. } => links.into_iter().map(|l| l.path).filter(|p| p.starts_with("https://")).collect::<Vec<_>>(),
        _ => unreachable!(),
    };
    assert_eq!(links("/tmp/x created or replaced", "a program in a temporary directory (T1059, T1105)"), ["https://attack.mitre.org/techniques/T1059/", "https://attack.mitre.org/techniques/T1105/"]);
    assert!(links("/etc/x.conf", "# see x(5), T1059").is_empty());
}

/// Two keys in one hint each keep a label that says what the key does: "turn on/off" on e/d left d with
/// "off", and "boolean on/off" on Enter/Space called Enter "boolean on", which also switches it off. Read
/// from the sources, as many hints are there only with something on the machine.
#[test]
fn a_shared_hint_keeps_its_verbs() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/views");
    let (mut wrong, mut pairs) = (Vec::new(), 0);
    for f in std::fs::read_dir(dir).unwrap().flatten() {
        let src = std::fs::read_to_string(f.path()).unwrap();
        for hints in src.split("fn hints(").skip(1).filter_map(|h| h.split("\n    }\n").next()) {
            for (k, d) in hints.split("(\"").skip(1).filter_map(|p| p.split_once("\", \"")).filter_map(|(k, d)| Some((k, d.split_once('"')?.0))) {
                let split = pair_up(k, d);
                pairs += usize::from(split.len() > 1);
                for (key, label) in &split {
                    let state = ["on", "off", "not", "no", "yes"].contains(&label.trim());
                    // Enter and Space do the same thing: two labels would tell them apart
                    if state || (split.len() > 1 && k.starts_with("Enter/")) {
                        wrong.push(format!("{}: {key} = {label:?} (from {k:?}, {d:?})", f.file_name().to_string_lossy()));
                    }
                }
            }
        }
    }
    assert!(pairs > 5, "only {pairs} shared hints were found in the sources");
    assert!(wrong.is_empty(), "say what each key does:\n  {}", wrong.join("\n  "));
}

/// The button of a form says what Enter does: the form that also deletes the GeoIP databases said
/// "Download", and the one that logs in to a database said "Preview", which never came.
#[test]
fn a_form_s_button_says_what_it_does() {
    for (tag, verb) in [("geo-db", "go ahead"), ("login", "log in"), ("loginfile", "open in the editor"), ("fw-set", "next"), ("collect", "collect"), ("user", "preview")] {
        assert_eq!(form_verb(tag), verb, "{tag}");
    }
}
