// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Every box the panel opens (forms, previews, questions, popups) in the smallest terminal it
//! accepts and in the usual ones: the field being edited, a refusal's reason and the buttons are in
//! view, and what doesn't fit can be scrolled to. The forms are read from the sources, so one
//! added later is tried as well, whatever it takes to open it in the panel.

use super::*;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

/// The sizes tried: the smallest the panel draws, the one terminals open with, one between.
const SIZES: [(u16, u16); 3] = [(60, 17), (80, 24), (100, 30)];

/// A panel at its first section, nothing loaded and nothing that can be changed.
fn app() -> App {
    App::new(Shared { distro: crate::distro::detect(), is_root: true, dry_run: true, summary: Default::default(), notice: None })
}

/// Draw one frame, as rows of text.
fn frame(app: &mut App, (w, h): (u16, u16)) -> Vec<String> {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| app.draw(f)).unwrap();
    let b = t.backend().buffer().clone();
    (0..h).map(|y| (0..w).map(|x| b[(x, y)].symbol().to_string()).collect()).collect()
}

/// A key without modifiers.
fn press(app: &mut App, code: KeyCode) {
    app.dialog_key(KeyEvent::new(code, KeyModifiers::NONE));
}

/// The words of the box on top, in order: from its title (the last one drawn over the others)
/// down, between its borders.
fn words(rows: &[String]) -> String {
    let title = rows.iter().rposition(|r| r.contains("│   ◆  ")).unwrap_or(0);
    let cells = |r: &String| r.chars().collect::<Vec<_>>();
    let head = cells(&rows[title]);
    let mark = head.iter().rposition(|c| *c == '◆').unwrap_or(4);
    let right = (mark..head.len()).find(|&x| head[x] == '│').unwrap_or(head.len());
    let inside: String = rows[title..].iter().map(|r| cells(r)[mark - 3..right].iter().collect::<String>() + " ").collect();
    inside.split(|c: char| c.is_whitespace() || "│█║▲▼▏".contains(c)).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// The first cell of a frame this size that a click on answers as `want`.
fn find((w, h): (u16, u16), want: impl Fn(&Hit) -> bool) -> Option<(u16, u16)> {
    (0..h).flat_map(|y| (0..w).map(move |x| (x, y))).find(|&(x, y)| hit_at(x, y).is_some_and(|h| want(&h)))
}

/// The row where field `i` of the form is, if both its label and its box (or its first options)
/// are on screen.
fn field_at(size: (u16, u16), i: usize) -> Option<u16> {
    let label = find(size, |h| *h == Hit::Field(i))?.1;
    let of_it = |h: &Hit| *h == Hit::Field(i) || matches!(h, Hit::Choice(f, _) | Hit::Dropdown(f) if *f == i);
    (0..size.0).any(|x| hit_at(x, label + 1).is_some_and(|h| of_it(&h))).then_some(label)
}

// --------------------------------------------------------------------------- forms, from the sources

/// The index just past the string, character or comment that starts at `i`, if one does.
fn skip(t: &[char], i: usize) -> Option<usize> {
    let end = |mut j: usize, q: char| {
        while j < t.len() && t[j] != q {
            j += if t[j] == '\\' { 2 } else { 1 };
        }
        j + 1
    };
    match t[i] {
        '"' => Some(end(i + 1, '"')),
        '\'' if t.get(i + 1) == Some(&'\\') || t.get(i + 2) == Some(&'\'') => Some(end(i + 1, '\'')),
        '/' if t.get(i + 1) == Some(&'/') => Some(t[i..].iter().position(|c| *c == '\n').map_or(t.len(), |n| i + n)),
        _ => None,
    }
}

/// What is between the bracket at `open` and the one that closes it, split at its own commas.
fn parts(t: &[char], open: usize) -> (Vec<String>, usize) {
    let (mut depth, mut i, mut from, mut out) = (1, open + 1, open + 1, Vec::new());
    while depth > 0 {
        if let Some(j) = skip(t, i) {
            i = j;
            continue;
        }
        match t[i] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 || depth == 1 && t[i] == ',' {
            out.push(t[from..i].iter().collect::<String>().trim().to_string());
            from = i + 1;
        }
        i += 1;
    }
    out.retain(|p| !p.is_empty());
    (out, i)
}

/// A string literal's text, or a format!'s with something in place of what it fills in; None for
/// anything the code works out.
fn literal(e: &str) -> Option<String> {
    let e = e.trim_start_matches('&').trim();
    if let Some(at) = e.strip_prefix("format!(") {
        let t: Vec<char> = format!("({at}").chars().collect();
        let s = literal(parts(&t, 0).0.first()?)?;
        let mut out = String::new();
        let mut inside = false;
        for c in s.chars() {
            match c {
                '{' => inside = true,
                '}' if inside => {
                    inside = false;
                    out.push_str("something");
                }
                _ if inside => {}
                c => out.push(c),
            }
        }
        return Some(out);
    }
    let body = e.strip_prefix('"')?;
    let mut out = String::new();
    let mut it = body.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' => return Some(out),
            '\\' => match it.next()? {
                'n' => out.push('\n'),
                // a line continued on the next: its indent goes
                '\n' => while it.next_if(|c| c.is_whitespace()).is_some() {},
                c => out.push(c),
            },
            c => out.push(c),
        }
    }
    None
}

/// The fields made in `code`, each as the panel makes it, with stand-ins for what the code works
/// out. All of them are shown: a field that depends on another is counted as one more.
fn fields_in(code: &str) -> Vec<Field> {
    let t: Vec<char> = code.chars().collect();
    let find: Vec<char> = "Field::".chars().collect();
    let mut out = Vec::new();
    for i in 0..t.len().saturating_sub(find.len()) {
        if t[i..].starts_with(&find) {
            let name: String = t[i + find.len()..].iter().take_while(|c| c.is_ascii_lowercase()).collect();
            let open = i + find.len() + name.len();
            if t.get(open) != Some(&'(') {
                continue;
            }
            let (a, _) = parts(&t, open);
            let label = a.first().and_then(|l| literal(l)).unwrap_or_else(|| "Its label".into());
            let hint = a.last().and_then(|h| literal(h)).unwrap_or_else(|| "a hint that the code works out from what the machine has".into());
            out.push(match name.as_str() {
                "choice" => {
                    let c = a.get(2).map(|c| c.trim_start_matches('&').chars().collect::<Vec<char>>()).filter(|c| c.first() == Some(&'['));
                    let c: Vec<String> = c.map(|c| parts(&c, 0).0.iter().map(|x| literal(x).unwrap_or_else(|| "another choice".into())).collect()).unwrap_or_else(|| (1..=5).map(|n| format!("choice number {n}")).collect());
                    Field::choice(&label, "", &c.iter().map(String::as_str).collect::<Vec<_>>(), &hint)
                }
                "check" => Field::check(&label, true, &hint),
                "secret" => Field::secret(&label, &hint),
                "pasted" => Field::pasted(&label, &hint),
                "new" => Field::new(&label, "", &hint),
                other => panic!("Field::{other}: teach this test about it"),
            });
        }
    }
    out
}

/// Every form the views make, as (file:line, title, fields).
fn forms() -> Vec<(String, String, Vec<Field>)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/views");
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "rs")).collect();
    files.sort();
    let mut out = Vec::new();
    for p in files {
        let src = std::fs::read_to_string(&p).unwrap();
        let src = src.split("#[cfg(test)]").next().unwrap_or("").to_string();
        for (at, _) in src.match_indices("Act::Form {") {
            let line = src[..at].matches('\n').count() + 1;
            let place = format!("{}:{line}", p.file_name().unwrap().to_string_lossy());
            // the function it is in, for what the form takes from variables
            let func = ["\n    fn ", "\n    pub fn ", "\nfn ", "\npub fn "].iter().filter_map(|f| src[..at].rfind(f)).max().unwrap_or(0);
            let t: Vec<char> = src[at..].chars().collect();
            let (members, _) = parts(&t, "Act::Form ".len());
            let title = members.iter().find_map(|m| m.strip_prefix("title")).and_then(|v| literal(v.trim_start_matches(':'))).unwrap_or_else(|| "A title the code works out".into());
            let given = members.iter().find_map(|m| m.strip_prefix("fields")).unwrap_or_else(|| panic!("{place}: no fields")).trim_start_matches(':').trim().to_string();
            let mut fields = Vec::new();
            if let Some(v) = given.strip_prefix("vec!") {
                for e in parts(&v.chars().collect::<Vec<_>>(), 0).0 {
                    if e.contains("Field::") {
                        fields.extend(fields_in(&e));
                        continue;
                    }
                    // a variable or a helper: where it is made
                    let name: String = e.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                    let made = src[func..at].rfind(&format!("let {name} = ")).map(|i| func + i).or_else(|| src.find(&format!("fn {name}("))).unwrap_or_else(|| panic!("{place}: where does {name} come from?"));
                    fields.extend(fields_in(&src[made..]).into_iter().take(1));
                }
            } else {
                fields = fields_in(&src[func..at]);
            }
            assert!(!fields.is_empty(), "{place}: no field was found in it");
            out.push((place, title, fields));
        }
    }
    out
}

/// Whether the box's buttons are on screen: the one Enter stands for, and Esc's.
fn buttons(screen: &str) -> bool {
    screen.contains("   Enter  ") && (screen.contains("   Esc  Cancel   ") || screen.contains("   Esc  Back   "))
}

/// Walk through one open form at one size: each field has its label and its box on screen while it
/// is being edited, with a refusal too, and the buttons stay.
fn walk(app: &mut App, size: (u16, u16), what: &str) {
    let n = match &app.dialog {
        Some(Dialog::Form { fields, .. }) => fields.len(),
        _ => panic!("{what}: no form is open"),
    };
    const REASON: &str = "Refused for a reason that takes a sentence or two to say, as the ones that name a file, a unit and what to do about it by hand";
    for step in 0..n {
        for refused in [false, true] {
            let (i, label) = match &mut app.dialog {
                Some(Dialog::Form { fields, focus, error, .. }) => {
                    *error = if refused { REASON.into() } else { String::new() };
                    (*focus, fields[*focus].label.clone())
                }
                _ => panic!("{what}: the form closed at field {step}"),
            };
            let rows = frame(app, size);
            let screen = rows.join("\n");
            let y = field_at(size, i).unwrap_or_else(|| panic!("{what} at {size:?}: field {i} ({label}) isn't on screen\n{screen}"));
            assert!(rows[y as usize].contains(&label), "{what} at {size:?}: field {i} ({label}) is cut\n{screen}");
            assert!(buttons(&screen), "{what} at {size:?}: the buttons are off the screen at field {i}\n{screen}");
            assert!(!refused || words(&rows).contains("about it by hand"), "{what} at {size:?}: the reason isn't shown at field {i}\n{screen}");
        }
        press(app, KeyCode::Tab);
    }
}

/// Open a form with these fields, alone or on top of `under` popups.
fn open(app: &mut App, title: &str, fields: &[Field], under: usize) {
    app.back = (0..under).map(|_| Dialog::Input { title: "A question", prompt: "under it".into(), value: String::new(), tag: "x" }).collect();
    app.dropdown = None;
    app.dialog = Some(Dialog::Form { title: title.into(), fields: fields.to_vec(), focus: 0, tag: "a view's", error: String::new(), edit: true });
}

/// Every form of every section, and the shell's own, in a small terminal: found with a Control
/// process form whose last three fields and whose buttons were below the bottom of an 80x24
/// terminal, where typing went into a field nobody could see and a refusal showed nothing.
#[test]
fn every_form_fits_a_small_terminal() {
    let forms = &forms();
    assert!(forms.len() > 85, "only {} forms were found in the sources", forms.len());
    // a thread per size, each with a panel of its own: a frame's clickable cells belong to its thread
    std::thread::scope(|s| {
        for size in SIZES {
            s.spawn(move || {
                let mut app = app();
                for (place, title, fields) in forms {
                    for under in [0, 4] {
                        open(&mut app, title, fields, under);
                        walk(&mut app, size, &format!("{place}, {under} under it"));
                    }
                }
                app.back.clear();
                app.open_copy();
                walk(&mut app, size, "Copy");
                app.open_report("full");
                walk(&mut app, size, "Report");
                app.open_profile_export();
                walk(&mut app, size, "Export a system profile");
                app.dialog = None;
                app.open_profile_load();
                // it only opens where profiles are saved
                if app.dialog.is_some() {
                    walk(&mut app, size, "Load a system profile");
                }
                for key in ["theme", "start", "ssh", "symbols"] {
                    app.dialog = None;
                    app.open_setting(key);
                    walk(&mut app, size, key);
                }
            });
        }
    });
}

/// A long form scrolls with PgDn, PgUp, the wheel and its scrollbar without moving the keyboard
/// from its field; a click then takes the field that came into view, and typing brings the field
/// typed in back.
#[test]
fn a_long_form_scrolls() {
    let fields: Vec<Field> = (0..12).map(|i| Field::new(&format!("Field {i}"), "", "what it is for")).collect();
    let mut app = app();
    let focus = |app: &App| match &app.dialog {
        Some(Dialog::Form { focus, .. }) => *focus,
        _ => panic!("the form closed"),
    };
    for size in SIZES {
        open(&mut app, "A long form", &fields, 0);
        frame(&mut app, size);
        assert!(field_at(size, 0).is_some() && field_at(size, 11).is_none(), "{size:?}: not a form longer than the screen");
        for _ in 0..12 {
            press(&mut app, KeyCode::PageDown);
            frame(&mut app, size);
        }
        assert!(field_at(size, 11).is_some() && focus(&app) == 0, "{size:?}: PgDn doesn't reach the last field");
        // a form under it, all of it in view, has a scroll position of its own
        app.back = vec![Dialog::Form { title: "Under it".into(), fields: fields[..1].to_vec(), focus: 0, tag: "x", error: String::new(), edit: false }];
        frame(&mut app, size);
        assert!(app.form_top > 0, "{size:?}: the form under it moved this one");
        app.back.clear();
        frame(&mut app, size);
        let Some(Hit::Bar { track, .. }) = find(size, |h| matches!(h, Hit::Bar { .. })).and_then(|(x, y)| hit_at(x, y)) else { panic!("{size:?}: no scrollbar says there is more") };
        for _ in 0..12 {
            press(&mut app, KeyCode::PageUp);
            frame(&mut app, size);
        }
        assert!(field_at(size, 0).is_some(), "{size:?}: PgUp doesn't go back");
        app.click(track.x, track.y + track.height - 1);
        frame(&mut app, size);
        assert!(field_at(size, 11).is_some(), "{size:?}: a click on the scrollbar's end doesn't go there");
        press(&mut app, KeyCode::Char('a'));
        frame(&mut app, size);
        assert!(field_at(size, 0).is_some(), "{size:?}: typing doesn't show the field typed in");
        for _ in 0..40 {
            app.scroll(true);
            frame(&mut app, size);
        }
        let (x, y) = find(size, |h| *h == Hit::Field(11)).unwrap_or_else(|| panic!("{size:?}: the wheel doesn't reach the last field"));
        app.click(x, y);
        frame(&mut app, size);
        assert!(focus(&app) == 11 && field_at(size, 11).is_some(), "{size:?}: a click doesn't take the field");
        app.scroll(false);
        frame(&mut app, size);
        press(&mut app, KeyCode::BackTab);
        frame(&mut app, size);
        assert!(focus(&app) == 10 && field_at(size, 10).is_some(), "{size:?}: Shift-Tab doesn't show the field it goes to");
    }
}

/// The open list of a drop-down shows the choice the arrows are on, wherever its field is.
#[test]
fn a_drop_down_list_shows_its_choice() {
    let names: Vec<String> = (0..30).map(|i| format!("theme number {i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let fields: Vec<Field> = (0..8).map(|i| Field::choice(&format!("Field {i}"), "", &names, "one of many")).collect();
    let mut app = app();
    for size in SIZES {
        open(&mut app, "Lists", &fields, 0);
        for i in 0..fields.len() {
            frame(&mut app, size);
            press(&mut app, KeyCode::Char(' '));
            for (n, name) in names.iter().enumerate().skip(1) {
                press(&mut app, KeyCode::Down);
                let rows = frame(&mut app, size);
                assert!(find(size, |h| *h == Hit::Choice(i, n)).is_some() && rows.iter().any(|r| r.contains(name)), "{size:?}: choice {n} of field {i} isn't shown\n{}", rows.join("\n"));
            }
            press(&mut app, KeyCode::Enter);
            press(&mut app, KeyCode::Tab);
        }
    }
}

/// Ctrl-U clears the answer to a question, as it does a form's field: the host name's question
/// starts from the name there is, and what was typed went after it.
#[test]
fn ctrl_u_clears_an_answer() {
    let mut app = app();
    app.dialog = Some(Dialog::Input { title: "A question", prompt: "Host name".into(), value: "old-name".into(), tag: "x" });
    app.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for c in "new".chars() {
        app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
    }
    assert!(matches!(&app.dialog, Some(Dialog::Input { value, .. }) if value == "new"));
}

// --------------------------------------------------------------------------- previews and popups

/// A plan with a long command (a safety timer's, as every guarded change has) and a last warning.
fn plan() -> Plan {
    let mut p = Plan::new("Turn on the firewall with a title that is long enough for more than one row of a small box", "test");
    for i in 0..4 {
        p.steps.push(crate::engine::Step::run(&["systemd-run", "--unit", &format!("ctrlpanel-revert-{i}"), "--description", &"undo the change unless it is confirmed ".repeat(8)]));
    }
    p.notes.push("THE LAST WARNING of the preview, which says what can't be undone".into());
    p
}

/// A preview says there is more below, scrolls to its very end however long its lines are, and
/// keeps its buttons: its scrolling counted lines before they were wrapped, so the warnings under
/// a few long commands couldn't be reached.
#[test]
fn a_preview_scrolls_to_its_end() {
    let mut app = app();
    for size in SIZES {
        for under in [0, 1, 4] {
            app.back.clear();
            app.handle(Act::Confirm(plan()));
            app.back = (0..under).map(|_| Dialog::Input { title: "A question", prompt: "under it".into(), value: String::new(), tag: "x" }).collect();
            let rows = frame(&mut app, size);
            assert!(!words(&rows).contains("LAST WARNING"), "{size:?}: not a preview longer than the box");
            assert!(find(size, |h| matches!(h, Hit::Bar { .. })).is_some(), "{size:?}: nothing says there is more\n{}", rows.join("\n"));
            for _ in 0..30 {
                press(&mut app, KeyCode::PageDown);
                frame(&mut app, size);
            }
            let rows = frame(&mut app, size);
            let screen = rows.join("\n");
            assert!(words(&rows).contains("what can't be undone"), "{size:?}, {under} under it: the end can't be reached\n{screen}");
            assert!(screen.contains("   y  Apply   "), "{size:?}: no Apply button\n{screen}");
            // one key back is one row back: the scroll position didn't run past the end
            press(&mut app, KeyCode::Up);
            assert_ne!(frame(&mut app, size), rows, "{size:?}: Up does nothing after the end");
            press(&mut app, KeyCode::Home);
            assert!(words(&frame(&mut app, size)).contains("Turn on the firewall"), "{size:?}: Home doesn't go to the top");
            press(&mut app, KeyCode::End);
            assert!(words(&frame(&mut app, size)).contains("what can't be undone"), "{size:?}: End doesn't go to the end");
            app.dialog = None;
        }
    }
}

/// The boxes that wait for an answer say all they have to say, with their buttons, and a popup
/// with as many buttons as a process has keeps them all and some of its text.
#[test]
fn questions_and_popups_fit() {
    let mut app = app();
    for size in SIZES {
        for under in [0, 1, 4] {
            let below = || (0..under).map(|_| Dialog::Input { title: "A question", prompt: "under it".into(), value: String::new(), tag: "x" }).collect::<Vec<_>>();
            let check = |app: &mut App, d: Dialog, wants: &[&str]| {
                app.back = below();
                app.dialog = Some(d);
                let rows = frame(app, size);
                let w = words(&rows);
                for s in wants {
                    assert!(w.contains(s), "{size:?}, {under} under it: {s:?} isn't shown\n{}", rows.join("\n"));
                }
            };
            let rec: Record = serde_json::from_str(r#"{"id":"x","time":"","title":"Turn on the firewall (ufw) and let the services that listen now through it","source":"","actor":"","undo":[],"after":[],"reversible":true,"rolled_back":null}"#).unwrap();
            check(&mut app, Dialog::Keep { rec, deadline: Instant::now() + Duration::from_secs(170), unit: "ctrlpanel-fw-revert-1798080861.timer".into() }, &["Check that you can still connect: open a NEW ssh session now.", "undoes it on its own.", "k Keep it", "r Roll back now"]);
            check(&mut app, Dialog::NeedRoot { what: "Restarting the services that still run replaced files".into() }, &["The panel is read-only for this account."]);
            check(&mut app, Dialog::Input { title: "A question", prompt: "Trust a certificate authority: the path of its certificate (PEM), as whoever runs the authority gave it to you, not as a site sent it".into(), value: "/root/ca.pem".into(), tag: "x" }, &["not as a site sent it", "/root/ca.pem", "Enter OK"]);
            let actions: Vec<(String, KeyCode)> = [("export it all  E", 'E'), ("priority, CPUs, limits  p", 'p'), ("TERM  x", 'x'), ("KILL  K", 'K'), ("HUP  H", 'H'), ("freeze  z", 'z'), ("resume  c", 'c'), ("any signal  s", 's')].iter().map(|(l, c)| (l.to_string(), KeyCode::Char(*c))).collect();
            let mut pane = TextPane::default();
            pane.set((0..40).map(|i| Line::from(format!("line {i} of what is known about it"))).collect());
            check(&mut app, Dialog::Detail { title: "sleep (process 12251)".into(), pane, actions, links: Vec::new(), sel: None, file: None, proc: None }, &["line 0 of", "line 4 of", "export it all E", "any signal s", "Esc"]);
        }
    }
}

/// A popup whose few lines are long has a scrollbar when they don't fit once wrapped.
#[test]
fn a_popup_of_long_lines_shows_there_is_more() {
    let mut app = app();
    let mut pane = TextPane::default();
    pane.set((0..6).map(|i| Line::from(format!("{i} {}", "a long line of a log ".repeat(20)))).collect());
    app.dialog = Some(Dialog::Detail { title: "a log".into(), pane, actions: Vec::new(), links: Vec::new(), sel: None, file: None, proc: None });
    frame(&mut app, (80, 24));
    assert!(find((80, 24), |h| matches!(h, Hit::Bar { .. })).is_some());
}
