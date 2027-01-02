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

// --------------------------------------------------------------------------- closing, and what is lost by it

/// What the status line says.
fn status(app: &App) -> &str {
    app.status.as_ref().map_or("", |s| s.0.as_str())
}

/// Ctrl-W.
fn ctrl_w(app: &mut App) {
    app.on_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
}

/// A click on the ✕ of the box on top.
fn click_close(app: &mut App) {
    frame(app, (140, 40));
    let (x, y) = find((140, 40), |h| *h == Hit::Close).expect("no ✕ on the box");
    app.click(x, y);
}

/// Poll until the job the box waits for has answered.
fn settled(app: &mut App) {
    for _ in 0..500 {
        app.poll_dialog();
        if !matches!(app.dialog, Some(Dialog::Preparing { .. })) {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("the job never answered");
}

/// A job that writes a file, waited for in the box "Working": Esc, Ctrl-W and the ✕ stop it, say so,
/// and leave no file; the box says that it writes, and where. Before, Ctrl-W let it go on unseen, and
/// Esc said "cancelled" of an export that was there a moment later.
#[test]
fn a_job_that_writes_is_stopped_however_its_box_is_closed() {
    let _alone = crate::progress::alone();
    let dir = std::env::temp_dir().join(format!("cp-close-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut app = app();
    let files = |dir: &std::path::Path| std::fs::read_dir(dir).unwrap().count();
    let esc = |app: &mut App| press(app, KeyCode::Esc);
    for (how, close) in [("Esc", &esc as &dyn Fn(&mut App)), ("Ctrl-W", &ctrl_w), ("the ✕", &click_close)] {
        // from a form, as they are asked for
        let form = Dialog::Form { title: "Report".into(), fields: vec![Field::new("Save in", "/x", "")], focus: 0, tag: "x", error: String::new(), edit: false };
        let (go, wait) = channel::<()>();
        let d = dir.display().to_string();
        let into = d.clone();
        app.handle_from(form, Act::write("Writing the report", &into, move || {
            let written = crate::report::save_as(&d, "test", "txt", "text")?;
            let _ = wait.recv();
            Ok(format!("saved: {written}"))
        }));
        // (its thread may not have begun yet, on a busy machine)
        (0..3000).take_while(|_| files(&dir) == 0).for_each(|_| thread::sleep(Duration::from_millis(10)));
        assert_eq!(files(&dir), 1);
        let rows = frame(&mut app, (140, 40));
        let said = words(&rows);
        assert!(said.contains("writing a file into") && !said.contains("nothing changes"), "{how}: {said}");
        close(&mut app);
        assert_eq!(status(&app), "cancelled: Writing the report", "{how}");
        assert!(!matches!(app.dialog, Some(Dialog::Preparing { .. })), "{how}");
        assert_eq!(app.dialog.is_some(), how == "Esc", "Esc goes back to the form");
        let _ = go.send(());
        crate::progress::leave();
        assert_eq!(files(&dir), 0, "{how} leaves the file");
        app.dialog = None;
        app.back.clear();
        app.status = None;
    }
    // past stopping: it says so, and what came of it follows
    let ((go, wait), (sealed, begun)) = (channel::<()>(), channel::<()>());
    app.handle(Act::Background { title: "Removing it".into(), note: "deleting it".into(), job: Box::new(move || {
        assert!(crate::progress::seal());
        sealed.send(()).unwrap();
        let _ = wait.recv();
        Ok("removed".into())
    }) });
    begun.recv().unwrap();
    for close in [&esc as &dyn Fn(&mut App), &ctrl_w] {
        close(&mut app);
        assert!(status(&app).contains("too late to stop it") && matches!(app.dialog, Some(Dialog::Preparing { .. })));
    }
    go.send(()).unwrap();
    settled(&mut app);
    assert_eq!((status(&app), app.dialog.is_none()), ("removed", true));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Unsaved text isn't thrown away by a click: the ✕ and Ctrl-W refuse, as Esc asks twice.
#[test]
fn unsaved_text_stays() {
    let mut app = app();
    for close in [&click_close as &dyn Fn(&mut App), &ctrl_w] {
        let mut text = crate::textedit::TextEdit::new("one\n");
        let detail = || super::detail("/etc/x".into(), vec![Line::from("one")], Vec::new(), Some("/etc/x".into()));
        app.back = vec![detail()];
        app.dialog = Some(Dialog::Editor { path: "/etc/x".into(), text: crate::textedit::TextEdit::new("one\n"), existed: true, warned: false });
        close(&mut app);
        assert!(app.dialog.is_none() && app.back.is_empty(), "unchanged: closed");
        text.paste("UNSAVED");
        app.back = vec![detail()];
        app.dialog = Some(Dialog::Editor { path: "/etc/x".into(), text, existed: true, warned: false });
        close(&mut app);
        assert!(matches!(&app.dialog, Some(Dialog::Editor { text, .. }) if text.text().contains("UNSAVED")) && app.back.len() == 1);
        assert!(status(&app).contains("unsaved changes"), "{}", status(&app));
        app.dialog = None;
    }
}

/// Work asked for from a form that fails brings the form back with what was typed in it, whether it
/// fails at once or later; one that works closes it.
#[test]
fn what_was_typed_survives_a_failure() {
    let _alone = crate::progress::alone();
    let mut app = app();
    let form = || Dialog::Form { title: "Collect evidence".into(), fields: vec![Field::new("Case", "2026-17", "")], focus: 0, tag: "x", error: String::new(), edit: false };
    for ms in [0, 250] {
        for works in [false, true] {
            app.dialog = None;
            app.back = vec![Dialog::Input { title: "A question", prompt: "under it".into(), value: String::new(), tag: "x" }];
            app.handle_from(form(), Act::Background { title: "Collecting".into(), note: String::new(), job: Box::new(move || {
                thread::sleep(Duration::from_millis(ms));
                if works { Ok("done".into()) } else { Err("the disk is full".into()) }
            }) });
            assert_eq!(matches!(app.dialog, Some(Dialog::Preparing { .. })), ms > 0);
            settled(&mut app);
            if works {
                assert!(app.dialog.is_none() && app.back.is_empty(), "{ms} ms: done, and every box closed");
            } else {
                assert!(matches!(&app.dialog, Some(Dialog::Form { fields, .. }) if fields[0].value == "2026-17"), "{ms} ms: the form is gone");
                assert_eq!((app.back.len(), status(&app)), (1, "the disk is full"));
            }
        }
    }
}

/// A refusal keeps the form, or the editor, open with what was typed in it, whichever way it is said.
#[test]
fn a_refusal_keeps_what_was_typed() {
    let mut app = app();
    app.handle(Act::Panel(Panel::Setting("ssh")));
    if let Some(Dialog::Form { fields, .. }) = &mut app.dialog {
        fields[0].value = AUTOSTART_MODES[2].into();
        fields[1].value = "root,x;y".into();
    }
    press(&mut app, KeyCode::Enter);
    assert!(matches!(&app.dialog, Some(Dialog::Form { fields, error, .. }) if fields[1].value == "root,x;y" && error.contains("Open on SSH login")), "{}", status(&app));
    // an interface's file whose interface isn't there any more
    app.dialog = None;
    app.origin = crate::views::NETWORK;
    let mut text = crate::textedit::TextEdit::new("");
    text.paste("a long edit");
    app.dialog = Some(Dialog::Editor { path: "/etc/netplan/x.yaml".into(), text, existed: false, warned: false });
    app.on_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
    assert!(status(&app).contains("is gone"), "{}", status(&app));
    assert!(matches!(&app.dialog, Some(Dialog::Editor { text, .. }) if text.text().contains("a long edit")));
}

/// A message about work goes when the section has done it, once there was time to read it; others stay.
#[test]
fn a_message_about_work_goes_with_the_work() {
    let mut app = app();
    let old = |app: &mut App| {
        let s = app.status.as_mut().unwrap();
        s.2 = s.2.checked_sub(Duration::from_secs(1)).unwrap();
        app.work_done();
    };
    assert!(!app.views[app.cur].busy(), "{}", app.views[app.cur].name());
    app.set_status("reading again", Level::Work);
    app.work_done();
    assert_eq!(status(&app), "reading again");
    old(&mut app);
    assert_eq!(status(&app), "");
    app.set_status("copied 3 characters", Level::Info);
    old(&mut app);
    assert_eq!(status(&app), "copied 3 characters");
    // Diagnose: r starts the checks, on its empty list too, and that is what the status line says
    app.cur = app.views.iter().position(|v| v.name() == "Network").unwrap();
    let t = app.views[app.cur].tabs().iter().position(|t| *t == "Diagnose").unwrap();
    app.views[app.cur].set_tab(t, &app.sh);
    app.status = None;
    app.on_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
    if app.views[app.cur].busy() {
        assert_eq!(status(&app), "running the checks");
        old(&mut app);
        assert_eq!(status(&app), "running the checks", "they still run");
    } else {
        assert!(status(&app).contains("no interface has a default route"), "{}", status(&app));
    }
}

/// F5 reads the page again on every page, also where the page's own key for it is the panel's R.
#[test]
fn f5_reads_every_page_again() {
    let mut app = app();
    let mut tried = 0;
    for i in 0..app.fixed {
        for t in 0..app.views[i].tabs().len().max(1) {
            if !app.views[i].tabs().is_empty() {
                app.views[i].set_tab(t, &app.sh);
            }
            if !app.views[i].hints().contains(&("R", "read again")) {
                continue;
            }
            tried += 1;
            app.cur = i;
            app.dialog = None;
            app.status = None;
            app.on_key(KeyEvent::new(KeyCode::F(5), KeyModifiers::NONE));
            assert_eq!(status(&app), "reading again", "{} › {t}", app.views[i].name());
        }
    }
    assert!(tried >= 9, "only {tried} pages have that key");
}

// --------------------------------------------------------------------------- addresses

/// The box of a reference says to Ctrl+click the address above: where it takes two rows, each of them
/// leads to the whole address.
#[test]
fn a_reference_s_address_is_whole_on_every_row() {
    let mut app = app();
    let url = "https://docs.docker.com/engine/containers/start-containers-automatically/#use-a-restart-policy-for-this";
    for size in SIZES {
        app.dialog = Some(Dialog::Link { url: url.into(), note: "docs.docker.com".into() });
        let rows = frame(&mut app, size);
        assert!(app.addresses.len() >= 2, "{size:?}: {:?}\n{}", app.addresses, rows.join("\n"));
        assert!(app.addresses.iter().all(|(.., u)| u == url), "{size:?}: {:?}", app.addresses);
        let shown: String = app.addresses.iter().map(|(x, y, n, _)| rows[*y as usize].chars().skip(*x as usize).take(*n as usize).collect::<String>()).collect();
        assert_eq!(shown, url, "{size:?}: every part of it");
    }
}

/// An address on a page or in a box opens with a click on any of its rows, over the box it is in: a form
/// is there again afterwards.
#[test]
fn a_click_on_an_address_opens_all_of_it() {
    let mut app = app();
    let url = "https://docs.kernel.org/admin-guide/sysctl/kernel.html#kptr-restrict";
    let size = (60, 17);
    app.dialog = Some(super::detail("A check".into(), vec![Line::from(format!("Read more: {url}"))], Vec::new(), None));
    frame(&mut app, size);
    let parts = app.addresses.clone();
    assert!(parts.iter().filter(|p| p.3 == url).count() >= 2, "{parts:?}");
    for (x, y, ..) in parts {
        app.click(x, y);
        assert!(matches!(&app.dialog, Some(Dialog::Link { url: u, .. }) if u == url), "row {y}");
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.dialog, Some(Dialog::Detail { .. })));
        frame(&mut app, size);
    }
    open(&mut app, "A form", &[Field::new("Value", "typed", "see https://docs.kernel.org/x, which explains it")], 0);
    frame(&mut app, (100, 30));
    let (x, y, ..) = app.addresses[0];
    app.click(x, y);
    assert!(matches!(app.dialog, Some(Dialog::Link { .. })));
    press(&mut app, KeyCode::Esc);
    assert!(matches!(&app.dialog, Some(Dialog::Form { fields, .. }) if fields[0].value == "typed"));
}

// --------------------------------------------------------------------------- what a box offers

/// The box of one package offers nothing that is done to all of them: it had "U Upgrade", which worked
/// out the upgrade of every package. Keys that show the page's lists aren't about a row either.
#[test]
fn a_row_s_box_is_about_the_row() {
    let mut app = app();
    let mut boxed = |section: usize, tab: usize| {
        app.cur = section;
        app.views[section].set_tab(tab, &app.sh);
        let t = app.views[section].table().expect("a page with a list");
        t.set_rows(vec![TRow::new("binutils", (0..7).map(|i| format!("cell {i}")).collect())]);
        t.select_pos(0);
        app.about_row = true;
        app.asked = KeyCode::Enter;
        app.open_row_popup();
        let Some(Dialog::Detail { actions, .. }) = app.dialog.take() else { panic!("no box") };
        actions.into_iter().map(|(l, _)| l).collect::<Vec<_>>()
    };
    let none: [String; 0] = [];
    assert_eq!(boxed(crate::views::PACKAGES, 0), none);
    let installed = boxed(crate::views::PACKAGES, 1);
    assert!(installed.iter().any(|l| l.contains("Remove")) && !installed.iter().any(|l| l.contains("Install")), "{installed:?}");
    assert_eq!(boxed(crate::views::SECURITY, 4), none, "auditd's lists, a new rule, its rule sets");
}

// --------------------------------------------------------------------------- the live list of connections

/// The whole panel with the live list on it, in the four usual terminals: the numbers, the toggles and the
/// keys are in view, a row's box says what it is about and has its references and only what is done to
/// that row, and Esc leaves box and filter one after the other.
#[test]
fn the_live_list_on_a_whole_screen() {
    use crate::views::{NETWORK, NET_TRAFFIC};
    let on = |app: &mut App, k: KeyCode| app.on_key(KeyEvent::new(k, KeyModifiers::NONE));
    for size in [(80, 24), (100, 30), (120, 40), (150, 45)] {
        let mut app = app();
        app.views[NETWORK] = crate::views::with_connections(crate::sys::conns::sample());
        (app.cur, app.side_focus) = (NETWORK, false);
        app.activated[NETWORK] = true;
        app.views[NETWORK].set_tab(2, &app.sh);
        let screen = frame(&mut app, size).join("\n");
        for want in [" Connections · 8 open, 4 closed · ", "● Closed ones", "python3", "198.51.100.77:4444", " p ", " w "] {
            assert!(screen.contains(want), "{size:?}: {want:?}\n{screen}");
        }
        // the third: nginx in a container
        on(&mut app, KeyCode::Down);
        on(&mut app, KeyCode::Down);
        on(&mut app, KeyCode::Enter);
        let rows = frame(&mut app, size);
        let screen = rows.join("\n");
        assert!(screen.contains("◆  nginx from 198.51.100.7:51234") && screen.contains("Esc  Close") && screen.contains("References ("), "{size:?}\n{screen}");
        assert!(words(&rows).contains("Program /usr/sbin/nginx Process 3300 (nginx) Runs in the container web (docker 3f2a91c04b7e) Remote 198.51.100.7:51234"), "{}", words(&rows));
        let Some(Dialog::Detail { actions, .. }) = &app.dialog else { panic!("no box") };
        assert_eq!(actions.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(), ["p  Its program", "w  WHOIS of the remote end"]);
        on(&mut app, KeyCode::Esc);
        // the fifth: no program is known, so none is offered
        on(&mut app, KeyCode::Down);
        on(&mut app, KeyCode::Down);
        on(&mut app, KeyCode::Enter);
        let Some(Dialog::Detail { actions, .. }) = &app.dialog else { panic!("no box") };
        assert_eq!(actions.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(), ["w  WHOIS of the remote end"]);
        on(&mut app, KeyCode::Esc);
        // what is typed after / is the page's to read; Esc clears it
        on(&mut app, KeyCode::Char('/'));
        "pid:4121".chars().for_each(|c| on(&mut app, KeyCode::Char(c)));
        on(&mut app, KeyCode::Enter);
        let t = app.views[NETWORK].table().unwrap();
        assert_eq!(t.filter, "pid:4121");
        let (n, of) = t.counts();
        let screen = frame(&mut app, size).join("\n");
        assert!(of == 12 && screen.contains(&format!(" {n} of 12 ")), "{size:?}\n{screen}");
        on(&mut app, KeyCode::Esc);
        assert_eq!(app.views[NETWORK].table().unwrap().counts(), (12, 12));
        // the page the header's network meter opens
        app.views[NETWORK].set_tab(NET_TRAFFIC, &app.sh);
        let screen = frame(&mut app, size).join("\n");
        assert!(app.views[NETWORK].tab() == NET_TRAFFIC && screen.contains(" Traffic"), "{size:?}\n{screen}");
    }
}

/// The list looked at closer, on the four usual terminals: the toggle is on, a row's box has what the packets
/// said and what is done to that row alone, the box of who tried ports is about no row, and the form fits
/// with all it says.
#[test]
fn the_closer_look_on_a_whole_screen() {
    use crate::views::NETWORK;
    let on = |app: &mut App, k: KeyCode| app.on_key(KeyEvent::new(k, KeyModifiers::NONE));
    let c = KeyCode::Char;
    for size in [(80, 24), (100, 30), (120, 40), (150, 45)] {
        let open = |s| {
            let mut app = app();
            app.views[NETWORK] = crate::views::with_connections(s);
            (app.cur, app.side_focus) = (NETWORK, false);
            app.activated[NETWORK] = true;
            app.views[NETWORK].set_tab(2, &app.sh);
            app
        };
        let mut app = open(crate::sys::conns::sample());
        let screen = frame(&mut app, size).join("\n");
        assert!(screen.contains(" s ") && screen.to_lowercase().contains("look closer"), "{size:?}\n{screen}");
        on(&mut app, c('s'));
        walk(&mut app, size, "Look closer");
        // the last field is the one that says what stays behind: all of it can be read
        on(&mut app, KeyCode::BackTab);
        let mut said = String::new();
        for _ in 0..12 {
            said += &words(&frame(&mut app, size));
            press(&mut app, KeyCode::PageDown);
        }
        for w in ["Ask the kernel who", "cpb_rootkit_bpf", "detection agent", "for two minutes."] {
            assert!(said.contains(w), "{size:?}: {w}\n{said}");
        }
        press(&mut app, KeyCode::Enter);
        assert_eq!(status(&app), "dry run: the list would look closer, reading packets on every interface, having the kernel note who makes each socket");

        let mut app = open(crate::sys::conns::sample_closer());
        let screen = frame(&mut app, size).join("\n");
        assert!(screen.contains("8 open, 4 closed · ") && screen.contains("12 dropped") && (size.0 < 120 || screen.contains("www.example.com") && screen.contains("QUIC?") && screen.contains("● Lo")), "{size:?}\n{screen}");
        on(&mut app, KeyCode::Down);
        on(&mut app, KeyCode::Enter);
        let buttons = |app: &App| match &app.dialog {
            Some(Dialog::Detail { actions, .. }) => actions.iter().map(|a| a.0.clone()).collect::<Vec<_>>(),
            _ => panic!("no box"),
        };
        assert_eq!(buttons(&app), ["p  Its program", "w  WHOIS of the remote end"]);
        let mut said = String::new();
        for _ in 0..12 {
            said += &words(&frame(&mut app, size));
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Down);
        }
        for w in ["Name www.example.com, as the client asked for it (TLS)", "Program by the process that holds the socket", "tables and its packets on eth0"] {
            assert!(said.contains(w), "{size:?}: {w}\n{said}");
        }
        on(&mut app, KeyCode::Esc);
        on(&mut app, c('t'));
        let rows = frame(&mut app, size);
        assert!(words(&rows).contains("Who tried ports here") && words(&rows).contains("203.0.113.77 4211 ports in 4300 packets"), "{size:?}\n{}", rows.join("\n"));
        assert!(buttons(&app).is_empty(), "{:?}", buttons(&app));
        on(&mut app, KeyCode::Esc);
        on(&mut app, c('s'));
        assert!(status(&app).starts_with("not looking closer any more"), "{}", status(&app));
    }
}

/// What a box's button opens doesn't offer that button again: pressed there, it only put the same box on top once
/// more (WHOIS on WHOIS, a packet with all its bytes on itself).
#[test]
fn a_button_isnt_offered_by_what_it_opened() {
    use crate::views::NETWORK;
    let _alone = crate::progress::alone();
    let mut app = app();
    app.views[NETWORK] = crate::views::with_connections(crate::sys::conns::sample());
    (app.cur, app.side_focus) = (NETWORK, false);
    app.activated[NETWORK] = true;
    app.views[NETWORK].set_tab(2, &app.sh);
    let on = |app: &mut App, k: KeyCode| app.on_key(KeyEvent::new(k, KeyModifiers::NONE));
    let keys = |app: &App| match &app.dialog {
        Some(Dialog::Detail { actions, .. }) => actions.iter().map(|a| a.1).collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    on(&mut app, KeyCode::Enter);
    assert_eq!(keys(&app), [KeyCode::Char('p'), KeyCode::Char('w')]);
    // the address is one for documents: nobody is asked
    on(&mut app, KeyCode::Char('w'));
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while app.back.is_empty() || !matches!(app.dialog, Some(Dialog::Detail { .. })) {
        assert!(std::time::Instant::now() < until, "no box");
        std::thread::sleep(std::time::Duration::from_millis(5));
        app.poll_dialog();
    }
    assert_eq!(keys(&app), [KeyCode::Char('p')]);
    on(&mut app, KeyCode::Esc);
    assert_eq!(keys(&app), [KeyCode::Char('p'), KeyCode::Char('w')], "the box under it keeps its own");
}
