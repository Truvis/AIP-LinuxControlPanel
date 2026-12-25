// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! `ctrlpanel investigate` and `ctrlpanel guide`: the Investigate section and the guide on the command
//! line. In an incident there is often only an SSH session, or a script that asks twenty machines the
//! same question; so each of these answers in text or JSON, and exits 2 when it found something.

use std::process::ExitCode;

use ratatui::text::Line;

use crate::distro::Distro;
use crate::security::Ctx;
use crate::sys::forensics::evidence::{self, Order};
use crate::sys::forensics::timeline::{self, stamp};
use crate::sys::forensics::{file, history, indicators};
use crate::sys::preload::Level;
use crate::util::{self, sanitize};
use crate::{Opts, dry, paint};

const USAGE: &str = "usage: ctrlpanel investigate timeline [FROM [TO]] [csv] | bodyfile | commands [--all] | files | file PATH | sweep FILE|-|INDICATOR... | collect [DIR] [case ID] [by NAME] [why TEXT] [files off] [secrets on] | list [DIR] | verify ARCHIVE; see `ctrlpanel --help`";

/// An error on standard error, and exit status 1.
fn fail(e: impl AsRef<str>) -> ExitCode {
    eprintln!("{}", e.as_ref());
    ExitCode::from(1)
}

/// 2 when something was found that needs somebody at once.
fn found(alert: bool) -> ExitCode {
    if alert { ExitCode::from(2) } else { ExitCode::SUCCESS }
}

/// [`found`], and 3 where there is no alert, but a part was left out: a script that asks many machines has to
/// know which of them gave half an answer.
fn answered(alert: bool, part: bool) -> ExitCode {
    if part && !alert { ExitCode::from(3) } else { found(alert) }
}

/// Print `v` as JSON.
fn json(v: &impl serde::Serialize) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// `text` in the colour of `l`.
fn shade(text: &str, l: Level) -> String {
    match l {
        Level::Alert => paint(text, "1;31"),
        Level::Review => paint(text, "33"),
        Level::Info => text.to_string(),
    }
}

/// Lines made for a box, on standard output.
fn show(lines: Vec<Line<'static>>) {
    for row in rows(lines) {
        println!("{row}");
    }
}

/// The rows of such lines: headings and marked text keep their colour, and what is wider than the terminal
/// or a page is broken as the box does. A box draws no control characters and a terminal acts on them, so
/// whatever a file's name or its content brought along is taken out here at the latest.
fn rows(lines: Vec<Line<'static>>) -> Vec<String> {
    use ratatui::style::Modifier;
    let shown = |s: &ratatui::text::Span| {
        let text = sanitize(&s.content);
        match s.style.fg {
            Some(c) if c == crate::ui::RED => paint(&text, "1;31"),
            Some(c) if c == crate::ui::YELLOW => paint(&text, "33"),
            Some(c) if c == crate::ui::GREEN => paint(&text, "32"),
            _ if s.style.add_modifier.contains(Modifier::BOLD) => paint(&text, "1"),
            _ => text,
        }
    };
    let broken = crate::app::aligned(lines).into_iter().flat_map(|l| crate::ui::wrap_line(&l, 100));
    broken.map(|row| row.spans.iter().map(shown).collect::<String>().trim_end().to_string()).collect()
}

/// The addresses of what `text` names, under it.
fn references(text: &str) {
    let v = crate::refs::find(text, true);
    if !v.is_empty() {
        println!("\n{}", paint("References", "1"));
        for l in v {
            println!("  {}", l.path);
        }
    }
}

/// ctrlpanel guide [SECTION [PAGE]]: what a page is for, or the list of the pages.
pub fn guide_cmd(rest: &[String]) -> ExitCode {
    let all = crate::guide::contents();
    let same = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
    let Some(name) = rest.first() else {
        for (s, pages) in &all {
            println!("{}", paint(s, "1"));
            println!("  {}", pages.join(", "));
        }
        println!("\nctrlpanel guide SECTION [PAGE] prints one, for example: ctrlpanel guide security auditd");
        return ExitCode::SUCCESS;
    };
    let Some((section, pages)) = all.iter().find(|(s, _)| same(s, name)) else {
        return fail(format!("no section {}: `ctrlpanel guide` lists them", sanitize(name)));
    };
    // a page's name can have several words, quoted or not
    let want = rest[1..].join(" ");
    let chosen: Vec<&String> = pages.iter().filter(|p| want.is_empty() || same(p, &want)).collect();
    if chosen.is_empty() && !pages.is_empty() {
        return fail(format!("{section} has no page {}: {}", sanitize(&want), pages.join(", ")));
    }
    if pages.is_empty() {
        println!("{}\n", paint(section, "1;4"));
        show(crate::guide::lines(section, ""));
        references(&crate::guide::text(section, ""));
    }
    for (i, p) in chosen.iter().enumerate() {
        println!("{}{}\n", if i > 0 { "\n" } else { "" }, paint(&format!("{section} › {p}"), "1;4"));
        show(crate::guide::lines(section, p));
        references(&crate::guide::text(section, p));
    }
    ExitCode::SUCCESS
}

/// ctrlpanel investigate: the time line, the shell histories, files, indicators and evidence.
pub fn investigate_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let ctx = Ctx::system(d.family);
    if !util::is_root() && !matches!(words.first(), None | Some(&"list" | &"verify")) {
        eprintln!("without root only a part can be read: other accounts' files, most logs and other people's programs are left out");
    }
    match words.as_slice() {
        ["timeline", times @ ..] => timeline_cmd(&ctx, times, o),
        ["bodyfile"] => {
            let (text, note) = timeline::bodyfile_of(&ctx.root);
            print!("{text}");
            if let Some(n) = note {
                eprintln!("{n}");
            }
            ExitCode::SUCCESS
        }
        ["commands"] => commands_cmd(&ctx, o),
        ["files"] => {
            let v = file::candidates(&ctx);
            if o.json {
                json(&v);
            } else {
                if v.files.is_empty() {
                    println!("no file stands out by its place");
                }
                for c in &v.files {
                    println!("{}  {}  {:>10}  {}", shade(&format!("{:<6}", c.level.label()), c.level), stamp(c.changed), util::fmt_bytes(c.size), c.path);
                    println!("{:8}{}", "", paint(&c.why, "2"));
                }
                if !v.left_out.is_empty() {
                    println!("this isn't the whole list. Left out: {}", v.left_out.join("; "));
                }
            }
            answered(v.files.iter().any(|c| c.level == Level::Alert), !v.left_out.is_empty())
        }
        ["file", path] => match file::examine(&ctx, path) {
            Ok(f) => {
                if o.json {
                    json(&f);
                } else {
                    println!("{}\n", paint(&f.path, "1;4"));
                    show(crate::views::investigate::facts_lines(&f));
                    references(&f.notes.iter().map(|n| format!("{} {}\n", n.what, n.why)).collect::<String>());
                }
                found(f.notes.iter().any(|n| n.level == Level::Alert))
            }
            Err(e) => fail(e),
        },
        ["sweep", first, ..] => {
            // the list's own bytes, where it is a file or comes through a pipe: a file with the same isn't a
            // find
            let source = match *first {
                "-" => match piped(&mut std::io::stdin().lock(), crate::fsys::READ_MAX) {
                    Ok(b) => b,
                    Err(e) => return fail(format!("standard input: {e}")),
                },
                // a path that is a file here holds the indicators; one to look for goes after `path`
                p if words.len() == 2 && std::path::Path::new(p).is_file() => match crate::fsys::read_file(std::path::Path::new(p)) {
                    Ok(b) => b,
                    Err(e) => return fail(util::unreadable(&sanitize(p), &e)),
                },
                _ => return sweep_cmd(&ctx, indicators::typed(&words[1..]), o),
            };
            let want = indicators::parse(&String::from_utf8_lossy(&source));
            sweep_cmd(&ctx, indicators::Wanted { source, ..want }, o)
        }
        ["collect", args @ ..] => collect_cmd(&ctx, args, o),
        ["list"] | ["list", _] => {
            let dir = words.get(1).copied().unwrap_or(evidence::DIR);
            let v = match evidence::archives(&ctx, dir) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            if o.json {
                json(&v.iter().map(|(p, n, t)| serde_json::json!({ "archive": p, "bytes": n, "made": t })).collect::<Vec<_>>());
            } else if v.is_empty() {
                println!("no evidence archive in {}", sanitize(dir));
            } else {
                for (p, n, t) in v {
                    println!("{}  {:>10}  {}", stamp(t), util::fmt_bytes(n), sanitize(&p));
                }
            }
            ExitCode::SUCCESS
        }
        ["verify", path] => match evidence::verify(path) {
            Ok(c) => {
                if o.json {
                    json(&c);
                } else {
                    show(crate::views::investigate::checked_lines(path, &c));
                }
                found(!c.whole())
            }
            Err(e) => fail(e),
        },
        _ => fail(USAGE),
    }
}

/// The time line, as text, JSON or CSV.
fn timeline_cmd(ctx: &Ctx, words: &[&str], o: &Opts) -> ExitCode {
    let (csv, times) = match words {
        [t @ .., "csv"] => (true, t),
        t => (false, t),
    };
    if times.len() > 2 || (csv && o.json) {
        return fail("usage: ctrlpanel investigate timeline [FROM [TO]] [csv | --json]  (a time with a space in it goes in quotes: \"2026-12-24 10:00\")");
    }
    let now = util::now_epoch() as i64;
    let mut at = [now - 86_400, now];
    for (i, t) in times.iter().enumerate() {
        match timeline::moment(t, now) {
            Some(x) => at[i] = x,
            None => return fail(format!("not a time: {} (2026-12-24, \"2026-12-24 10:00\", or how long ago: 90m, 6h, 3d)", sanitize(t))),
        }
    }
    if at[0] >= at[1] {
        return fail("FROM has to be before TO");
    }
    let t = timeline::collect(ctx, at[0], at[1]);
    if csv {
        print!("{}", timeline::csv(&t));
    } else if o.json {
        json(&t);
    } else {
        for e in &t.events {
            println!("{}  {:<9} {:<12} {}", stamp(e.at), e.source.label(), e.who, shade(&e.what, e.level));
            if !e.why.is_empty() {
                println!("{:43}{}", "", paint(&e.why, "2"));
            }
        }
        println!("{} events from {} to {}, {} worth a look", t.events.len(), stamp(t.from), stamp(t.to), t.events.iter().filter(|e| e.level != Level::Info).count());
    }
    for (name, r) in &t.read {
        if let Err(e) = r {
            eprintln!("not read, or not all of it: {name}: {e}");
        }
    }
    if t.cut {
        eprintln!("more than 20,000 events: of some kinds only the newest are shown, choose a shorter window");
    }
    ExitCode::SUCCESS
}

/// The shell histories: what deserves a look, or everything.
fn commands_cmd(ctx: &Ctx, o: &Opts) -> ExitCode {
    let (cmds, notes) = history::collect(&ctx.root);
    let v: Vec<&history::Command> = cmds.iter().filter(|c| o.all || c.level != Level::Info).collect();
    if o.json {
        json(&serde_json::json!({ "commands": v, "files": notes.iter().map(|(f, l, w)| serde_json::json!({ "file": f, "level": l, "what": w })).collect::<Vec<_>>() }));
    } else {
        for (f, l, w) in &notes {
            println!("{}  {f}: {w}", shade(&format!("{:<6}", l.label()), *l));
        }
        for c in &v {
            println!("{}  {:<19}  {:<12} {}", shade(&format!("{:<6}", c.level.label()), c.level), if c.at > 0 { stamp(c.at) } else { "not noted".into() }, c.user, c.text);
            if !c.why.is_empty() {
                println!("{:42}{}", "", paint(&c.why, "2"));
            }
        }
        println!("{} commands read, {} worth a look", cmds.len(), cmds.iter().filter(|c| c.level != Level::Info).count());
    }
    found(v.iter().any(|c| c.level == Level::Alert) || notes.iter().any(|n| n.1 == Level::Alert))
}

/// All of what comes through a pipe, up to `max` bytes, as much as a file may have. More is an error: a list
/// that was cut would answer for what was never looked for.
fn piped(r: &mut dyn std::io::Read, max: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut b = Vec::new();
    r.take(max + 1).read_to_end(&mut b).map_err(|e| e.to_string())?;
    if b.len() as u64 > max { Err(format!("larger than {}", util::fmt_bytes(max))) } else { Ok(b) }
}

/// Look for the indicators on this machine.
fn sweep_cmd(ctx: &Ctx, want: indicators::Wanted, o: &Opts) -> ExitCode {
    if want.list.is_empty() && want.ordinary.is_empty() {
        return fail("no indicator in that: a checksum, an address, a domain, a path or a file name");
    }
    if !o.json && !want.list.is_empty() {
        eprintln!("looking for {} indicators: {}", want.list.len(), util::ellipsize(&want.list.iter().map(|i| i.value.as_str()).collect::<Vec<_>>().join(", "), 200));
    }
    let s = indicators::sweep(ctx, want);
    if s.indicators.is_empty() {
        return fail(format!("nothing is left to look for; {}", s.answer().first().map_or("", String::as_str)));
    }
    if o.json {
        json(&s);
    } else {
        for m in &s.matches {
            println!("{}  {} ({}) in {}", shade(&format!("{:<6}", m.level.label()), m.level), m.indicator.value, m.indicator.kind.label(), m.place);
            println!("{:8}{}", "", paint(&m.what, "2"));
        }
        s.answer().iter().for_each(|l| println!("{l}"));
    }
    answered(s.matches.iter().any(|m| m.level == Level::Alert), !s.left_out.is_empty())
}

/// Collect the evidence into one archive.
fn collect_cmd(ctx: &Ctx, words: &[&str], o: &Opts) -> ExitCode {
    const HOW: &str = "usage: ctrlpanel investigate collect [DIR] [case ID] [by NAME] [why TEXT] [files off] [secrets on]";
    // so many lines of what wasn't collected: with more, the checksum below them would scroll out of sight
    const MISSED: usize = 60;
    let mut order = Order { dir: evidence::DIR.into(), examiner: util::actor(), files: true, ..Order::default() };
    let mut w = words;
    if let [d, more @ ..] = w
        && d.starts_with('/')
    {
        (order.dir, w) = (d.to_string(), more);
    }
    while let [k, v, more @ ..] = w {
        match (*k, *v) {
            ("case", v) => order.case = v.into(),
            ("by", v) => order.examiner = v.into(),
            ("why", v) => order.note = v.into(),
            ("files", "on" | "off") => order.files = *v == "on",
            ("secrets", "on" | "off") => order.secrets = *v == "on",
            _ => return fail(HOW),
        }
        w = more;
    }
    if !w.is_empty() {
        return fail(HOW);
    }
    if order.dir != evidence::DIR && !std::path::Path::new(&order.dir).is_dir() {
        return fail(format!("{} isn't a directory: mount the disk or make it first", sanitize(&order.dir)));
    }
    if o.dry {
        return dry(&format!(
            "copy {} into one archive in {}{}",
            if order.files { "processes, connections and the kernel's state, then logs, configuration and start-up entries" } else { "processes, connections and the kernel's state" },
            sanitize(&order.dir),
            if order.secrets { ", with password files, private keys and the programs' environments" } else { "" }
        ));
    }
    let r = crate::engine::held(|| evidence::collect(ctx, &order, &|s| if !o.json { eprintln!("{s}") }));
    match r {
        Ok(done) if o.json => json(&done),
        Ok(done) => {
            for (what, why) in done.missed.iter().take(MISSED) {
                eprintln!("not collected: {}: {why}", sanitize(what));
            }
            if done.missed.len() > MISSED {
                eprintln!("and {} more: not-collected.tsv in the archive has them all", done.missed.len() - MISSED);
            }
            println!("{}", done.archive);
            println!("SHA-256  {}", paint(&done.sha256, "1"));
            println!("{} members, {}, in {}", done.members, util::fmt_bytes(done.bytes), util::fmt_duration(done.seconds));
            println!("write the checksum down somewhere else: it is what proves later that the archive wasn't changed");
        }
        Err(e) => return fail(e),
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a hostile file name put into a line doesn't reach the terminal.
    #[test]
    fn nothing_to_act_on_is_printed() {
        let l = vec![Line::from("a\x1b]0;OWNED\x07b\u{9b}2J.desktop"), Line::from(ratatui::text::Span::styled("c\x1b[2Jd", crate::ui::fg(crate::ui::RED)))];
        let text = rows(l).join("");
        assert!(!text.contains("\x1b]") && !text.contains("\x1b[2J") && !text.contains(['\x07', '\u{9b}']) && text.contains("OWNED"), "{text:?}");
    }

    /// A list through a pipe is read whole or not at all.
    #[test]
    fn a_list_isn_t_cut() {
        let list = b"203.0.113.9\n".repeat(500);
        assert_eq!(piped(&mut &list[..], list.len() as u64).as_ref(), Ok(&list));
        assert!(piped(&mut &list[..], list.len() as u64 - 1).unwrap_err().starts_with("larger than"));
    }
}
