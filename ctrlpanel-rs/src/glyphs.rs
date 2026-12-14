// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Symbols every terminal can show. The panel draws with Unicode (rounded corners, eighth-block
//! bars, arrows, triangles, a braille spinner); a terminal that can't show a glyph draws a box or
//! a question mark in its place. So each frame, once drawn, goes through [`apply`], which puts a
//! glyph the terminal has in place of each one it lacks, at one of three levels:
//!
//! - Unicode: as drawn (a graphical terminal emulator with a UTF-8 locale).
//! - Console: the Linux text console (TERM=linux), whose fonts hold a few hundred glyphs. The set
//!   below is what every one of the console fonts the supported distributions set up holds, read
//!   from the fonts' own Unicode tables: Debian's and Ubuntu's console-setup fonts (Lat15-Fixed16,
//!   Lat15-Terminus16, Lat2-Terminus16, Uni2-Fixed16, Uni2-TerminusBold16, Uni2-VGA16), the RHEL
//!   family's and Fedora's eurlatgr (latarcyrheb-sun16 before RHEL 8) and kbd's default8x16 (the
//!   VGA set the kernel's built-in font has, where no font is set, as on Arch). eurlatgr has no
//!   rounded corners and no ▸ or ▲; none of them has eighth blocks, ◆ or braille.
//! - ASCII: a locale that isn't UTF-8 (LANG=C or POSIX, an ISO-8859 one), or a VT100-class TERM.
//!
//! Which one: CTRLPANEL_SYMBOLS, else the Symbols setting, else [`detect`]. Unset locale variables
//! count as UTF-8 (the terminal emulators in use today are), as htop's check of the locale's
//! character set doesn't: a `docker exec` with no LANG keeps the Unicode drawing.

use std::sync::atomic::{AtomicU8, Ordering};

/// What the terminal can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    Unicode,
    Console,
    Ascii,
}

impl Tier {
    /// As the setting and CTRLPANEL_SYMBOLS name it.
    pub fn name(self) -> &'static str {
        match self {
            Tier::Unicode => "unicode",
            Tier::Console => "console",
            Tier::Ascii => "ascii",
        }
    }

    /// From the setting's or CTRLPANEL_SYMBOLS's word; None for "auto" and anything else.
    pub fn parse(s: &str) -> Option<Tier> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unicode" | "utf8" | "utf-8" => Some(Tier::Unicode),
            "console" | "linux" | "linux console" => Some(Tier::Console),
            "ascii" | "plain" => Some(Tier::Ascii),
            _ => None,
        }
    }
}

static TIER: AtomicU8 = AtomicU8::new(0);

/// The level in use.
pub fn tier() -> Tier {
    match TIER.load(Ordering::Relaxed) {
        1 => Tier::Console,
        2 => Tier::Ascii,
        _ => Tier::Unicode,
    }
}

/// Use this level from the next frame.
pub fn set_tier(t: Tier) {
    TIER.store(
        match t {
            Tier::Unicode => 0,
            Tier::Console => 1,
            Tier::Ascii => 2,
        },
        Ordering::Relaxed,
    );
}

/// The level for a terminal: TERM, and the locale (LC_ALL, else LC_CTYPE, else LANG: the first
/// one set decides, as for setlocale(3)).
pub fn detect(term: Option<&str>, lc_all: Option<&str>, lc_ctype: Option<&str>, lang: Option<&str>) -> Tier {
    let locale = [lc_all, lc_ctype, lang].into_iter().flatten().find(|v| !v.is_empty());
    let utf8 = |v: &str| {
        let v = v.to_ascii_lowercase();
        v.contains("utf-8") || v.contains("utf8")
    };
    if locale.is_some_and(|v| !utf8(v)) {
        return Tier::Ascii;
    }
    match term.unwrap_or("") {
        "linux" => Tier::Console,
        t if t == "dumb" || t == "ansi" || t.starts_with("vt1") || t.starts_with("vt2") => Tier::Ascii,
        _ => Tier::Unicode,
    }
}

/// The level from this process's environment, and where it came from.
pub fn from_env(setting: &str) -> (Tier, &'static str) {
    let var = |k: &str| std::env::var(k).ok();
    if let Some(t) = var("CTRLPANEL_SYMBOLS").as_deref().and_then(Tier::parse) {
        return (t, "CTRLPANEL_SYMBOLS");
    }
    if let Some(t) = Tier::parse(setting) {
        return (t, "the Symbols setting");
    }
    (detect(var("TERM").as_deref(), var("LC_ALL").as_deref(), var("LC_CTYPE").as_deref(), var("LANG").as_deref()), "this terminal (TERM and the locale)")
}

/// Beyond ASCII, what every console font named above holds (the intersection of their Unicode
/// tables).
const CONSOLE: &str = " ¡£§«¬°±µ¶·»¿ÄÇÉÑÖÜßàáâäçèéêëíîñóôö÷úüπ•─│┌┐└┘├┤┬┴┼═║╔╗╚╝╠╣╦╩╬█░▒";

/// A glyph the console set lacks: what the console draws (from CONSOLE or ASCII), then what plain
/// ASCII draws.
fn substitute(c: char) -> Option<(&'static str, &'static str)> {
    Some(match c {
        // borders: rounded corners square, heavy lines double
        '╭' => ("┌", "+"),
        '╮' => ("┐", "+"),
        '╰' => ("└", "+"),
        '╯' => ("┘", "+"),
        '─' | '╌' | '┄' => ("─", "-"),
        '│' | '╎' | '┆' => ("│", "|"),
        '┌' | '┐' | '└' | '┘' | '├' | '┤' | '┬' | '┴' | '┼' => (CORNER_SAME, "+"),
        '━' => ("═", "="),
        '┃' => ("║", "|"),
        '═' => ("═", "="),
        '║' => ("║", "|"),
        '╔' | '╗' | '╚' | '╝' | '╠' | '╣' | '╦' | '╩' | '╬' => (CORNER_SAME, "+"),
        '┏' | '┓' | '┗' | '┛' | '┣' | '┫' | '┳' | '┻' | '╋' => ("╬", "+"),
        // bars: a part of a cell rounds to empty or full; heights to shades
        '█' => ("█", "#"),
        '▉' | '▊' | '▋' | '▌' | '▐' | '▓' | '■' => ("█", "#"),
        '▍' | '▎' | '▏' => (" ", " "),
        '▁' | '▂' => ("░", "."),
        '▃' | '▄' | '▅' => ("▒", ":"),
        '▆' | '▇' => ("█", "#"),
        '▀' => (" ", " "),
        '░' => ("░", "."),
        '▒' => ("▒", ":"),
        // markers
        '▸' | '▶' | '►' | '›' | '»' | '→' | '⟶' | '↳' => (">", ">"),
        '◂' | '◀' | '◄' | '‹' | '«' | '←' => ("<", "<"),
        '▾' | '▼' | '↓' | '⇩' | '⤵' => ("v", "v"),
        '▲' | '↑' | '⇪' | '⏏' => ("^", "^"),
        '⇄' | '↔' => ("=", "="),
        '↻' => ("@", "@"),
        '◆' | '◇' | '★' | '⚙' | '✱' => ("•", "*"),
        '●' | '◉' => ("•", "*"),
        '○' | '◐' | '◯' => ("o", "o"),
        '•' => ("•", "*"),
        '·' => ("·", "."),
        '✓' | '✔' | '☑' => ("+", "+"),
        '✗' | '✕' | '✖' | '×' => ("x", "x"),
        '☐' => ("o", "o"),
        '⚠' => ("!", "!"),
        'ℹ' | 'ⓘ' => ("i", "i"),
        '✎' => ("~", "~"),
        '✉' => ("@", "@"),
        '⧉' | '☰' => ("=", "="),
        '⊘' => ("-", "-"),
        // text
        '…' => (".", "."),
        '—' | '–' => ("-", "-"),
        '≤' => ("<", "<"),
        '≥' => (">", ">"),
        '°' => ("°", "o"),
        'µ' => ("µ", "u"),
        '±' => ("±", "+"),
        'Δ' => ("d", "d"),
        '\u{a0}' => (" ", " "),
        _ => return None,
    })
}

/// A box-drawing glyph the console set has as it is.
const CORNER_SAME: &str = "";

/// What to draw instead of the grapheme `s` at level `t`: None when it can stay.
pub fn fallback(s: &str, t: Tier) -> Option<String> {
    if t == Tier::Unicode || s.is_ascii() {
        return None;
    }
    let mut chars = s.chars();
    let c = chars.next()?;
    // a grapheme of several characters (a letter and its accents, an emoji sequence): its first
    // one stands for it
    let alone = chars.next().is_none();
    match t {
        Tier::Console if alone && CONSOLE.contains(c) => None,
        Tier::Console => Some(match substitute(c) {
            Some(("", _)) => c.to_string(),
            Some((con, _)) => con.to_string(),
            None if ('\u{2800}'..='\u{28ff}').contains(&c) => spinner(c).to_string(),
            None => latin(c).to_string(),
        }),
        _ => Some(match substitute(c) {
            Some((_, a)) => a.to_string(),
            None if ('\u{2800}'..='\u{28ff}').contains(&c) => spinner(c).to_string(),
            None => latin(c).to_string(),
        }),
    }
}

/// A braille cell: the spinner's frames turn as | / - \, any other one is a dot (or blank).
fn spinner(c: char) -> &'static str {
    match c {
        '⠋' | '⠼' | '⠇' => "|",
        '⠙' | '⠴' | '⠏' => "/",
        '⠹' | '⠦' => "-",
        '⠸' | '⠧' => "\\",
        '\u{2800}' => " ",
        _ => ".",
    }
}

/// A letter with an accent as the letter (é as e), anything else a question mark.
fn latin(c: char) -> &'static str {
    const PLAIN: [(&str, &str); 12] = [("àáâãäåā", "a"), ("çćč", "c"), ("èéêëēěę", "e"), ("ìíîïī", "i"), ("ñńň", "n"), ("òóôõöøō", "o"), ("ùúûüūů", "u"), ("ýÿ", "y"), ("šś", "s"), ("žźż", "z"), ("ř", "r"), ("ß", "s")];
    let lower: String = c.to_lowercase().collect();
    PLAIN.iter().find(|(set, _)| set.contains(lower.as_str())).map_or("?", |(_, p)| p)
}

/// Swap every glyph of a drawn frame the terminal can't show for one it can.
pub fn apply(buf: &mut ratatui::buffer::Buffer) {
    apply_at(buf, tier());
}

/// [`apply`] at a given level.
fn apply_at(buf: &mut ratatui::buffer::Buffer, t: Tier) {
    if t == Tier::Unicode {
        return;
    }
    for cell in buf.content.iter_mut() {
        if let Some(r) = fallback(cell.symbol(), t) {
            cell.set_symbol(&r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The level from TERM and the locale.
    #[test]
    fn detects() {
        assert_eq!(detect(Some("xterm-256color"), None, None, Some("en_US.UTF-8")), Tier::Unicode);
        assert_eq!(detect(Some("linux"), None, None, Some("C.UTF-8")), Tier::Console);
        assert_eq!(detect(Some("xterm-256color"), None, None, Some("C")), Tier::Ascii);
        assert_eq!(detect(Some("xterm"), Some("POSIX"), None, Some("en_US.UTF-8")), Tier::Ascii, "LC_ALL wins");
        assert_eq!(detect(Some("xterm"), Some(""), Some("de_DE.ISO-8859-1"), Some("en_US.UTF-8")), Tier::Ascii, "then LC_CTYPE");
        assert_eq!(detect(Some("vt100"), None, None, None), Tier::Ascii);
        assert_eq!(detect(Some("dumb"), None, None, None), Tier::Ascii);
        assert_eq!(detect(Some("xterm-256color"), None, None, None), Tier::Unicode, "no locale set: a UTF-8 terminal");
        assert_eq!(detect(None, None, None, Some("en_GB.utf8")), Tier::Unicode);
        assert_eq!((Tier::parse("Console"), Tier::parse("auto"), Tier::parse(" ASCII ")), (Some(Tier::Console), None, Some(Tier::Ascii)));
    }

    /// Every glyph the panel's sources use maps to something the level can show: for the console
    /// a character of CONSOLE (or ASCII), for ASCII an ASCII string.
    #[test]
    fn every_glyph_has_a_safe_stand_in() {
        let mut seen = std::collections::BTreeSet::new();
        for dir in ["src", "src/views", "src/sys", "src/security", "src/sys/appstats", "src/sys/ifaces"] {
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if e.path().extension().is_some_and(|x| x == "rs") {
                    seen.extend(std::fs::read_to_string(e.path()).unwrap_or_default().chars().filter(|c| !c.is_ascii()));
                }
            }
        }
        // what ratatui itself draws: its border sets, scrollbar and sparkline
        seen.extend("╭╮╰╯─│┌┐└┘═║╔╗╚╝━┃┏┓┗┛▲▼◄►▁▂▃▄▅▆▇█".chars());
        assert!(seen.len() > 50, "{seen:?}");
        for c in seen {
            let s = c.to_string();
            match fallback(&s, Tier::Console) {
                None => assert!(CONSOLE.contains(c), "{c} kept on the console but not in its fonts"),
                Some(r) => assert!(r.chars().all(|x| x.is_ascii() || CONSOLE.contains(x)), "{c} -> {r} on the console"),
            }
            let a = fallback(&s, Tier::Ascii).unwrap_or(s.clone());
            assert!(a.is_ascii(), "{c} -> {a} in ASCII");
            assert_eq!(fallback(&s, Tier::Unicode), None);
        }
    }

    /// Some stand-ins, and a frame swapped in place.
    #[test]
    fn swaps_a_frame() {
        assert_eq!(fallback("╭", Tier::Console).as_deref(), Some("┌"));
        assert_eq!(fallback("─", Tier::Console), None);
        assert_eq!(fallback("─", Tier::Ascii).as_deref(), Some("-"));
        assert_eq!(fallback("▸", Tier::Console).as_deref(), Some(">"));
        assert_eq!(fallback("▊", Tier::Ascii).as_deref(), Some("#"));
        assert_eq!(fallback("é", Tier::Console), None);
        assert_eq!(fallback("é", Tier::Ascii).as_deref(), Some("e"));
        assert_eq!(fallback("ř", Tier::Console).as_deref(), Some("r"));
        assert_eq!(fallback("⠹", Tier::Ascii).as_deref(), Some("-"));
        assert_eq!(fallback("日", Tier::Ascii).as_deref(), Some("?"));
        let mut b = ratatui::buffer::Buffer::empty(ratatui::layout::Rect::new(0, 0, 6, 1));
        b.set_string(0, 0, "╭─▸ é╮", ratatui::style::Style::new());
        apply_at(&mut b, Tier::Ascii);
        let row: String = (0..6).map(|x| b[(x, 0)].symbol().to_string()).collect();
        assert_eq!(row, "+-> e+");
    }
}
