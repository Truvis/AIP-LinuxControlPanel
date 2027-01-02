// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Markdown as terminal lines: what the panel's reports use (CommonMark's headings, lists,
//! block quotes, code fences, rules, emphasis, code spans, links and images, and GitHub's pipe
//! tables), drawn with the theme's colours. HTML is shown as its text (an image as its alt
//! text). A Mermaid block can't be drawn here: it shows as its source, labelled.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::ui::*;

/// Split a table row into its cells: `| a | b |` (outer pipes optional, `\|` a literal pipe).
fn cells(row: &str) -> Vec<String> {
    let t = row.trim();
    let t = t.strip_prefix('|').unwrap_or(t);
    let t = t.strip_suffix('|').filter(|s| !s.ends_with('\\')).unwrap_or(t);
    let mut out = vec![String::new()];
    let mut esc = false;
    for c in t.chars() {
        match c {
            '\\' if !esc => esc = true,
            '|' if !esc => out.push(String::new()),
            _ => {
                if esc && c != '|' {
                    out.last_mut().unwrap().push('\\');
                }
                out.last_mut().unwrap().push(c);
                esc = false;
            }
        }
    }
    out.into_iter().map(|c| c.trim().to_string()).collect()
}

/// A delimiter row: `|---|:--:|`.
fn is_delimiter(row: &str) -> bool {
    let c = cells(row);
    !c.is_empty() && c.iter().all(|x| !x.is_empty() && x.chars().all(|ch| matches!(ch, '-' | ':')) && x.contains('-'))
}

/// HTML tags out; an image keeps its alt text, a line break becomes a space.
fn strip_html(s: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    // the next >, looked for again only once it is behind: not to the end of the line for every <
    let mut end = s.find('>');
    while let Some(i) = s[at..].find('<').map(|i| at + i) {
        out.push_str(&s[at..i]);
        if end.is_some_and(|j| j < i) {
            end = s[i..].find('>').map(|j| i + j);
        }
        match end {
            Some(j) if s[i + 1..j].chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '/') => {
                let tag = &s[i + 1..j];
                if tag.starts_with("img") {
                    let alt = tag.split("alt=\"").nth(1).and_then(|a| a.split('"').next()).unwrap_or("image");
                    out.push_str(&format!("[{alt}]"));
                } else if tag.starts_with("br") {
                    out.push(' ');
                }
                at = j + 1;
            }
            _ => {
                out.push('<');
                at = i + 1;
            }
        }
    }
    out.push_str(&s[at..]);
    out
}

/// Inline Markdown in one line of text: **strong**, *emphasis* (and the underscore forms at
/// word edges), `code`, [links](url), ![images](src), backslash escapes.
pub fn inline(text: &str, base: Style) -> Vec<Span<'static>> {
    let text = strip_html(text);
    let chars: Vec<char> = text.chars().collect();
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut buf = String::new();
    let (mut bold, mut italic) = (false, false);
    let style = |b: bool, it: bool| {
        let mut s = base;
        if b {
            s = s.add_modifier(Modifier::BOLD);
        }
        if it {
            s = s.add_modifier(Modifier::ITALIC);
        }
        s
    };
    let flush = |buf: &mut String, spans: &mut Vec<Span<'static>>, b: bool, it: bool| {
        if !buf.is_empty() {
            spans.push(Span::styled(std::mem::take(buf), style(b, it)));
        }
    };
    let word = |c: Option<&char>| c.is_some_and(|c| c.is_alphanumeric());
    // Where each mark can close, found once for the line: a report can hold a process's argument
    // of any length, and one of nothing but [ would be read to its end for each of them.
    let next = |c: char| {
        let mut v = vec![usize::MAX; chars.len() + 1];
        for i in (0..chars.len()).rev() {
            v[i] = if chars[i] == c { i } else { v[i + 1] };
        }
        v
    };
    let (bracket, paren) = (next(']'), next(')'));
    let underscore = chars.iter().rposition(|&c| c == '_').unwrap_or(0);
    // how many ` in a row from each place on, and where the runs of each length start
    let mut run = vec![0usize; chars.len() + 1];
    for i in (0..chars.len()).rev() {
        run[i] = if chars[i] == '`' { run[i + 1] + 1 } else { 0 };
    }
    let mut runs: std::collections::HashMap<usize, Vec<usize>> = Default::default();
    for i in (0..chars.len()).filter(|&i| run[i] > 0 && (i == 0 || run[i - 1] == 0)) {
        runs.entry(run[i]).or_default().push(i);
    }
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        // a backslash escapes punctuation
        if c == '\\' && chars.get(i + 1).is_some_and(|n| n.is_ascii_punctuation()) {
            buf.push(chars[i + 1]);
            i += 2;
            continue;
        }
        // `code`: as written, in its own colour; a run of ` with no other as long is text
        if c == '`' {
            let ticks = run[i];
            let close = runs.get(&ticks).and_then(|v| v.get(v.partition_point(|&j| j < i + ticks)));
            if let Some(&j) = close {
                flush(&mut buf, &mut spans, bold, italic);
                let code: String = chars[i + ticks..j].iter().collect();
                spans.push(Span::styled(code.trim().to_string(), Style::new().fg(CYAN)));
                i = j + ticks;
                continue;
            }
            buf.extend(&chars[i..i + ticks]);
            i += ticks;
            continue;
        }
        // ![alt](src) and [text](url)
        let image = c == '!' && chars.get(i + 1) == Some(&'[');
        if c == '[' || image {
            let open = if image { i + 1 } else { i };
            let close = bracket[open];
            if close != usize::MAX && chars.get(close + 1) == Some(&'(') && paren[close + 2] != usize::MAX {
                let end = paren[close + 2];
                flush(&mut buf, &mut spans, bold, italic);
                let label: String = chars[open + 1..close].iter().collect();
                let url: String = chars[close + 2..end].iter().collect();
                if image {
                    spans.push(Span::styled(format!("[image: {}]", if label.is_empty() { url.as_str() } else { label.as_str() }), fg(MUTED)));
                } else {
                    spans.extend(inline(&label, style(bold, italic).fg(ACCENT).add_modifier(Modifier::UNDERLINED)));
                    if url != label && !url.starts_with('#') {
                        spans.push(Span::styled(format!(" ({url})"), fg(DIM)));
                    }
                }
                i = end + 1;
                continue;
            }
        }
        // ** and __ toggle strong; * and _ emphasis (an underscore only at a word's edge)
        if (c == '*' || c == '_') && chars.get(i + 1) == Some(&c) {
            let before = if i > 0 { chars.get(i - 1) } else { None };
            if c == '*' || !(word(before) && word(chars.get(i + 2))) {
                flush(&mut buf, &mut spans, bold, italic);
                bold = !bold;
                i += 2;
                continue;
            }
        }
        if c == '*' || c == '_' {
            let before = if i > 0 { chars.get(i - 1) } else { None };
            let after = chars.get(i + 1);
            let opens = !italic && after.is_some_and(|a| !a.is_whitespace()) && (c == '*' || !word(before));
            let closes = italic && before.is_some_and(|b| !b.is_whitespace()) && (c == '*' || !word(after));
            if (opens || closes) && (c == '*' || underscore > i || closes) {
                flush(&mut buf, &mut spans, bold, italic);
                italic = !italic;
                i += 1;
                continue;
            }
        }
        buf.push(c);
        i += 1;
    }
    flush(&mut buf, &mut spans, bold, italic);
    spans
}

/// The text of a line's spans.
fn text_of(spans: &[Span]) -> String {
    spans.iter().map(|s| s.content.as_ref()).collect()
}

/// A pipe table: each column as wide as its widest cell (as shown), the header in bold over a
/// rule, the cells separated by │.
fn table(rows: &[Vec<String>], out: &mut Vec<Line<'static>>) {
    // a header of blank cells (a key and value table): straight to the rows
    let blank = rows.first().is_some_and(|h| h.iter().all(String::is_empty));
    let rows = if blank { &rows[1..] } else { rows };
    let headed = !blank;
    let shown: Vec<Vec<Vec<Span<'static>>>> = rows.iter().enumerate().map(|(r, row)| row.iter().map(|c| inline(c, if r == 0 { Style::new().fg(FG).add_modifier(Modifier::BOLD) } else { fg(FG) })).collect()).collect();
    let ncol = shown.iter().map(Vec::len).max().unwrap_or(0);
    let mut w = vec![0usize; ncol];
    for row in &shown {
        for (c, spans) in row.iter().enumerate() {
            w[c] = w[c].max(text_of(spans).chars().count());
        }
    }
    for (r, row) in shown.into_iter().enumerate() {
        let mut line: Vec<Span<'static>> = vec![Span::raw("  ")];
        for (c, width) in w.iter().enumerate() {
            let spans = row.get(c).cloned().unwrap_or_default();
            let pad = width - text_of(&spans).chars().count();
            line.extend(spans);
            line.push(Span::raw(" ".repeat(pad)));
            if c + 1 < ncol {
                line.push(Span::styled(" │ ", fg(DIM)));
            }
        }
        out.push(Line::from(line));
        if r == 0 && headed {
            let rule: Vec<String> = w.iter().map(|n| "─".repeat(*n)).collect();
            out.push(Line::from(Span::styled(format!("  {}", rule.join("─┼─")), fg(DIM))));
        }
    }
}

/// A Markdown document as lines for a text pane. Each line is sanitized first: an escape
/// sequence in the file is drawn as inert text, never sent to the terminal.
pub fn render(text: &str) -> Vec<Line<'static>> {
    let mut out: Vec<Line<'static>> = Vec::new();
    let owned: Vec<String> = text.lines().map(crate::util::sanitize).collect();
    let lines: Vec<&str> = owned.iter().map(String::as_str).collect();
    let mut i = 0;
    while i < lines.len() {
        let raw = lines[i];
        let t = raw.trim_start();
        // a fenced block: as written, with a bar down its left; Mermaid labelled
        if let Some(fence) = ["```", "~~~"].into_iter().find(|f| t.starts_with(f)) {
            let lang = t.trim_start_matches(fence).trim();
            if lang == "mermaid" {
                out.push(Line::from(Span::styled("  a Mermaid diagram (drawn by GitHub, GitLab and most Markdown viewers; its source here):", fg(MUTED))));
            } else if !lang.is_empty() && !matches!(lang, "text" | "plain" | "txt" | "console") {
                out.push(Line::from(Span::styled(format!("  {lang}"), fg(DIM))));
            }
            i += 1;
            while i < lines.len() && !lines[i].trim_start().starts_with(fence) {
                out.push(Line::from(vec![Span::styled("  ▏ ", fg(DIM)), Span::styled(lines[i].to_string(), Style::new().fg(CYAN))]));
                i += 1;
            }
            i += 1;
            continue;
        }
        // a pipe table: a header row, a delimiter row, then rows
        if t.starts_with('|') && lines.get(i + 1).is_some_and(|n| is_delimiter(n)) {
            let mut rows = vec![cells(t)];
            i += 2;
            while i < lines.len() && lines[i].trim_start().starts_with('|') {
                rows.push(cells(lines[i]));
                i += 1;
            }
            table(&rows, &mut out);
            continue;
        }
        // headings
        let hashes = t.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&hashes) && t[hashes..].starts_with(' ') {
            let title = t[hashes..].trim().trim_end_matches('#').trim();
            if !out.is_empty() && out.last().is_some_and(|l| !l.spans.is_empty()) {
                out.push(Line::from(""));
            }
            let (style, rule) = match hashes {
                1 => (Style::new().fg(ACCENT).add_modifier(Modifier::BOLD), Some('━')),
                2 => (Style::new().fg(PURPLE).add_modifier(Modifier::BOLD), Some('─')),
                _ => (Style::new().fg(FG).add_modifier(Modifier::BOLD), None),
            };
            let spans = inline(title, style);
            let n = text_of(&spans).chars().count();
            out.push(Line::from(spans));
            if let Some(r) = rule {
                out.push(Line::from(Span::styled(r.to_string().repeat(n.max(3)), fg(if hashes == 1 { ACCENT } else { DIM }))));
            }
            i += 1;
            continue;
        }
        // a thematic break
        let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() >= 3 && ["-", "*", "_"].iter().any(|c| compact.chars().all(|x| x.to_string() == *c)) {
            out.push(Line::from(Span::styled("─".repeat(60), fg(DIM))));
            i += 1;
            continue;
        }
        // a block quote
        if let Some(q) = t.strip_prefix('>') {
            let mut spans = vec![Span::styled("  ▎ ", fg(PURPLE))];
            spans.extend(inline(q.trim_start(), fg(MUTED).add_modifier(Modifier::ITALIC)));
            out.push(Line::from(spans));
            i += 1;
            continue;
        }
        // list items: a bullet or the number, indented by nesting
        let indent = raw.len() - t.len();
        let pad = "  ".repeat(1 + indent / 2);
        let bullet = ["- ", "* ", "+ "].into_iter().find(|b| t.starts_with(b));
        let number = t.split_once(". ").filter(|(n, _)| !n.is_empty() && n.len() <= 3 && n.chars().all(|c| c.is_ascii_digit()));
        if bullet.is_some() || number.is_some() {
            let (mark, rest) = match (bullet, number) {
                (Some(b), _) => ("•".to_string(), &t[b.len()..]),
                (_, Some((n, r))) => (format!("{n}."), r),
                _ => unreachable!(),
            };
            let (mark, rest) = if let Some(r) = rest.strip_prefix("[ ] ") {
                ("☐".to_string(), r)
            } else if let Some(r) = rest.strip_prefix("[x] ").or_else(|| rest.strip_prefix("[X] ")) {
                ("☑".to_string(), r)
            } else {
                (mark, rest)
            };
            let mut spans = vec![Span::styled(format!("{pad}{mark} "), fg(ACCENT))];
            spans.extend(inline(rest, fg(FG)));
            out.push(Line::from(spans));
            i += 1;
            continue;
        }
        if t.is_empty() {
            if out.last().is_some_and(|l| !l.spans.is_empty()) {
                out.push(Line::from(""));
            }
            i += 1;
            continue;
        }
        // a paragraph line
        let mut spans = vec![Span::raw(if indent >= 4 { "    " } else { "" })];
        spans.extend(inline(t, fg(FG)));
        out.push(Line::from(spans));
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(lines: &[Line]) -> Vec<String> {
        lines.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>()).collect()
    }

    #[test]
    fn headings_lists_quotes_rules() {
        let out = text(&render("# System report\n\nSome **bold** and *it* and `code`.\n\n## Findings\n- one\n  - nested\n1. first\n- [x] done\n> a note\n\n---\n"));
        assert_eq!(out[0], "System report");
        assert!(out[1].starts_with("━━━"), "{out:?}");
        assert!(out.contains(&"Some bold and it and code.".to_string()), "markers gone: {out:?}");
        assert!(out.contains(&"Findings".to_string()));
        assert!(out.contains(&"  • one".to_string()) && out.contains(&"    • nested".to_string()));
        assert!(out.contains(&"  1. first".to_string()) && out.contains(&"  ☑ done".to_string()));
        assert!(out.contains(&"  ▎ a note".to_string()));
        assert!(out.iter().any(|l| l.starts_with("────")));
    }

    #[test]
    fn inline_styles() {
        let s = inline("a **b** *c* `d` [e](http://x) ![f](g.png) snake_case_name \\*not\\*", fg(FG));
        let t: String = s.iter().map(|x| x.content.as_ref()).collect();
        assert_eq!(t, "a b c d e (http://x) [image: f] snake_case_name *not*");
        assert!(s.iter().any(|x| x.content == "b" && x.style.add_modifier.contains(Modifier::BOLD)));
        assert!(s.iter().any(|x| x.content == "c" && x.style.add_modifier.contains(Modifier::ITALIC)));
        assert!(s.iter().any(|x| x.content == "d" && x.style.fg == Some(CYAN)));
        assert!(!s.iter().any(|x| x.content.contains("snake") && x.style.add_modifier.contains(Modifier::ITALIC)), "underscores inside a word aren't emphasis");
    }

    /// A key and value table (blank header) has no header line; a text block no label.
    #[test]
    fn blank_header_and_text_blocks() {
        let out = text(&render("| | |\n|---|---|\n| Host | vm |\n\n```text\nscore\n```\n"));
        assert_eq!(out[0], "  Host │ vm", "{out:?}");
        assert!(!out.iter().any(|l| l.contains("─┼─") || l.trim() == "text"), "{out:?}");
    }

    #[test]
    fn tables_align() {
        let out = text(&render("| Check | Result |\n|---|:--:|\n| ssh-root-login | **fail** |\n| a \\| b | ok |\n"));
        assert_eq!(out[0], "  Check          │ Result");
        assert!(out[1].starts_with("  ──────────────") && out[1].contains("─┼─"));
        assert_eq!(out[2], "  ssh-root-login │ fail  ");
        assert_eq!(out[3], "  a | b          │ ok    ", "an escaped pipe stays in its cell");
    }

    /// A long line of openers that never close (a process's argument in an exported report) takes
    /// no longer than any other: each looked for its end to the end of the line.
    #[test]
    fn unclosed_marks_in_a_long_line_are_quick() {
        for s in ["[", "![", "[a](", "[ ] ", "`a``b", "`", "<", "<a ", "_a ", "*a "] {
            let line = format!("x {}", s.repeat(60_000 / s.len()));
            let from = crate::sys::conns::worked();
            let out = text(&render(&line));
            let took = crate::sys::conns::worked() - from;
            assert!(took < std::time::Duration::from_secs(2), "{s:?}: {took:?}");
            assert!(!out.is_empty());
        }
        // what an unclosed mark leaves is its own text
        assert_eq!(text(&render("a [b `c ``d` <e f ``g` h")), ["a [b c ``d <e f ``g` h"]);
        assert_eq!(text(&render("[a] (b) [c](d `e` ``f`g``")), ["[a] (b) [c](d e f`g"]);
    }

    /// An escape sequence in the file reaches no terminal.
    #[test]
    fn escapes_are_inert() {
        let out = text(&render("# title \x1b]52;c;ZXZpbA==\x07\n- item \x1b[2J\n"));
        assert!(out.iter().all(|l| !l.contains('\x1b') && !l.contains('\x07')), "{out:?}");
    }

    #[test]
    fn code_and_html() {
        let out = text(&render("```mermaid\nflowchart LR\n```\n<img src=\"x.png\" alt=\"logo\"> text<br>more\n"));
        assert!(out[0].contains("Mermaid diagram"));
        assert_eq!(out[1], "  ▏ flowchart LR");
        assert_eq!(out[2], "[logo] text more");
    }
}
