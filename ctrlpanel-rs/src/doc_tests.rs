// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The man page, the shell completions and docs/OPTIONS.md must keep up with `--help`: every
//! command, subcommand, option and clean-up task named there appears in each of them. The man
//! page and docs/OPTIONS.md must list the panel's sections and their tabs, and the READMEs the
//! number of checks, settings and tasks there are.

// The documents are compiled in (include_str!), so a test sees exactly what is in the tree:
// a renamed or moved file stops the tests from compiling rather than passing quietly.
/// The man page (roff source).
const MAN: &str = include_str!("../packaging/ctrlpanel.1");
/// The bash completion.
const BASH: &str = include_str!("../packaging/completions/ctrlpanel.bash");
/// The zsh completion.
const ZSH: &str = include_str!("../packaging/completions/_ctrlpanel");
/// The fish completion.
const FISH: &str = include_str!("../packaging/completions/ctrlpanel.fish");
/// The reference of every command and option.
const OPTIONS: &str = include_str!("../docs/OPTIONS.md");
/// The README.
const README: &str = include_str!("../README.md");
/// The deployment guide.
const DEPLOY: &str = include_str!("../docs/DEPLOY.md");
/// The deployment diagram.
const SVG: &str = include_str!("../docs/deployment.svg");
/// The script that draws the diagram.
const SVG_SOURCE: &str = include_str!("../docs/make_deployment_svg.py");
/// The RPM spec.
const SPEC: &str = include_str!("../packaging/rpm/ctrlpanel.spec");
/// The Arch package build.
const PKGBUILD: &str = include_str!("../packaging/arch/PKGBUILD");
/// The cloud-init example that installs ctrlpanel.
const CLOUD_INIT: &str = include_str!("../packaging/examples/cloud-init.yaml");

/// Commands and subcommands from the USAGE lines of --help ("startup mask|unmask UNIT" gives
/// startup, mask, unmask), and every option it names anywhere.
fn from_help() -> (Vec<String>, Vec<String>) {
    let mut words = Vec::new();
    for line in crate::HELP.lines() {
        let Some(rest) = line.trim_start().strip_prefix("ctrlpanel ") else { continue };
        // the usage part ends where the description starts, after a run of spaces
        let usage = rest.split("  ").next().unwrap_or("");
        for t in usage.split_whitespace() {
            // a placeholder (UNIT, ID|latest, N|ID, SECONDS), an option or a comment ends it
            if t.starts_with(['-', '[']) || t.chars().next().is_some_and(|c| c.is_ascii_uppercase()) || t.contains('`') {
                break;
            }
            for w in t.split('|') {
                if w.chars().all(|c| c.is_ascii_lowercase() || c == '-') && !w.is_empty() && !words.contains(&w.to_string()) {
                    words.push(w.to_string());
                }
            }
        }
    }
    let mut opts: Vec<String> = Vec::new();
    for t in crate::HELP.split(|c: char| c.is_whitespace() || "[](),:".contains(c)) {
        if t.starts_with("--") && t.len() > 2 && t[2..].chars().all(|c| c.is_ascii_lowercase() || c == '-') && !opts.contains(&t.to_string()) {
            opts.push(t.to_string());
        }
    }
    (words, opts)
}

/// Whether `w` appears in `text` as a whole word: neither side touches a letter, digit, - or
/// _ (so `on` doesn't match inside `none`, nor `--all` inside `--all-projects`).
fn has_word(text: &str, w: &str) -> bool {
    text.match_indices(w).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + w.len()..].chars().next();
        let edge = |c: Option<char>| c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        edge(before) && edge(after)
    })
}

/// The parser above still finds every command and option the other tests rely on, so a change
/// to the --help layout can't empty the lists and make those tests pass trivially.
#[test]
fn help_lists_what_the_tests_expect() {
    let (words, opts) = from_help();
    for w in ["audit", "fix", "rollback", "history", "cleanup", "run", "checks", "startup", "boot", "enable", "disable", "mask", "unmask", "on", "off", "target", "graphical", "multi-user", "timeout", "param", "add", "remove", "entries", "default", "guests", "guest", "order", "completions", "bash", "zsh", "fish", "manpage", "remount", "privileged", "syscalls-on"] {
        assert!(words.contains(&w.to_string()), "{w} missing from what --help parses to: {words:?}");
    }
    for o in ["--dry-run", "--yes", "--json", "--fail-only", "--failed", "--markdown", "--now", "--all", "--help", "--version"] {
        assert!(opts.contains(&o.to_string()), "{o} missing from {opts:?}");
    }
}

/// The man page, the three shell completions and docs/OPTIONS.md name every command,
/// subcommand, option and clean-up task --help has.
#[test]
fn man_page_completions_and_options_doc_cover_every_command_and_option() {
    let (words, opts) = from_help();
    let man = MAN.replace("\\-", "-");
    let docs = [("man page", man.as_str()), ("bash completion", BASH), ("zsh completion", ZSH), ("fish completion", FISH), ("docs/OPTIONS.md", OPTIONS)];
    let mut missing = Vec::new();
    for (name, text) in docs {
        for w in &words {
            if !has_word(text, w) {
                missing.push(format!("{name}: {w}"));
            }
        }
        for o in &opts {
            // fish spells options as -l name
            let found = has_word(text, o) || (name == "fish completion" && text.contains(&format!("-l {}", &o[2..])));
            if !found {
                missing.push(format!("{name}: {o}"));
            }
        }
        for t in crate::cleanup::TASKS.iter() {
            if !has_word(text, t.id) {
                missing.push(format!("{name}: clean-up task {}", t.id));
            }
        }
    }
    assert!(missing.is_empty(), "not documented or completed:\n  {}", missing.join("\n  "));
}

/// The man page and docs/OPTIONS.md list every section of the panel with its tabs, in order, as
/// the section itself names them; docs/OPTIONS.md has a row per tab where a section's keys are in a
/// table of their own.
#[test]
fn man_page_and_options_doc_list_every_section_and_tab() {
    let sh = crate::app::Shared { distro: crate::distro::detect(), is_root: false, dry_run: true, summary: Default::default(), notice: None };
    let mut sections: Vec<(String, &[&str])> = crate::views::all(&sh).iter().map(|v| (v.name().to_string(), v.tabs())).collect();
    let app = crate::sys::apps::App { id: "x".into(), title: "x".into(), package: String::new(), version: String::new(), units: vec![], profile: None, confs: vec![], dirs: vec![] };
    sections.push(("each discovered app".into(), crate::app::View::tabs(&crate::views::AppView::new(app))));
    let man = MAN.replace("\\-", "-");
    let mut missing = Vec::new();
    for (name, tabs) in &sections {
        let list = tabs.join(", ");
        let Some(row) = OPTIONS.lines().find(|l| l.contains(&format!("| {name} | {list}"))) else {
            missing.push(format!("docs/OPTIONS.md: | {name} | {list} |"));
            continue;
        };
        if row.ends_with("| see below |") {
            missing.extend(tabs.iter().filter(|t| !OPTIONS.contains(&format!("\n| {t} | "))).map(|t| format!("docs/OPTIONS.md: {name}, a row for {t}")));
        }
        if !tabs.is_empty() && !man.contains(&format!("\nTabs: {list}.\n")) {
            missing.push(format!("man page: {name}, Tabs: {list}."));
        }
    }
    assert!(missing.is_empty(), "sections or tabs not documented:\n  {}", missing.join("\n  "));
}

/// The numbers the READMEs give for the checks, the kernel settings and the clean-up tasks are the
/// ones there are. The repository's own README is read when it is there: the source tarball
/// doesn't have it.
#[test]
fn readmes_count_what_there_is() {
    let checks = crate::security::catalog::all().len();
    let settings = crate::sys::tuning::KNOBS.len();
    let tasks = crate::cleanup::TASKS.len();
    let both = [format!("| 0 | Security | {checks} hardening checks"), format!("| + | Tuning | {settings} kernel settings"), format!("run any of {tasks} tasks")];
    assert!(OPTIONS.contains(&format!("| Run the {checks} hardening checks;")), "docs/OPTIONS.md, `audit`: {checks} hardening checks");
    let mut missing: Vec<String> = both.iter().chain(&[format!("\n{checks} checks.\n")]).filter(|p| !README.contains(p.as_str())).map(|p| format!("ctrlpanel-rs/README.md: {p}")).collect();
    let top = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../README.md")).unwrap_or_default();
    if top.contains("\n# AIP Linux Control Panel\n") {
        let own = [format!("The Security section: {checks} hardening checks"), format!("Each of the {checks} checks"), format!("The hardening audit: {checks} checks"), format!("the {checks} checks, their fixes")];
        missing.extend(both.iter().chain(&own).filter(|p| !top.contains(p.as_str())).map(|p| format!("README.md: {p}")));
    }
    assert!(missing.is_empty(), "the counts have changed; these are missing:\n  {}", missing.join("\n  "));
}

/// The man page's .TH line names this version.
#[test]
fn the_man_page_carries_the_version() {
    let th = MAN.lines().find(|l| l.starts_with(".TH ")).unwrap();
    assert!(th.contains(&format!("\"ctrlpanel {}\"", env!("CARGO_PKG_VERSION"))), "{th}");
}

/// The versions written right after each `prefix` in `text`, where what follows looks like one
/// (it starts with a digit and has at least two dots): `ctrlpanel-` finds 0.4.2 in
/// ctrlpanel-0.4.2-1.x86_64.rpm and nothing in ctrlpanel-x86_64-linux-gnu.
fn versions_after<'a>(text: &'a str, prefix: &str) -> Vec<&'a str> {
    text.match_indices(prefix)
        .filter_map(|(i, _)| {
            let rest = &text[i + prefix.len()..];
            let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
            let v = rest[..end].trim_end_matches('.');
            (v.starts_with(|c: char| c.is_ascii_digit()) && v.matches('.').count() >= 2).then_some(v)
        })
        .collect()
}

/// The RPM spec, the PKGBUILD and the docs name this version wherever they name one, in the addresses of
/// the release's files too. The repository's own README is read when it is there.
#[test]
fn packages_and_docs_name_this_version() {
    let version = env!("CARGO_PKG_VERSION");
    let field = |text: &str, key: &str| text.lines().find_map(|l| l.strip_prefix(key)).map(str::trim).unwrap_or_default().to_string();
    assert_eq!(field(SPEC, "Version:"), version, "packaging/rpm/ctrlpanel.spec, Version:");
    assert_eq!(field(PKGBUILD, "pkgver="), version, "packaging/arch/PKGBUILD, pkgver=");
    let top = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../README.md")).unwrap_or_default();
    let top = if top.contains("\n# AIP Linux Control Panel\n") { top.as_str() } else { "" };
    let files = [
        ("the repository's README.md", top),
        ("README.md", README),
        ("docs/DEPLOY.md", DEPLOY),
        ("docs/OPTIONS.md", OPTIONS),
        ("docs/deployment.svg", SVG),
        ("docs/make_deployment_svg.py", SVG_SOURCE),
        ("packaging/examples/cloud-init.yaml", CLOUD_INIT),
    ];
    let (mut seen, mut wrong) = (0, Vec::new());
    for (name, text) in files {
        // package and tarball names (ctrlpanel_V-1_amd64.deb, ctrlpanel-V-1.x86_64.rpm,
        // ctrlpanel-rs-V.tar.gz), a release folder (ctrlpanel/V) and "ctrlpanel V" in prose
        for prefix in ["ctrlpanel_", "ctrlpanel-", "ctrlpanel-rs-", "ctrlpanel/", "ctrlpanel ", "/releases/download/v", "| **Version** | "] {
            for v in versions_after(text, prefix) {
                seen += 1;
                if v != version {
                    wrong.push(format!("{name}: {prefix}{v}"));
                }
            }
        }
    }
    // guards the guard: if the names changed and nothing matched, the test would pass on nothing
    assert!(seen >= 15, "only {seen} versioned names found; did the file names change?");
    assert!(wrong.is_empty(), "these don't name version {version}:\n  {}", wrong.join("\n  "));
}

/// Each completion parses in its own shell (`bash -n`, `zsh -n`, `fish --no-execute`): the
/// tests above only look for words, and a quote out of place (an apostrophe in a single-quoted
/// zsh description) made zsh reject the whole file. A shell that isn't installed is skipped.
#[test]
fn completions_parse_in_their_shells() {
    let dir = std::env::temp_dir().join(format!("ctrlpanel-completions-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut ran = Vec::new();
    for (shell, flag, text, name) in [("bash", "-n", BASH, "ctrlpanel.bash"), ("zsh", "-n", ZSH, "_ctrlpanel"), ("fish", "--no-execute", FISH, "ctrlpanel.fish")] {
        if !crate::util::which(shell) {
            eprintln!("{shell} isn't installed: its completion's syntax wasn't checked");
            continue;
        }
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        let out = std::process::Command::new(shell).arg(flag).arg(&path).output().unwrap();
        assert!(out.status.success(), "{shell} rejects {name}:\n{}", String::from_utf8_lossy(&out.stderr));
        ran.push(shell);
    }
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("completions parsed by: {}", ran.join(", "));
}

/// docs/OPTIONS.md's command tables, a row at a time: the row, and the words of each command form in
/// its first column, a value in place of each argument that has to be given and without its options.
fn command_rows() -> Vec<(&'static str, Vec<Vec<String>>)> {
    let tables = OPTIONS.split("\n## Commands\n").nth(1).and_then(|t| t.split("\n## Options\n").next()).unwrap_or("");
    let mut out = Vec::new();
    for row in tables.lines().filter(|l| l.starts_with("| `")) {
        // cells end at a | that isn't escaped
        let first = row.replace("\\|", "\u{1}").split('|').nth(1).unwrap_or("").to_string();
        let forms = first.split('`').skip(1).step_by(2).map(|form| {
            // what may be left out goes: [ADDR/PREFIX], [status], [--json]
            let (mut depth, mut given) = (0, String::new());
            for c in form.chars() {
                match c {
                    '[' => depth += 1,
                    ']' => depth -= 1,
                    c if depth == 0 => given.push(c),
                    _ => {}
                }
            }
            given.split_whitespace().filter(|w| !w.starts_with("--")).map(|w| w.split('\u{1}').next().unwrap_or("")).map(|w| if w.starts_with(|c: char| c.is_ascii_uppercase()) { "x" } else { w }.to_string()).collect()
        });
        out.push((row, forms.collect()));
    }
    out
}

/// An option a command's row in docs/OPTIONS.md lists is taken by that command, and one it doesn't
/// list is refused: `checks --json` printed text and exited 0, which a script read as the answer.
#[test]
fn commands_take_the_options_their_row_lists() {
    let rows = command_rows();
    assert!(rows.len() > 150, "only {} command rows found in docs/OPTIONS.md", rows.len());
    let mut wrong = Vec::new();
    for (row, forms) in rows {
        for opt in ["--json", "--fail-only", "--failed", "--markdown", "--now", "--all", "--boot", "--wake", "--http"] {
            // the text of the description can name an option too: only the other columns count
            let cells: Vec<&str> = row.split(" | ").collect();
            let listed = cells[0].contains(opt) || cells.get(2).is_some_and(|c| has_word(c, opt));
            let taken = forms.iter().any(|f| crate::takes(opt, &f.iter().map(String::as_str).collect::<Vec<_>>()));
            if listed != taken {
                wrong.push(format!("{opt} {}: {}", if listed { "is listed, and refused" } else { "is taken, and not listed" }, cells[0]));
            }
        }
    }
    assert!(wrong.is_empty(), "docs/OPTIONS.md and the program differ:\n  {}", wrong.join("\n  "));
}

/// Every action an app offers (`ctrlpanel apps act`) is named wherever they are listed: the help, the
/// man page, docs/OPTIONS.md and the completions. Exim's freeze and thaw, Varnish's sick and auto and
/// others were in some of them only.
#[test]
fn every_action_of_an_app_is_listed() {
    let part = |text: &'static str, from: &str, to: &str| text.split(from).nth(1).and_then(|t| t.split(to).next()).unwrap_or("");
    let places = [
        ("--help", part(crate::HELP, "  ctrlpanel apps act APP", "  ctrlpanel apps setup")),
        ("the man page", part(MAN, ".BI \"apps act\"", ".TP")),
        ("docs/OPTIONS.md", part(OPTIONS, "| `apps act APP", "\n")),
        ("the bash completion", BASH.lines().find(|l| l.contains("cand=(kill-query")).unwrap_or("")),
        ("the zsh completion", ZSH.lines().find(|l| l.contains("_values 'action' kill-query")).unwrap_or("")),
        ("the fish completion", FISH.lines().find(|l| l.contains("-a 'kill-query")).unwrap_or("")),
    ];
    let actions: std::collections::BTreeSet<&str> = crate::sys::apps::PROFILES.iter().flat_map(|p| crate::sys::appstats::actions(p.id)).map(|a| a.0).collect();
    assert!(actions.len() > 20, "{actions:?}");
    let missing: Vec<String> = places.iter().flat_map(|(place, text)| {
        let text = text.replace("\\-", "-");
        actions.iter().filter(move |a| !has_word(&text, a)).map(move |a| format!("{place}: {a}"))
    }).collect();
    assert!(missing.is_empty(), "not listed: {missing:#?}");
}

/// The files and timers the panel makes are in both lists of them.
#[test]
fn the_files_tables_have_what_the_panel_writes() {
    let man = MAN.split("\n.SH FILES\n").nth(1).unwrap_or("").replace("\\-", "-");
    let table = OPTIONS.split("\n## Files and the audit trail\n").nth(1).unwrap_or("");
    for f in ["ctrlpanel-fw-revert-*", "ctrlpanel-startup-revert-*", "ctrlpanel-keep-*", "~/.config/ctrlpanel/config", "~/.config/ctrlpanel/netdiag-history.jsonl", "~/.config/ctrlpanel/no-autostart"] {
        assert!(man.contains(f), "the man page's FILES: {f}");
        assert!(table.contains(f), "docs/OPTIONS.md, Files: {f}");
    }
}

/// tests/e2e/e2e-dryrun.sh, which checks that --dry-run changes nothing, runs every command whose
/// row lists --dry-run, but the two that would reach the host of its container.
#[test]
fn the_dry_run_test_has_every_command() {
    let script = include_str!("../tests/e2e/e2e-dryrun.sh");
    let list: Vec<&str> = script.split("<<LIST\n").nth(1).and_then(|s| s.split("\nLIST\n").next()).unwrap().lines().collect();
    let mut missing = Vec::new();
    for (row, forms) in command_rows().iter().filter(|(r, _)| r.contains("--dry-run`")) {
        // `mac fcontext add ...`, `set ...`: a form named by its last words is the first one's row
        for f in forms.iter().filter(|f| f[0] == forms[0][0]) {
            let words = f.iter().take_while(|w| *w != "x" && !w.starts_with('/')).map(String::as_str).collect::<Vec<_>>().join(" ");
            let change = !["pv", "vg", "lv", "net monitor", "net alerts", "net alerts log"].contains(&words.as_str());
            if change && words != "power reboot" && words != "power cancel" && words != "system timezone" && !list.iter().any(|l| has_word(l, &words)) {
                missing.push(format!("{words}  ({})", row.split(" | ").next().unwrap_or("")));
            }
        }
    }
    assert!(list.len() > 200 && missing.is_empty(), "not run by e2e-dryrun.sh: {missing:#?}");
}

/// A command docs/OPTIONS.md says needs no root, or only to read more, doesn't ask for it: `pkg repos`
/// and `mac summary`, which only list, were refused to anyone else.
#[test]
fn what_needs_no_root_is_not_refused() {
    let mut seen = 0;
    let mut refused = Vec::new();
    for (row, forms) in command_rows() {
        let root = row.trim_end_matches(" |").rsplit(" | ").next().unwrap_or("");
        // "for changes": the row's first form is the listing
        let forms = if root == "for changes" { &forms[..1] } else { &forms[..] };
        if root.starts_with("yes") {
            continue;
        }
        for f in forms {
            let (cmd, rest) = (f[0].as_str(), &f[1..]);
            let reads = match cmd {
                "user" | "group" | "fstab" | "pkg" | "fw" => crate::manage_reads(cmd, rest),
                "sshkey" | "ca" | "mac" | "swap" | "lv" | "vg" | "pv" | "container" | "power" => crate::admin_reads(cmd, rest),
                _ => continue,
            };
            seen += 1;
            if !reads {
                refused.push(f.join(" "));
            }
        }
    }
    assert!(seen > 15, "only {seen} such commands found");
    assert!(refused.is_empty(), "documented for anyone, and refused without root: {refused:?}");
}

/// The bash completion offers an option after a command exactly where the command takes it.
#[test]
fn bash_offers_the_options_a_command_takes() {
    if !crate::util::which("bash") {
        eprintln!("bash isn't installed: the options its completion offers weren't checked");
        return;
    }
    let forms: Vec<Vec<String>> = command_rows().into_iter().flat_map(|(_, f)| f).collect();
    let mut script = format!("{BASH}\noffers() {{ COMP_LINE=\"ctrlpanel $1 --\"; COMP_POINT=${{#COMP_LINE}}; COMPREPLY=(); _ctrlpanel; echo \"${{COMPREPLY[*]}}\"; }}\n");
    for f in &forms {
        script.push_str(&format!("offers '{}'\n", f.join(" ")));
    }
    let out = std::process::Command::new("bash").args(["--norc", "-c", &script]).output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), forms.len(), "a line for each form");
    let mut wrong = Vec::new();
    for (f, offered) in forms.iter().zip(lines) {
        let words: Vec<&str> = f.iter().map(String::as_str).collect();
        // --http is what the metrics socket runs, not something to type
        for opt in ["--json", "--fail-only", "--failed", "--markdown", "--now", "--all", "--boot", "--wake"] {
            let (taken, shown) = (crate::takes(opt, &words), offered.split(' ').any(|o| o == opt));
            if taken != shown {
                wrong.push(format!("{} {opt}: {}", words.join(" "), if shown { "offered, and refused" } else { "taken, and not offered" }));
            }
        }
    }
    assert!(wrong.is_empty(), "the bash completion and the program differ:\n  {}", wrong.join("\n  "));
}

/// What the completions offer for `net capture` is what it takes there: an interface at the start alone, for a
/// file only what reading one takes, and after `filter` the words of a filter, every one of them.
#[test]
fn completions_of_net_capture_follow_it() {
    let filter = ["host", "net", "port", "portrange", "src", "dst", "and", "or", "not"].into_iter().chain(crate::sys::netcap::FILTER_PROTOS.iter().copied()).collect::<std::collections::BTreeSet<_>>();
    for (shell, text) in [("bash", BASH), ("zsh", ZSH), ("fish", FISH)] {
        let list = text.lines().find(|l| l.contains("host net port portrange src dst")).map(|l| l.split(['(', ')', '\'']).find(|p| p.starts_with("host net port portrange src")).unwrap_or("")).unwrap_or("");
        assert_eq!(list.split(' ').collect::<std::collections::BTreeSet<_>>(), filter, "{shell}");
    }
    if !crate::util::which("bash") {
        eprintln!("bash isn't installed: what its completion offers wasn't checked");
        return;
    }
    let lines = ["", "eth0 ", "seconds ", "seconds 5 ", "read a.pcap ", "read a.pcap count ", "eth0 quiet filter ", "filter port ", "filter port 53 "];
    let ask: String = lines.iter().map(|l| format!("COMP_LINE='ctrlpanel net capture {l}'; COMP_POINT=${{#COMP_LINE}}; COMPREPLY=(); _ctrlpanel; echo \"${{COMPREPLY[*]}}\"\n")).collect();
    let out = std::process::Command::new("bash").args(["--norc", "-c", &format!("{BASH}\n{ask}")]).output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    let offered: Vec<Vec<&str>> = out.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(offered.len(), lines.len(), "{out}");
    let words = ["seconds", "count", "snap", "size", "write", "promisc", "quiet", "whole", "filter"];
    assert!(["any", "read", "filter"].iter().all(|w| offered[0].contains(w)), "{:?}", offered[0]);
    for (i, want) in [(1, &words[..]), (2, &[]), (3, &words[..]), (4, &["count", "quiet", "whole", "filter"]), (5, &[]), (7, &[])] {
        let (mut got, mut want) = (offered[i].clone(), want.to_vec());
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want, "after net capture {}", lines[i]);
    }
    for i in [6, 8] {
        assert_eq!(offered[i].iter().copied().collect::<std::collections::BTreeSet<_>>(), filter, "after net capture {}", lines[i]);
    }
}

/// A number after a dash is an argument, not an option: a nice value, an OOM adjustment, a day of
/// `troubleshoot history`, all of them documented and all refused as unknown options.
#[test]
fn a_negative_number_is_an_argument() {
    for a in ["-5", "-1000", "-1", "-", "nice", "10"] {
        assert!(!crate::is_option(a), "{a}");
    }
    for a in ["-y", "--yes", "--5", "-x5", "--"] {
        assert!(crate::is_option(a), "{a}");
    }
}

/// What the documents show after `net connections ... filter`, and the words docs/OPTIONS.md and the guide
/// give, can be read. No example says `not host:`: that drops what has the address at either end, so a
/// machine with an address of its own in that network would be told that nothing leaves it.
#[test]
fn the_filters_shown_can_be_read() {
    let man = MAN.replace("\\-", "-");
    let top = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../README.md")).unwrap_or_default();
    let wrong = |words: &str| {
        // an account that not every distribution has
        let read = crate::sys::connfilter::Filter::parse(&words.replace("user:www-data", "user:33"));
        read.err().or_else(|| words.contains("not host:").then(|| "drops this machine's own address too".into()))
    };
    let (mut shown, mut bad) = (0, Vec::new());
    for (name, doc) in [("README.md", README), ("the repository's README.md", &top), ("docs/OPTIONS.md", OPTIONS), ("the man page", &man), ("--help", crate::HELP)] {
        for words in doc.lines().filter_map(|l| l.split_once("ctrlpanel net connections")?.1.split_once("filter ")).map(|(_, w)| w.split("  ").next().unwrap_or("").split(" --").next().unwrap_or("")) {
            if words.starts_with(|c: char| c.is_ascii_lowercase()) {
                shown += 1;
                bad.extend(wrong(words).map(|e| format!("{name}: {words}: {e}")));
            }
        }
    }
    assert!(shown >= 9, "{shown} examples found");
    let table = OPTIONS.split("\n## Words that pick connections\n").nth(1).and_then(|t| t.split("\n\n").nth(1)).unwrap_or("");
    let guide = crate::guide::text("Network", "Connections");
    let words: Vec<&str> = [table, guide.as_str()].iter().flat_map(|t| t.split('`').skip(1).step_by(2)).filter(|w| w.contains(':') && !w.ends_with(':')).collect();
    assert!(words.len() > 30, "{words:?}");
    bad.extend(words.iter().filter_map(|w| Some(format!("{w}: {}", wrong(w)?))));
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert!(wrong("is:out not host:10.0.0.0/8 not port:80,443").is_some() && wrong("port:abc").is_some());
}
