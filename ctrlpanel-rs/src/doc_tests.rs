// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The man page, the shell completions and docs/OPTIONS.md must keep up with `--help`: every
//! command, subcommand, option and clean-up task named there appears in each of them.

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
    for w in ["audit", "fix", "rollback", "history", "cleanup", "run", "checks", "startup", "boot", "enable", "disable", "mask", "unmask", "on", "off", "target", "graphical", "multi-user", "timeout", "param", "add", "remove", "entries", "default", "guests", "guest", "order", "completions", "bash", "zsh", "fish", "manpage"] {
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

/// The RPM spec, the PKGBUILD and the docs name this version wherever they name one.
#[test]
fn packages_and_docs_name_this_version() {
    let version = env!("CARGO_PKG_VERSION");
    let field = |text: &str, key: &str| text.lines().find_map(|l| l.strip_prefix(key)).map(str::trim).unwrap_or_default().to_string();
    assert_eq!(field(SPEC, "Version:"), version, "packaging/rpm/ctrlpanel.spec, Version:");
    assert_eq!(field(PKGBUILD, "pkgver="), version, "packaging/arch/PKGBUILD, pkgver=");
    let files = [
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
        for prefix in ["ctrlpanel_", "ctrlpanel-", "ctrlpanel-rs-", "ctrlpanel/", "ctrlpanel "] {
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
