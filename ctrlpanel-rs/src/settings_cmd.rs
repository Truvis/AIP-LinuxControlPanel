// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! `ctrlpanel settings`: Tuning › System settings on the command line (see sys::sysset).

use std::process::ExitCode;

use crate::distro::Distro;
use crate::engine::Engine;
use crate::security::Ctx;
use crate::sys::sysset::{self, Row};
use crate::util::{self, sanitize};
use crate::{Opts, apply, paint};

/// ctrlpanel settings [show NAME | set NAME VALUE | default NAME].
pub fn settings_cmd(d: &Distro, rest: &[String], o: &Opts) -> ExitCode {
    let fail = |m: String| {
        eprintln!("{m}");
        ExitCode::from(1)
    };
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let changes = matches!(words.first(), Some(&("set" | "default")));
    if changes && !util::is_root() && !o.dry {
        return fail("changing the system's settings needs root (or --dry-run to preview)".into());
    }
    let ctx = Ctx::system(d.family);
    let rows = sysset::read(&ctx);
    // a name as the list shows it, or its last part where only one setting has that
    let find = |n: &str| -> Result<&Row, String> {
        let hits: Vec<&Row> = rows.iter().filter(|r| r.id.eq_ignore_ascii_case(n) || r.item().key.eq_ignore_ascii_case(n)).collect();
        match hits.as_slice() {
            [r] => Ok(r),
            [] => Err(format!("no setting {}: `ctrlpanel settings --all` lists them", sanitize(n))),
            v => Err(format!("{} is several: {}", sanitize(n), v.iter().map(|r| r.id.as_str()).collect::<Vec<_>>().join(", "))),
        }
    };
    let as_json = |r: &Row| {
        let i = r.item();
        serde_json::json!({ "id": r.id, "group": i.group, "name": i.name, "value": r.value, "default": r.default, "from": r.from, "changed": r.changed(), "takes": crate::views::takes_words(i.takes), "about": i.about, "doc": i.manual(), "note": r.note })
    };
    match words.as_slice() {
        [] => {
            let shown: Vec<&Row> = rows.iter().filter(|r| o.all || r.value.is_some()).collect();
            if o.json {
                println!("{}", serde_json::to_string_pretty(&shown.iter().map(|r| as_json(r)).collect::<Vec<_>>()).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            let mut group = "";
            for r in &shown {
                let i = r.item();
                if i.group != group {
                    println!("{}{}", if group.is_empty() { "" } else { "\n" }, paint(i.group, "1"));
                    group = i.group;
                }
                let now = r.value.clone().unwrap_or_else(|| format!("not here: {}", r.note));
                let pad = " ".repeat(20usize.saturating_sub(now.chars().count()));
                println!("  {:<44} {}{pad} {}", r.id, if r.changed() { paint(&now, "33") } else { now.clone() }, if r.value.is_some() { i.name } else { "" });
            }
            println!("\nexplain one: ctrlpanel settings show NAME · change one: ctrlpanel settings set NAME VALUE");
            ExitCode::SUCCESS
        }
        ["show", n] => match find(n) {
            Ok(r) if o.json => {
                println!("{}", serde_json::to_string_pretty(&as_json(r)).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Ok(r) => {
                let i = r.item();
                println!("{}  {}", paint(i.name, "1"), r.id);
                println!("  now      {}", r.value.as_deref().unwrap_or("not on this system"));
                println!("  default  {}", if r.default.is_empty() { "not set" } else { &r.default });
                println!("  set by   {}", if r.from.is_empty() { "nothing: the default applies" } else { &r.from });
                if !r.note.is_empty() {
                    println!("  note     {}", r.note);
                }
                println!("  {}.", crate::app::sentence(i.about));
                if let sysset::Takes::One(list) = i.takes {
                    for (v, m) in list {
                        println!("    {v:<24} {m}");
                    }
                } else {
                    println!("  takes    {}", crate::views::takes_words(i.takes));
                }
                println!("  {}", i.manual());
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        // a list of servers may come as several words
        ["set", n, value @ ..] if !value.is_empty() => match find(n).and_then(|r| sysset::plan(&ctx, r, Some(&value.join(" ")))) {
            Ok(p) => apply(&Engine::new(crate::fsys::Root::default(), o.dry), &p, o),
            Err(e) => fail(e),
        },
        ["default", n] => match find(n).and_then(|r| sysset::plan(&ctx, r, None)) {
            Ok(p) => apply(&Engine::new(crate::fsys::Root::default(), o.dry), &p, o),
            Err(e) => fail(e),
        },
        _ => fail("usage: ctrlpanel settings [--all] [--json] | show NAME [--json] | set NAME VALUE | default NAME".into()),
    }
}
