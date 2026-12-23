// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Whether purging a removed Debian package removes only settings. dpkg runs the package's own
//! postrm script with "purge", and that script may delete anything: PostgreSQL's asks debconf
//! whether to drop the databases and takes yes when nobody can answer, RabbitMQ's removes
//! /var/lib/rabbitmq. So the script is read first, and only one made of the commands known here is
//! run: the snippets debhelper writes (debhelper's autoscripts/), and `rm -f` of files in /etc
//! whose names are written out, so that they can be saved. Anything else means the package is left
//! alone: this never tries to work out what a script it doesn't know would do.

/// The files in /etc that a postrm script removes, besides those dpkg removes itself; Err says
/// what in it can't be judged, to follow "its purge script".
pub fn removes(script: &str) -> Result<Vec<String>, String> {
    let shell = script.lines().next().and_then(|l| l.strip_prefix("#!")).and_then(|l| l.split_whitespace().next()).is_some_and(|p| matches!(p, "/bin/sh" | "/bin/bash" | "/bin/dash" | "/usr/bin/sh" | "/usr/bin/bash" | "/usr/bin/dash"));
    if !shell {
        return Err("isn't a shell script".into());
    }
    let mut files = Vec::new();
    for c in commands(script)? {
        judge(&c, &mut files)?;
    }
    Ok(files)
}

/// A word of a command, its quotes taken off.
#[derive(Clone, Debug, Default, PartialEq)]
struct Word {
    text: String,
    /// It holds a variable: what it is when the script runs isn't known.
    var: bool,
}

/// The simple commands of a shell script, in the order they are written, whichever branch or loop
/// they are in. Err for what this doesn't follow: a command inside a command, a here-document, a
/// file written.
fn commands(script: &str) -> Result<Vec<Vec<Word>>, String> {
    const UNCLOSED: &str = "has a quote that isn't closed";
    let c: Vec<char> = script.chars().collect();
    let mut out: Vec<Vec<Word>> = Vec::new();
    let mut cur: Vec<Word> = Vec::new();
    let mut word: Option<Word> = None;
    // between `case WORD in` (or ;;) and the pattern's closing bracket
    let mut pattern = false;
    let mut i = 0;
    let at = |i: usize| c.get(i).copied().unwrap_or('\n');
    while i < c.len() {
        if pattern {
            // blank lines and comments before the pattern
            while i < c.len() && (at(i).is_whitespace() || at(i) == '#') {
                if at(i) == '#' {
                    while i < c.len() && at(i) != '\n' {
                        i += 1;
                    }
                }
                i += 1;
            }
            pattern = false;
            if c[i.min(c.len())..].starts_with(&['e', 's', 'a', 'c']) {
                continue;
            }
            let start = i;
            while i < c.len() && at(i) != ')' {
                i += 1;
            }
            // a bracket inside quotes isn't the pattern's end
            if ['"', '\''].iter().any(|q| c[start..i].iter().filter(|x| *x == q).count() % 2 == 1) {
                return Err(UNCLOSED.into());
            }
            i += 1;
            continue;
        }
        match c[i] {
            '\\' => {
                if at(i + 1) != '\n' {
                    word.get_or_insert_default().text.push(at(i + 1));
                }
                i += 2;
                continue;
            }
            '\'' => {
                let w = word.get_or_insert_default();
                i += 1;
                while i < c.len() && c[i] != '\'' {
                    w.text.push(c[i]);
                    i += 1;
                }
                if i >= c.len() {
                    return Err(UNCLOSED.into());
                }
            }
            '"' => {
                let w = word.get_or_insert_default();
                i += 1;
                while i < c.len() && c[i] != '"' {
                    if c[i] == '\\' {
                        i += 1;
                    } else {
                        w.var |= variable(&c, i)?;
                    }
                    w.text.push(at(i));
                    i += 1;
                }
                if i >= c.len() {
                    return Err(UNCLOSED.into());
                }
            }
            '#' if word.is_none() => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '<' | '>' => {
                // 2>/dev/null, >&2: the number before it is the descriptor
                if word.as_ref().is_some_and(|w| w.text.chars().all(|x| x.is_ascii_digit())) {
                    word = None;
                }
                let here = c[i] == '<' && at(i + 1) == '<';
                let start = i;
                while matches!(at(i), '<' | '>' | '&' | '|') || at(i) == ' ' {
                    i += 1;
                }
                // (this follows no quotes or variables in the file's name)
                let to: String = c[i..].iter().take_while(|x| !x.is_whitespace() && !";&|()".contains(**x)).collect();
                if to.contains(['"', '\'', '\\', '$', '`']) {
                    return Err(format!("has a redirection to {}", crate::util::sanitize(&to)));
                }
                if here || c[start] == '>' && to != "/dev/null" && !(at(start + 1) == '&' && to.chars().all(|x| x.is_ascii_digit())) {
                    return Err(format!("writes a file ({})", crate::util::sanitize(&to)));
                }
                i += to.chars().count();
                cur.extend(word.take());
                continue;
            }
            '&' if at(i + 1) == '>' => {
                i += 1;
                continue;
            }
            x if x.is_whitespace() || ";&|()".contains(x) => {
                cur.extend(word.take());
                // `case "$1" in` and `;;` are followed by a pattern, not by a command
                pattern = matches!(command(&cur), [a, _, b] if a.text == "case" && b.text == "in") || x == ';' && at(i + 1) == ';';
                if x == ';' && at(i + 1) == ';' {
                    i += 1;
                }
                if pattern || x == '\n' || ";&|()".contains(x) {
                    out.push(std::mem::take(&mut cur));
                }
            }
            x => {
                let w = word.get_or_insert_default();
                w.var |= variable(&c, i)?;
                w.text.push(x);
            }
        }
        i += 1;
    }
    cur.extend(word.take());
    out.push(cur);
    Ok(out)
}

/// A command without the shell's own words before it: `if ! CMD`, `then CMD`, `do CMD`.
fn command(mut w: &[Word]) -> &[Word] {
    while w.first().is_some_and(|x| matches!(x.text.as_str(), "if" | "then" | "elif" | "else" | "fi" | "while" | "until" | "do" | "done" | "esac" | "!" | "{" | "}")) {
        w = &w[1..];
    }
    w
}

/// Whether a variable starts at `i`; Err for a command run inside another.
fn variable(c: &[char], i: usize) -> Result<bool, String> {
    match (c[i], c.get(i + 1)) {
        ('`', _) | ('$', Some('(')) => Err("runs a command inside another".into()),
        ('$', _) => Ok(true),
        _ => Ok(false),
    }
}

/// Take one command into account: nothing for one that removes nothing, the files in /etc that it
/// removes, or Err with what it does that isn't known here.
fn judge(cmd: &[Word], files: &mut Vec<String>) -> Result<(), String> {
    let mut w = command(cmd);
    // NAME=value, alone or before a command
    while let Some((name, _)) = w.first().and_then(|x| x.text.split_once('=')).filter(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')) {
        // both decide what the commands below are run on, or which ones they are
        if matches!(name, "DPKG_ROOT" | "PATH") {
            return Err(format!("sets {name}"));
        }
        w = &w[1..];
    }
    let Some(first) = w.first() else { return Ok(()) };
    if first.var {
        return Err(format!("runs a command named by a variable ({})", crate::util::sanitize(&first.text)));
    }
    let name = ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"].iter().find_map(|d| first.text.strip_prefix(d)).unwrap_or(&first.text);
    let args = &w[1..];
    let has = |a: &str| args.iter().any(|x| x.text == a);
    match name {
        "" | "[" | "[[" | "test" | ":" | "true" | "false" | "set" | "shift" | "exit" | "return" | "echo" | "printf" | "for" | "case" | "which" | "type" | "ldconfig" | "dpkg-trigger" | "deb-systemd-helper" => Ok(()),
        "command" if args.first().is_some_and(|a| a.text == "-v") => Ok(()),
        "systemctl" if args.iter().all(|a| matches!(a.text.as_str(), "--system" | "--quiet" | "daemon-reload")) => Ok(()),
        "update-rc.d" if has("remove") => Ok(()),
        // its registry's entry, not the file
        "ucf" | "ucfr" if has("--purge") => Ok(()),
        "chmod" if args.iter().skip(1).all(|a| etc_path(a).is_ok_and(|p| p.starts_with("/etc/init.d/"))) => Ok(()),
        // debconf's answers for the package, part of what dpkg keeps about it
        "." if args.len() == 1 && args[0].text == "/usr/share/debconf/confmodule" => Ok(()),
        "db_purge" | "db_stop" => Ok(()),
        n if n.starts_with("db_") => Err("asks debconf what to remove, and nobody is there to answer".into()),
        "dpkg-maintscript-helper" => match args.first().map(|a| a.text.as_str()) {
            // mv_conffile removes nothing on a purge
            Some("mv_conffile") => Ok(()),
            Some("rm_conffile") => {
                let f = etc_path(args.get(1).unwrap_or(&Word::default()))?;
                files.extend(["dpkg-bak", "dpkg-remove", "dpkg-backup"].map(|x| format!("{f}.{x}")));
                Ok(())
            }
            v => Err(format!("runs dpkg-maintscript-helper {}", crate::util::sanitize(v.unwrap_or("")))),
        },
        "rm" | "rmdir" => {
            for a in args {
                match a.text.as_str() {
                    "-f" | "--force" | "-v" | "--" => {}
                    // rmdir removes empty directories only
                    _ if name == "rmdir" && a.text.starts_with('-') => {}
                    f if f.starts_with('-') => return Err("removes whole directories (rm -r)".into()),
                    _ => {
                        let f = etc_path(a)?;
                        if name == "rm" {
                            files.push(f);
                        }
                    }
                }
            }
            Ok(())
        }
        n => Err(format!("runs {}", crate::util::sanitize(n))),
    }
}

/// The file in /etc a word names, written out in full (after $DPKG_ROOT, which is empty here).
fn etc_path(w: &Word) -> Result<String, String> {
    let t = ["$DPKG_ROOT", "${DPKG_ROOT}", "${DPKG_ROOT:-}"].iter().find_map(|r| w.text.strip_prefix(r)).unwrap_or(&w.text);
    if !t.starts_with("/etc/") || t.contains(['$', '*', '?', '[', '{']) || t.split('/').any(|c| c == ".." || c == ".") || t.ends_with('/') {
        return Err(format!("removes {}", crate::util::sanitize(&w.text)));
    }
    Ok(t.to_string())
}

/// Scripts as debhelper and the packages write them.
#[cfg(test)]
mod tests {
    use super::*;

    /// What a purge script may do for its package to be purged: only what debhelper writes and
    /// `rm -f` of files in /etc, which are named so they can be saved. The scripts of
    /// postgresql-16, rabbitmq-server, redis-server and mariadb-server (Ubuntu 24.04), shortened.
    #[test]
    fn purge_scripts() {
        let sh = |b: &str| removes(&format!("#!/bin/sh\nset -e\n{b}"));
        let harmless = r#"
# Automatically added by dh_installinit/13.14.1ubuntu5
if [ "$1" = "remove" ] && [ -x "/etc/init.d/cron" ] ; then
\tchmod -x "/etc/init.d/cron" >/dev/null || true
fi
if [ -z "${DPKG_ROOT:-}" ] && [ "$1" = "purge" ] ; then
\tupdate-rc.d cron remove >/dev/null
fi
dpkg-maintscript-helper rm_conffile /etc/init/cron.conf 3.0pl1-128ubuntu3\~ cron -- "$@"
if [ "$1" = remove ] && [ -d /run/systemd/system ] ; then
\tsystemctl --system daemon-reload >/dev/null || true
fi
case "$1" in
    purge|disappear) # rm -rf /var/lib/x in a comment
        rm -f /etc/cron.allow "$DPKG_ROOT/etc/cron.deny" 2>&1 >/dev/null
        rmdir --ignore-fail-on-non-empty /etc/cron.d || :
        if [ -x "/usr/bin/deb-systemd-helper" ]; then deb-systemd-helper purge 'cron.service' >/dev/null || true; fi
        ;;
    *) echo "called with \`$1'; rm -rf /" >&2 ;;
esac
if [ "$1" = purge ] && [ -e /usr/share/debconf/confmodule ]; then
\t. /usr/share/debconf/confmodule
\tdb_purge
fi
exit 0
"#.replace("\\t", "\t").replace("\\`", "'");
        assert_eq!(sh(&harmless).unwrap(), ["/etc/init/cron.conf.dpkg-bak", "/etc/init/cron.conf.dpkg-remove", "/etc/init/cron.conf.dpkg-backup", "/etc/cron.allow", "/etc/cron.deny"]);
        for (script, why) in [
            (". /usr/share/debconf/confmodule\ndb_input high postgresql-16/postrm_purge_data || :\ndb_go || :\n", "debconf"),
            ("if [ \"${1}\" = \"purge\" ] ; then\n\tif [ -d /var/lib/rabbitmq ]; then\n\t\trm -rf /var/lib/rabbitmq\n\tfi\nfi\n", "rm -r"),
            ("rm -f /var/lib/x/state.db\n", "/var/lib/x/state.db"),
            ("dpkg-statoverride --remove /etc/redis/redis.conf || test $? -eq 2\n", "dpkg-statoverride"),
            ("rm -f /etc/x/*.conf\n", "/etc/x/*.conf"),
            ("rm -f /etc/x/../../var/lib/db\n", ".."),
            ("for d in /var/lib/x; do rm -f $d; done\n", "$d"),
            ("X=/var/lib/x\n$X/cleanup\n", "variable"),
            ("F=$(readlink -f /etc/x)\nrm -f /etc/x\n", "inside another"),
            ("eval 'rm -rf /srv'\n", "eval"),
            ("DPKG_ROOT=/srv\nrm -f $DPKG_ROOT/etc/x\n", "DPKG_ROOT"),
            ("cat > /etc/x <<EOF\nrm\nEOF\n", "writes"),
            ("true; true && deluser --quiet mysql || true\n", "deluser"),
            ("dpkg-maintscript-helper dir_to_symlink /etc/x /usr/share/x 1.0 -- \"$@\"\n", "dir_to_symlink"),
            ("purge_it() { true; }\npurge_it\n", "purge_it"),
            ("echo \"unfinished\n", "quote"),
            ("cat < \"a b\"; rm -rf /srv; echo \"x\"\n", "redirect"),
            ("echo case x in\nrm -rf /srv\necho \"(done)\"\n", "rm -r"),
            ("if true; then case \"$1\" in purge) rm -rf /srv ;; esac; fi\n", "rm -r"),
            ("case \"$1\" in \"a)\") true ;; b) rm -rf /srv ;; esac\n", "quote"),
        ] {
            let e = sh(script).unwrap_err();
            assert!(e.contains(why), "{script}: {e}");
        }
        assert!(removes("#!/usr/bin/perl\nexit 0;\n").unwrap_err().contains("shell"));
        assert!(removes("\u{7f}ELF").is_err());
    }
}
