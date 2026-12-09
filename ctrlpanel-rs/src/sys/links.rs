// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The files a piece of text refers to: the scripts a unit runs, the files a configuration
//! includes, the environment files and configs on a command line. A popup lists them so each
//! can be opened in turn, and the file opened lists its own (a script that sources another).
//!
//! | Form | Example | Read as |
//! |---|---|---|
//! | an absolute path anywhere in the text | `ExecStart=/usr/local/bin/backup.sh --conf /etc/backup.conf` | both files |
//! | an include line with a relative path | nginx `include snippets/ssl.conf;`, Apache `Include conf-enabled/x.conf` | relative to the file's directory, then its parent |
//! | a glob | `include /etc/nginx/conf.d/*.conf;`, `IncludeOptional sites-enabled/*` | every match |
//! | an include of a directory | sudoers `@includedir /etc/sudoers.d`, `!includedir`, rsyslog `$IncludeConfig` | the files in it |
//!
//! Only readable text files are listed: a binary (a NUL in its first 4 KiB), a device, and
//! anything under /proc, /sys or /dev is left out.

use std::path::Path;

/// One file the text refers to.
#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    /// Its absolute path.
    pub path: String,
    /// What it is, for the list: size and kind ("1.2 KiB, shell script").
    pub note: String,
}

/// The words that start an include line (the path is the next word).
const INCLUDE: [&str; 13] = ["include", "Include", "IncludeOptional", "source", ".", "$IncludeConfig", "@include", "@includedir", "#include", "#includedir", "!include", "!includedir", "includedir"];

/// At most this many files are listed.
const MAX: usize = 40;

/// The files `text` refers to, in the order they appear, without `own` (the file shown).
/// `base` is the directory relative include paths start from (the shown file's directory).
pub fn find(text: &str, base: Option<&str>, own: Option<&str>) -> Vec<Link> {
    find_with(text, base, own, &Real)
}

/// What [`find_with`] needs to know about files (a trait so tests need no real files).
pub trait Files {
    /// A readable text file of this many bytes, or None.
    fn text_file(&self, p: &str) -> Option<(u64, String)>;
    /// The entries of a directory, as full paths, or None if it isn't one.
    fn list(&self, p: &str) -> Option<Vec<String>>;
}

/// The real file system.
struct Real;

impl Files for Real {
    fn text_file(&self, p: &str) -> Option<(u64, String)> {
        if ["/proc/", "/sys/", "/dev/"].iter().any(|d| p.starts_with(d)) {
            return None;
        }
        let m = std::fs::metadata(p).ok()?;
        if !m.is_file() || m.len() > 16 << 20 {
            return None;
        }
        use std::io::Read;
        let mut head = [0u8; 4096];
        let n = std::fs::File::open(p).ok()?.read(&mut head).ok()?;
        if head[..n].contains(&0) {
            return None;
        }
        Some((m.len(), kind(&head[..n])))
    }

    fn list(&self, p: &str) -> Option<Vec<String>> {
        let mut v: Vec<String> = std::fs::read_dir(p).ok()?.flatten().map(|e| e.path().to_string_lossy().into_owned()).collect();
        v.sort();
        Some(v)
    }
}

/// What a file is, from its first bytes: the interpreter its #! line names, or text.
fn kind(head: &[u8]) -> String {
    let first = String::from_utf8_lossy(head.split(|b| *b == b'\n').next().unwrap_or(&[])).into_owned();
    let Some(rest) = first.strip_prefix("#!") else { return "text".into() };
    // "#!/usr/bin/env python3" names the interpreter second
    let mut words = rest.split_whitespace();
    let mut prog = words.next().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
    if prog == "env" {
        prog = words.find(|w| !w.starts_with('-')).unwrap_or("").to_string();
    }
    match prog.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
        "sh" | "bash" | "dash" | "zsh" | "ksh" => "shell script".into(),
        "python" => "Python script".into(),
        "perl" => "Perl script".into(),
        "" => "script".into(),
        p => format!("{p} script"),
    }
}

/// [`find`] against `fs`.
pub fn find_with(text: &str, base: Option<&str>, own: Option<&str>, fs: &dyn Files) -> Vec<Link> {
    let mut out: Vec<Link> = Vec::new();
    let mut seen: Vec<String> = own.map(|o| vec![o.to_string()]).unwrap_or_default();
    let mut add = |p: String, out: &mut Vec<Link>| {
        if out.len() >= MAX || seen.contains(&p) {
            return;
        }
        seen.push(p.clone());
        if let Some((size, k)) = fs.text_file(&p) {
            out.push(Link { path: p, note: format!("{}, {k}", crate::util::fmt_bytes(size)) });
        }
    };
    for line in text.lines() {
        let words: Vec<&str> = line.split(|c: char| c.is_whitespace() || "\"'=;,()[]<>:`|&".contains(c)).filter(|w| !w.is_empty()).collect();
        // an include line: its path may be relative, a glob or a directory
        let first = line.split_whitespace().next().unwrap_or("");
        if INCLUDE.contains(&first)
            && let Some(arg) = line.split_whitespace().nth(1)
        {
            let arg = arg.trim_matches(|c| c == '"' || c == '\'' || c == ';');
            for p in resolve(arg, base) {
                for f in expand(&p, fs, true) {
                    add(f, &mut out);
                }
            }
        }
        for w in words {
            // systemd puts - (a missing file is fine), @, + or ! before a path (systemd.service(5))
            let w = w.trim_start_matches(['-', '@', '+', '!']).trim_end_matches(['.', ',', ')']);
            // a path: at least two parts, plausible characters
            if !w.starts_with('/') || w.len() < 4 || w[1..].find('/').is_none() || !w.chars().all(|c| c.is_alphanumeric() || "/._-+@*?~".contains(c)) {
                continue;
            }
            for f in expand(w, fs, false) {
                add(f, &mut out);
            }
        }
        if out.len() >= MAX {
            break;
        }
    }
    out
}

/// An include argument as absolute paths to try: itself when absolute; else under `base`,
/// then under its parent (nginx resolves `include` from its prefix, /etc/nginx).
fn resolve(arg: &str, base: Option<&str>) -> Vec<String> {
    if arg.starts_with('/') {
        return vec![arg.to_string()];
    }
    let Some(b) = base else { return Vec::new() };
    let mut v = vec![format!("{}/{arg}", b.trim_end_matches('/'))];
    if let Some(parent) = Path::new(b).parent().map(|p| p.to_string_lossy().into_owned()).filter(|p| p.len() > 1) {
        v.push(format!("{parent}/{arg}"));
    }
    v
}

/// A path as the files it names: a glob in its last part matched against the directory, a
/// directory as the files in it (sorted) when `dirs` (an include line: elsewhere a directory,
/// a working directory say, is no file it reads), a plain path as itself.
fn expand(p: &str, fs: &dyn Files, dirs: bool) -> Vec<String> {
    let (dir, name) = p.rsplit_once('/').unwrap_or(("", p));
    if name.contains(['*', '?']) {
        if dir.contains(['*', '?']) {
            return Vec::new();
        }
        return fs.list(if dir.is_empty() { "/" } else { dir }).unwrap_or_default().into_iter().filter(|f| glob(name, f.rsplit('/').next().unwrap_or(""))).collect();
    }
    match fs.list(p) {
        Some(entries) if dirs => entries,
        Some(_) => Vec::new(),
        None => vec![p.to_string()],
    }
}

/// Shell-style matching of `*` and `?` (no character classes).
fn glob(pat: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < s.len() {
        if i < p.len() && (p[i] == '?' || p[i] == s[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(st) = star {
            i = st + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Files in memory: path to content; directories are the prefixes.
    struct Mem(BTreeMap<&'static str, &'static str>);

    impl Files for Mem {
        fn text_file(&self, p: &str) -> Option<(u64, String)> {
            let c = self.0.get(p)?;
            (!c.contains('\0')).then(|| (c.len() as u64, kind(c.as_bytes())))
        }
        fn list(&self, p: &str) -> Option<Vec<String>> {
            let pre = format!("{}/", p.trim_end_matches('/'));
            let v: Vec<String> = self.0.keys().filter(|k| k.starts_with(&pre) && !k[pre.len()..].contains('/')).map(|k| k.to_string()).collect();
            (!v.is_empty()).then_some(v)
        }
    }

    fn mem() -> Mem {
        Mem(BTreeMap::from([
            ("/usr/local/bin/backup.sh", "#!/bin/bash\n. /etc/default/backup\n"),
            ("/etc/default/backup", "DEST=/srv\n"),
            ("/etc/backup.conf", "x\n"),
            ("/usr/sbin/nginx", "\x7fELF\0\0"),
            ("/etc/nginx/nginx.conf", "include /etc/nginx/conf.d/*.conf;\n"),
            ("/etc/nginx/conf.d/a.conf", "a\n"),
            ("/etc/nginx/conf.d/b.conf", "b\n"),
            ("/etc/nginx/conf.d/c.disabled", "c\n"),
            ("/etc/nginx/snippets/ssl.conf", "ssl\n"),
            ("/etc/sudoers.d/admins", "%adm ALL=(ALL) ALL\n"),
            ("/opt/tool/run", "#!/usr/bin/env python3\n"),
        ]))
    }

    /// Paths on a unit's command lines; binaries and the file itself left out.
    #[test]
    fn absolute_paths() {
        let fs = mem();
        let t = "ExecStart=/usr/local/bin/backup.sh --conf /etc/backup.conf\nExecReload=/usr/sbin/nginx -s reload\nEnvironmentFile=-/etc/default/backup\n";
        let got: Vec<String> = find_with(t, None, None, &fs).into_iter().map(|l| l.path).collect();
        assert_eq!(got, ["/usr/local/bin/backup.sh", "/etc/backup.conf", "/etc/default/backup"]);
        let l = find_with("run /opt/tool/run now", None, None, &fs);
        assert_eq!(l[0].note, "23 B, Python script");
        // the shown file isn't listed again; a script's source line is
        let got: Vec<String> = find_with("#!/bin/bash\n. /etc/default/backup\n", Some("/usr/local/bin"), Some("/usr/local/bin/backup.sh"), &fs).into_iter().map(|l| l.path).collect();
        assert_eq!(got, ["/etc/default/backup"]);
    }

    /// Globs, relative includes and included directories.
    #[test]
    fn includes() {
        let fs = mem();
        let got: Vec<String> = find_with("include /etc/nginx/conf.d/*.conf;\n", Some("/etc/nginx"), None, &fs).into_iter().map(|l| l.path).collect();
        assert_eq!(got, ["/etc/nginx/conf.d/a.conf", "/etc/nginx/conf.d/b.conf"]);
        // nginx: relative to the prefix, here the parent of the file's directory
        let got: Vec<String> = find_with("    include snippets/ssl.conf;\n", Some("/etc/nginx/sites-enabled"), None, &fs).into_iter().map(|l| l.path).collect();
        assert_eq!(got, ["/etc/nginx/snippets/ssl.conf"]);
        let got: Vec<String> = find_with("@includedir /etc/sudoers.d\n", Some("/etc"), Some("/etc/sudoers"), &fs).into_iter().map(|l| l.path).collect();
        assert_eq!(got, ["/etc/sudoers.d/admins"]);
        // a directory named elsewhere is no file it reads
        assert!(find_with("WorkingDirectory=/etc/sudoers.d\n", None, None, &fs).is_empty());
    }

    /// The glob matcher.
    #[test]
    fn glob_matches() {
        assert!(glob("*.conf", "a.conf") && glob("a?c", "abc") && glob("*", "") && !glob("*.conf", "a.confx") && glob("*a*b", "xxaxxb"));
    }
}
