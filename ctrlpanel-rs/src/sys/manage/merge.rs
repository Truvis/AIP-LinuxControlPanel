// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Rolling back a change to one account or group: a three-way merge of its own lines in the account files.
//! They are compared as they were before the change, as the change left them, and as they are now. What is
//! still as the change left it goes back; what somebody changed since stays, and is named. Nobody else's
//! lines are touched, whatever happened to them meanwhile.
//!
//! A field is one value, but the `!` that locks a password is apart from the password (usermod -L sets it,
//! passwd(1) takes it away), and a list of members is merged name by name.
//!
//! Bytes, not text: a name in a GECOS field needn't be UTF-8, and other accounts' lines aren't this
//! change's to alter.

use std::ops::Range;

/// The text as lines; the end of the last one doesn't start another.
fn lines(text: &[u8]) -> Vec<&[u8]> {
    let mut v: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
    v.pop_if(|l| l.is_empty());
    v
}

/// The name a line is for: what comes before its first colon.
fn line_name(l: &[u8]) -> &[u8] {
    field(l, 0)
}

/// Field `i` of a line, empty where it has none.
fn field(l: &[u8], i: usize) -> &[u8] {
    l.split(|b| *b == b':').nth(i).unwrap_or_default()
}

/// The names in a list with commas.
fn members(list: &[u8]) -> Vec<&[u8]> {
    list.split(|b| *b == b',').filter(|m| !m.is_empty()).collect()
}

/// The file's name, and which fields of it list accounts: the members of a group, and in gshadow its
/// administrators too.
fn kind(path: &str) -> (&str, Range<usize>) {
    let file = path.strip_prefix("/etc/").unwrap_or(path);
    (file, match file { "group" => 3..4, "gshadow" => 2..4, _ => 0..0 })
}

/// What a field holds, in words.
fn what(file: &str, i: usize) -> &'static str {
    let fields: &[&str] = match file {
        "passwd" => &["", "the password", "the user ID", "the group ID", "the full name", "the home directory", "the shell"],
        "shadow" => &["", "the password", "the day of the last password change", "the minimum days between password changes", "the maximum days a password lasts", "the days of warning", "the days until an expired password locks it", "the expiry"],
        _ => &["", "the password", "the group ID"],
    };
    fields.get(i).copied().unwrap_or("a field")
}

/// The lines of an account file that are `name`'s (a group's, with `group`): its own, and for an account those
/// of the groups it is in. Recorded once a change is done, as what it left.
pub fn part(path: &str, name: &str, group: bool, text: &[u8]) -> Vec<u8> {
    let (_, lists) = kind(path);
    let has = |l: &[u8]| line_name(l) == name.as_bytes() || !group && lists.clone().any(|i| members(field(l, i)).contains(&name.as_bytes()));
    lines(text).into_iter().filter(|l| has(l)).flat_map(|l| [l, b"\n"].concat()).collect()
}

/// `now` without the names the change added to a list and with those it took out, each in its place, for
/// the names that are `mine`.
fn merge_list(before: &[u8], left: &[u8], now: &[u8], mine: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let (b, l, n) = (members(before), members(left), members(now));
    let mut v = n.clone();
    v.retain(|m| !mine(m) || !l.contains(m) || b.contains(m));
    for (i, m) in b.iter().enumerate() {
        if mine(m) && !l.contains(m) && !v.contains(m) {
            let at = b[..i].iter().rev().find_map(|p| v.iter().position(|x| x == p)).map_or(0, |p| p + 1);
            v.insert(at, m);
        }
    }
    // (as it is written where nothing changes: a list may have a comma too many)
    if v == n { now.to_vec() } else if v == b { before.to_vec() } else { v.join(&b',') }
}

/// One line of `name`'s that is there in all three, field by field; `kept` gets what stays.
fn merge_line<'a>(file: &str, lists: &Range<usize>, [before, left, now]: [&'a [u8]; 3], kept: &mut Vec<&'static str>) -> Vec<u8> {
    let mut one = |what, b: &'a [u8], l: &'a [u8], n: &'a [u8]| {
        if n != l && n != b {
            kept.push(what);
        }
        if n == l { b } else { n }
    };
    let fields = now.split(|b| *b == b':').enumerate().map(|(i, n)| {
        let (b, l) = (field(before, i), field(left, i));
        if lists.contains(&i) {
            return merge_list(b, l, n, |_| true);
        }
        if i == 1 && matches!(file, "shadow" | "gshadow") {
            let [(b, bp), (l, lp), (n, np)] = [b, l, n].map(|p| p.split_at(p.iter().take_while(|c| **c == b'!').count()));
            return [one("the lock", b, l, n), one("the password", bp, lp, np)].concat();
        }
        one(what(file, i), b, l, n).to_vec()
    });
    fields.collect::<Vec<_>>().join(&b':')
}

/// Where line `i` of `old` goes in `out`: after the line that came before it, the same one of those that
/// share its name (an account can have several ranges of subordinate IDs).
fn place(old: &[&[u8]], i: usize, out: &[Vec<u8>]) -> usize {
    let after = |p: usize| {
        let same = old[..p].iter().filter(|l| line_name(l) == line_name(old[p])).count();
        out.iter().enumerate().filter(|(_, o)| line_name(o) == line_name(old[p])).take(same + 1).last()
    };
    (0..i).rev().find_map(after).map_or(0, |(at, _)| at + 1)
}

/// Whose IDs in `now` are those of `line`, a line of `old` that isn't there any more: (what they are, whose).
/// An account that shared them before still may.
fn taken<'a>(file: &str, line: &[u8], old: &[&[u8]], now: &[&'a [u8]]) -> Option<(String, &'a [u8])> {
    let text = |i: usize| String::from_utf8_lossy(field(line, i)).into_owned();
    let range = |l: &[u8]| Some((std::str::from_utf8(field(l, 1)).ok()?.trim().parse::<u64>().ok()?, std::str::from_utf8(field(l, 2)).ok()?.trim().parse::<u64>().ok()?));
    let (ids, same): (String, &dyn Fn(&[u8]) -> bool) = match file {
        "passwd" | "group" => (format!("{} {}", what(file, 2), text(2)), &|o| field(o, 2) == field(line, 2)),
        "subuid" | "subgid" => (format!("the range {}:{}", text(1), text(2)), &|o| range(line).zip(range(o)).is_some_and(|((a, n), (b, m))| a < b.saturating_add(m) && b < a.saturating_add(n))),
        _ => return None,
    };
    let shared = |o: &[u8]| old.iter().any(|x| line_name(x) == line_name(o) && field(x, 2) == field(o, 2) && (!file.starts_with("sub") || field(x, 1) == field(o, 1)));
    now.iter().find(|o| line_name(o) != line_name(line) && same(o) && !shared(o)).map(|o| (ids, line_name(o)))
}

/// The account file `path` as it is `now`, with the change to `name` (a group's, with `group`) taken back:
/// `before` is the file before it, `left` its lines once it was done ([`part`]). And what stays as it is
/// now, in words, for the person to know.
///
/// Err, naming why, where the account no longer fits: its name, its user ID or its group ID is somebody
/// else's now, or it is gone. A range of subordinate IDs given away is no reason: it is left out.
pub fn merge(path: &str, name: &str, group: bool, before: &[u8], left: &[u8], now: &[u8]) -> Result<(Vec<u8>, Vec<String>), String> {
    let (file, lists) = kind(path);
    let me = name.as_bytes();
    let show = |b: &[u8]| crate::util::sanitize(&String::from_utf8_lossy(b));
    if group && lists.is_empty() {
        return Ok((now.to_vec(), Vec::new()));
    }
    let own = |t: &'_ [u8]| lines(t).into_iter().filter(|l| line_name(l) == me).map(<[u8]>::to_vec).collect::<Vec<_>>();
    let (old, new) = (lines(before), lines(now));
    let (b, l, n) = (own(before), own(left), own(now));
    let mut out: Vec<Vec<u8>> = new.iter().map(|l| l.to_vec()).collect();
    let mut kept = Vec::new();

    // its own lines, unless the change left them alone or somebody has put them back
    if l != b && n != b {
        if n.is_empty() && !l.is_empty() {
            return Err(format!("{path}: {name} is gone, deleted since this change"));
        }
        let another = matches!(file, "passwd" | "group") && l.iter().zip(&n).any(|(l, n)| field(l, 2) != field(n, 2));
        if l.is_empty() && !n.is_empty() || b.is_empty() && another {
            return Err(format!("{path}: {name} exists again, made since this change"));
        }
        let back = match (&b[..], &l[..], &n[..]) {
            // (one the change made goes whole, whatever was changed in it since)
            _ if n == l || b.is_empty() => b.clone(),
            ([b], [l], [n]) => {
                let mut stay = Vec::new();
                let line = merge_line(file, &lists, [b, l, n], &mut stay);
                if !stay.is_empty() {
                    kept.push(format!("{path}: {name} was changed since, and that stays: {}", stay.join(", ")));
                }
                vec![line]
            }
            _ => {
                kept.push(format!("{path}: the lines of {name} were changed since and stay"));
                n.clone()
            }
        };
        if back.len() == n.len() {
            for (o, to) in out.iter_mut().filter(|o| line_name(o) == me).zip(back) {
                *o = to;
            }
        } else {
            out.retain(|o| line_name(o) != me);
            for i in (0..old.len()).filter(|i| line_name(old[*i]) == me) {
                match taken(file, old[i], &old, &new) {
                    Some((ids, who)) if file.starts_with("sub") => kept.push(format!("{path}: {ids} belongs to {} now, so {name} is back without it", show(who))),
                    Some((ids, who)) => return Err(format!("{path}: {name} can't come back as it was: {ids} belongs to {} now", show(who))),
                    None => out.insert(place(&old, i, &out), old[i].to_vec()),
                }
            }
        }
    }
    // its place in the other groups' lists
    if !group && !lists.is_empty() {
        let (b, l) = (part(path, name, group, before), part(path, name, group, left));
        let (b, l) = (lines(&b), lines(&l));
        for o in out.iter_mut().filter(|o| line_name(o) != me) {
            let its = |v: &[&'_ [u8]]| v.iter().position(|x| line_name(x) == line_name(o));
            let (b, l) = (its(&b).map_or(&b""[..], |i| b[i]), its(&l).map_or(&b""[..], |i| l[i]));
            if !b.is_empty() || !l.is_empty() {
                let merged = |(i, f): (usize, &[u8])| if lists.contains(&i) { merge_list(field(b, i), field(l, i), f, |m| m == me) } else { f.to_vec() };
                *o = o.split(|c| *c == b':').enumerate().map(merged).collect::<Vec<_>>().join(&b':');
            }
        }
    }
    // to the byte as it was where that is all there is to it (the last line needn't have an end)
    if out == old {
        return Ok((before.to_vec(), kept));
    }
    let mut text = out.join(&b'\n');
    if !out.is_empty() && (now.is_empty() || now.ends_with(b"\n")) {
        text.push(b'\n');
    }
    Ok((text, kept))
}

/// What a change did to an account.
#[derive(Clone, Copy)]
enum Did {
    Made,
    Deleted,
    Password,
}

/// What a change with this title did, to whom, and whether that is a group.
fn did(title: &str) -> Option<(Did, &str, bool)> {
    const TITLES: [(&str, Did, bool); 5] = [("Add the user ", Did::Made, false), ("Add the group ", Did::Made, true), ("Delete the user ", Did::Deleted, false), ("Delete the group ", Did::Deleted, true), ("Set the password of ", Did::Password, false)];
    TITLES.iter().find_map(|(t, did, group)| title.strip_prefix(t).map(|name| (*did, name, *group)))
}

/// Whose lines a change with this title is about: the name, and whether it is a group's.
pub fn whose(title: &str) -> Option<(&str, bool)> {
    did(title).map(|(_, name, group)| (name, group))
}

/// The title by which a change is known here whose undo runs `argv`, where that takes an account away: the
/// check for su makes a group under a title of its own.
pub fn undone_by(argv: &[String]) -> Option<String> {
    match argv.first()?.rsplit('/').next()? {
        "userdel" => Some(format!("Add the user {}", argv.last()?)),
        "groupdel" => Some(format!("Add the group {}", argv.last()?)),
        _ => None,
    }
}

/// The lines of `name` in the account file `path` as a change is known to have left them, by its title and
/// time, where its record doesn't hold them: it was cut off, or 0.6.2 or an older version made it. None
/// when they have changed and nobody can tell whether this change did it.
pub fn left_by(title: &str, time: &str, path: &str, name: &str, group: bool, before: &[u8], now: &[u8]) -> Option<Vec<u8>> {
    let (b, n) = (part(path, name, group, before), part(path, name, group, now));
    match did(title).map(|(did, ..)| did) {
        // (whatever it has now, it has since the change)
        Some(Did::Made) => Some(n),
        Some(Did::Deleted) => Some(Vec::new()),
        // passwd(1) writes the password, unlocked, and the day; on a later day it was another passwd
        Some(Did::Password) => {
            let day = crate::sys::aging::date_to_day(time.get(..10)?)?;
            let at = std::str::from_utf8(field(&n, 2)).ok().and_then(|d| d.parse::<i64>().ok()).unwrap_or(0);
            let mut f: Vec<Vec<u8>> = b.split(|c| *c == b':').map(<[u8]>::to_vec).collect();
            f.resize(f.len().max(3), Vec::new());
            f[1] = if at > day + 1 { b"another".to_vec() } else { field(&n, 1).iter().copied().skip_while(|c| *c == b'!').collect() };
            f[2] = if (day..=day + 1).contains(&at) { at } else { day }.to_string().into_bytes();
            Some(f.join(&b':'))
        }
        None => (b == n).then_some(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "/etc/passwd";
    const SHADOW: &str = "/etc/shadow";
    const GROUP: &str = "/etc/group";

    /// `text` with the change from `before` to `left` for `name` taken back, as text, and what stays.
    fn back(path: &str, name: &str, before: &str, left: &str, now: &str) -> Result<(String, String), String> {
        merge(path, name, false, before.as_bytes(), &part(path, name, false, left.as_bytes()), now.as_bytes()).map(|(t, k)| (String::from_utf8(t).unwrap(), k.join("; ")))
    }

    /// The lines nobody thinks of: a file without an end to its last line, NIS and compat lines, blank lines
    /// and comments, an account with two ranges between two of another's, lists with a comma too many.
    #[test]
    fn odd_lines_come_back_as_they_were() {
        for (path, name, before, left) in [
            (PASSWD, "bob", "root:x:0:0::/:/bin/sh\nbob:x:1:1::/:/bin/sh\n+::::::", "root:x:0:0::/:/bin/sh\n+::::::\n"),
            (PASSWD, "bob", "#\nbob:x:1:1::/:/bin/sh\n#\n\nann:x:2:2::/:/bin/sh\n\n", "#\n#\n\nann:x:2:2::/:/bin/sh\n\n"),
            (PASSWD, "bob", "bob:x:1:1:B\u{f6}b:/:/bin/sh\n", ""),
            ("/etc/subuid", "bob", "ann:1:5\nann:10:5\nbob:20:5\nann:30:5\nbob:40:5\n", "ann:1:5\nann:10:5\nann:30:5\n"),
            (GROUP, "bob", "adm:x:4:ann,,bob,carl,\nbob:x:1:ann\nann:x:2:\n", "adm:x:4:ann,carl\nann:x:2:\n"),
            (GROUP, "bob", "adm:x:4:bob\nx:x:5:ann,,carl\n", "adm:x:4:\nx:x:5:ann,,carl\n"),
            ("/etc/gshadow", "bob", "adm:!:bob:ann,bob\nbob:!::\n", "adm:!::ann\n"),
        ] {
            assert_eq!(back(path, name, before, left, left).unwrap(), (before.to_string(), String::new()), "{path}");
        }
        // nobody else's line changes for it: not the odd comma, not the missing end
        let (now, _) = back(GROUP, "bob", "adm:x:4:ann,bob\nx:x:5:ann,,carl", "adm:x:4:ann\nx:x:5:ann,,carl", "adm:x:4:ann,dave\nx:x:5:ann,,carl").unwrap();
        assert_eq!(now, "adm:x:4:ann,bob,dave\nx:x:5:ann,,carl");
    }

    /// The lock in front of a password is a thing of its own, set and taken away without the password.
    #[test]
    fn a_lock_is_apart_from_the_password() {
        let shadow = |p: &str| format!("bob:{p}:1:::::\n");
        for (before, left, now, want, stays) in [
            ("old", "new", "!new", "!old", "the lock"),
            ("!old", "new", "new", "!old", ""),
            ("!!", "new", "!new", "!", "the lock"),
            ("old", "!old", "!other", "other", "the password"),
            ("!old", "old", "other", "!other", "the password"),
            ("*", "new", "newer", "newer", "the password"),
        ] {
            let (text, kept) = back(SHADOW, "bob", &shadow(before), &shadow(left), &shadow(now)).unwrap();
            assert_eq!(text, shadow(want), "{before} {left} {now}");
            assert!(kept.ends_with(stays) && kept.is_empty() == stays.is_empty(), "{kept}");
        }
    }

    /// Who may still share an ID, a name that is another account's now.
    #[test]
    fn accounts_that_fit_or_not() {
        // robert always had bob's ID, and has another shell since
        let (b, l) = ("bob:x:7:7::/:/bin/sh\nrobert:x:7:7::/:/bin/sh\n", "robert:x:7:7::/:/bin/sh\n");
        assert_eq!(back(PASSWD, "bob", b, l, "robert:x:7:7::/:/bin/zsh\n").unwrap().0, "bob:x:7:7::/:/bin/sh\nrobert:x:7:7::/:/bin/zsh\n");
        // carol, whom the change made, is deleted and made again since: with another ID she is somebody else
        assert!(back(PASSWD, "carol", "", "carol:x:7:7::/:/bin/sh\n", "carol:x:8:8::/:/bin/sh\n").unwrap_err().contains("exists again"));
        assert_eq!(back(PASSWD, "carol", "", "carol:x:7:7::/:/bin/sh\n", "carol:x:7:7::/:/bin/zsh\n").unwrap().0, "");
    }

    /// passwd(1) of a change whose result isn't recorded: its password goes back, a later one stays, and so
    /// does what other tools changed.
    #[test]
    fn a_password_of_an_older_version() {
        let left = |title: &str, before: &str, now: &str| left_by(title, "2026-12-24T23:50:00Z", SHADOW, "bob", false, before.as_bytes(), now.as_bytes());
        let day = crate::sys::aging::date_to_day("2026-12-24").unwrap();
        let line = |p: &str, d: i64, rest: &str| format!("bob:{p}:{d}:0:{rest}:\n");
        let before = line("old", 1, "99999:7::");
        for (now, want) in [
            (line("new", day, "99999:7::"), before.clone()),
            (line("!new", day + 1, "30:7::1"), line("!old", 1, "30:7::1")),
            (line("newer", day + 2, "99999:7::"), line("newer", day + 2, "99999:7::")),
            (line("new", 0, "99999:7::"), line("old", 0, "99999:7::")),
            // passwd was left without a new password
            (before.clone(), before.clone()),
        ] {
            let left = left("Set the password of bob", &before, &now).unwrap();
            assert_eq!(merge(SHADOW, "bob", false, before.as_bytes(), &left, now.as_bytes()).unwrap().0, want.as_bytes(), "{now}");
        }
        assert_eq!(left("Shell of bob: /bin/zsh", &before, &before).as_deref(), Some(before.as_bytes()), "nothing changed");
        assert!(left("Shell of bob: /bin/zsh", &before, "bob:x:1::::::\n").is_none());
    }

    const FILES: [&str; 4] = [PASSWD, SHADOW, GROUP, "/etc/subuid"];
    type Files = [String; 4];

    /// The fields of `name`'s line in file `i`.
    fn own(f: &Files, i: usize, name: &str) -> Option<Vec<String>> {
        f[i].lines().find(|l| l.split(':').next() == Some(name)).map(|l| l.split(':').map(str::to_string).collect())
    }

    /// Change `name`'s line in file `i`, or take it away; the shadow tools end every line they write.
    fn edit(f: &mut Files, i: usize, name: &str, to: impl Fn(&mut Vec<String>) -> bool) {
        if own(f, i, name).is_none() {
            return;
        }
        let v: Vec<String> = f[i].split_terminator('\n').filter_map(|l| {
            let mut x: Vec<String> = l.split(':').map(str::to_string).collect();
            if x[0] != name { Some(l.to_string()) } else { to(&mut x).then(|| x.join(":")) }
        }).collect();
        f[i] = v.iter().map(|l| format!("{l}\n")).collect();
    }

    fn names(f: &Files, i: usize, from: u32) -> Vec<String> {
        f[i].lines().filter(|l| l.split(':').nth(2).and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n >= from)).filter_map(|l| l.split(':').next()).map(str::to_string).collect()
    }

    fn list(l: &str) -> Vec<String> {
        l.split(',').filter(|m| !m.is_empty()).map(str::to_string).collect()
    }

    fn add(f: &mut Files, i: usize, line: String) {
        if !f[i].is_empty() && !f[i].ends_with('\n') {
            f[i].push('\n');
        }
        f[i].push_str(&line);
        f[i].push('\n');
    }

    /// useradd: the first ID above the others, the first free range, now and then a second group.
    fn useradd(f: &mut Files, name: &str, r: &mut dyn FnMut(usize) -> usize) {
        let id = 1 + [0, 2].iter().flat_map(|i| f[*i].lines()).filter_map(|l| l.split(':').nth(2)?.parse::<u32>().ok()).max().unwrap_or(999).max(999);
        let used: Vec<u64> = f[3].lines().filter_map(|l| l.split(':').nth(1)?.parse().ok()).collect();
        let range = (0..).map(|n| 100_000 + n * 65_536).find(|s| !used.contains(s)).unwrap();
        add(f, 0, format!("{name}:x:{id}:{id}::/home/{name}:/bin/sh"));
        add(f, 1, format!("{name}:!:20000:0:99999:7:::"));
        add(f, 2, format!("{name}:x:{id}:"));
        add(f, 3, format!("{name}:{range}:65536"));
        if r(2) == 0 {
            join(f, name, "adm", true);
        }
    }

    fn join(f: &mut Files, user: &str, group: &str, into: bool) {
        edit(f, 2, group, |x| {
            let mut m: Vec<String> = list(&x[3]).into_iter().filter(|m| m != user).collect();
            if into {
                m.push(user.into());
            }
            x[3] = m.join(",");
            true
        });
    }

    fn userdel(f: &mut Files, name: &str) {
        (0..4).for_each(|i| edit(f, i, name, |_| false));
        for g in names(f, 2, 0) {
            if own(f, 2, &g).is_some_and(|x| list(&x[3]).contains(&name.to_string())) {
                join(f, name, &g, false);
            }
        }
    }

    /// Something an administrator does to one account.
    fn anything(f: &mut Files, name: &str, n: usize, r: &mut dyn FnMut(usize) -> usize) {
        match n {
            0 => edit(f, 1, name, |x| { x[1] = format!("!{}", x[1].trim_start_matches('!')); true }),
            1 => edit(f, 1, name, |x| { x[1] = x[1].trim_start_matches('!').into(); true }),
            2 => { let p = format!("$y${}", r(1000)); edit(f, 1, name, |x| { x[1] = p.clone(); x[2] = "20900".into(); true }) }
            3 => { let d = r(3).to_string(); edit(f, 1, name, |x| { x[7] = d.clone(); true }) }
            4 => { let d = (30 + r(3)).to_string(); edit(f, 1, name, |x| { x[4] = d.clone(); true }) }
            5 => { let s = ["/bin/sh", "/bin/zsh", "/usr/sbin/nologin"][r(3)]; edit(f, 0, name, |x| { x[6] = s.into(); true }) }
            6 => { let into = r(2) == 0; join(f, name, "adm", into) }
            7 => userdel(f, name),
            _ => {}
        }
    }

    /// A change of the panel's: whose, whether that is a group, the files before it and its lines after.
    struct Made {
        name: String,
        group: bool,
        files: Vec<usize>,
        before: Files,
        left: Files,
    }

    fn change(f: &mut Files, name: &str, fresh: &str, r: &mut dyn FnMut(usize) -> usize) -> Made {
        let before = f.clone();
        let (mut who, mut group, mut files) = (name.to_string(), false, vec![1]);
        match r(6) {
            0 => anything(f, name, 2, r),
            1 => { files = vec![0]; anything(f, name, 5, r) }
            2 => { anything(f, name, 4, r); anything(f, name, 3, r) }
            3 => { files = vec![0, 1, 2, 3]; userdel(f, name) }
            4 => { files = vec![0, 1, 2, 3]; who = fresh.into(); useradd(f, fresh, r) }
            _ => { files = vec![2]; (who, group) = ("team".into(), true); edit(f, 2, "team", |_| false) }
        }
        Made { name: who, group, files, before, left: f.clone() }
    }

    /// Take `c` back in `now`, all of it or nothing, as the engine does.
    fn roll_back(c: &Made, now: &Files) -> Result<Files, String> {
        let mut out = now.clone();
        for &i in &c.files {
            let left = part(FILES[i], &c.name, c.group, c.left[i].as_bytes());
            out[i] = String::from_utf8(merge(FILES[i], &c.name, c.group, c.before[i].as_bytes(), &left, now[i].as_bytes())?.0).unwrap();
        }
        Ok(out)
    }

    /// What has to have come of it, by the rules at the top, on fields instead of bytes.
    fn check(c: &Made, now: &Files, got: &Result<Files, String>, seed: u64) {
        let three = |i: usize| [own(&c.before, i, &c.name), own(&c.left, i, &c.name), own(now, i, &c.name)];
        // refused: its name or an ID is another's now, or it is gone
        let refused = c.files.iter().any(|&i| {
            let [b, l, n] = three(i);
            let id_taken = |b: &[String]| i != 3 && i != 1 && now[i].lines().any(|o| { let o: Vec<&str> = o.split(':').collect(); o.get(2) == Some(&b[2].as_str()) && own(&c.before, i, o[0]).is_none_or(|x| x[2] != b[2]) });
            match (&b, &l, &n) {
                _ if b == l || n == b => false,
                (Some(b), None, None) => id_taken(b),
                (Some(_), None, Some(_)) | (Some(_), Some(_), None) => true,
                (None, Some(l), Some(n)) => i != 1 && i != 3 && l[2] != n[2],
                _ => false,
            }
        });
        assert_eq!(got.is_err(), refused, "seed {seed}: {got:?}");
        let Ok(got) = got else { return };
        let me = |l: &&str| l.split(':').next() == Some(&c.name);
        for i in 0..4 {
            // everybody else's lines, in their order, to the byte; in a group's list all but this one's name
            let others = |f: &Files| f[i].lines().filter(|l| !me(l)).map(|l| if i == 2 && !c.group && !l.is_empty() { let mut x: Vec<String> = l.split(':').map(str::to_string).collect(); if x.len() > 3 { x[3] = list(&x[3]).into_iter().filter(|m| *m != c.name).collect::<Vec<_>>().join(",") } x.join(":") } else { l.to_string() }).collect::<Vec<_>>();
            assert_eq!(others(got), others(now), "seed {seed}: {}", FILES[i]);
            let [b, l, n] = three(i);
            let g = own(got, i, &c.name);
            if !c.files.contains(&i) {
                assert_eq!(got[i], now[i]);
                continue;
            }
            match (&b, &l, &n) {
                _ if b == l || n == b => assert_eq!(g, n, "seed {seed}"),
                (Some(b), Some(l), Some(n)) => {
                    // field by field, the lock apart
                    let split = |x: &[String]| x.iter().enumerate().flat_map(|(k, v)| if i == 1 && k == 1 { vec![v.starts_with('!').to_string(), v.trim_start_matches('!').into()] } else { vec![v.clone()] }).collect::<Vec<_>>();
                    let want: Vec<String> = split(b).into_iter().zip(split(l)).zip(split(n)).map(|((b, l), n)| if n == l { b } else { n }).collect();
                    assert_eq!(split(&g.unwrap()), want, "seed {seed}");
                }
                (Some(b), None, None) => {
                    let start = |x: &str| x.split(':').nth(1).map(str::to_string);
                    let given_away = i == 3 && now[3].lines().any(|x| start(x) == Some(b[1].clone()));
                    assert_eq!(g, if given_away { None } else { Some(b.clone()) }, "seed {seed}");
                }
                _ => assert_eq!(g, None, "seed {seed}"),
            }
        }
        // the lists of the other groups: in or out, as before while that is as the change left it
        if !c.group && c.files.contains(&2) {
            for grp in names(now, 2, 0).iter().filter(|g| **g != c.name) {
                let in_it = |f: &Files| own(f, 2, grp).is_some_and(|x| list(&x[3]).contains(&c.name));
                let want = if in_it(&c.before) != in_it(&c.left) && in_it(now) == in_it(&c.left) { in_it(&c.before) } else { in_it(now) };
                assert_eq!(in_it(got), want, "seed {seed}: {} in {grp}", c.name);
            }
        }
        // nothing else happened: every byte as it was
        if *now == c.left {
            assert_eq!(*got, c.before, "seed {seed}");
        }
    }

    /// Random accounts, random changes, and whatever an administrator does in between to the same accounts
    /// and to others; then the two changes are rolled back in either order.
    #[test]
    fn any_two_changes_roll_back_in_any_order() {
        let mut undone = 0;
        for seed in 1..=6000u64 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut rnd = move |n: usize| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 33) as usize % n };
            let r: &mut dyn FnMut(usize) -> usize = &mut rnd;
            let mut f: Files = ["root:x:0:0:root:/root:/bin/sh\n".into(), "root:*:1::::::\n".into(), "root:x:0:\nadm:x:4:\nteam:x:500:\n".into(), String::new()];
            let people: Vec<String> = ["ann", "bob", "eve", "joe"][..2 + r(3)].iter().map(|n| n.to_string()).collect();
            for p in &people {
                if r(4) == 0 {
                    let odd = ["# a note", "", "+::::::"][r(3)];
                    add(&mut f, 0, odd.into());
                }
                useradd(&mut f, p, r);
                if r(3) == 0 {
                    join(&mut f, p, "team", true);
                }
                (0..r(3)).for_each(|_| { let n = r(7); anything(&mut f, p, n, r) });
            }
            for t in &mut f {
                if r(5) == 0 && t.ends_with('\n') {
                    t.pop();
                }
            }
            let (one, two) = (people[r(people.len())].clone(), people[r(people.len())].clone());
            let since = |f: &mut Files, r: &mut dyn FnMut(usize) -> usize, new: &str| {
                for _ in 0..r(4) {
                    let who = if r(2) == 0 { one.clone() } else { people[r(people.len())].clone() };
                    let n = r(9);
                    if n == 8 && own(f, 0, new).is_none() { useradd(f, new, r) } else { anything(f, &who, n, r) }
                }
            };
            let first = change(&mut f, &one, "carl", r);
            since(&mut f, r, "dave");
            let second = change(&mut f, &two, "dora", r);
            let new = if r(3) == 0 { "carl" } else { "fred" };
            since(&mut f, r, new);
            let order = if r(2) == 0 { [&second, &first] } else { [&first, &second] };
            for c in order {
                let got = roll_back(c, &f);
                check(c, &f, &got, seed);
                if let Ok(got) = got {
                    undone += 1;
                    f = got;
                }
            }
        }
        assert!(undone > 8000, "most of them could be rolled back: {undone}");
    }
}
