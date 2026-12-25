// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Taking one change to a file back where somebody has edited the file since: the change's own line edits
//! are reversed in what the file holds now, and every later edit stays. Several settings share one file
//! (the panel's drop-in for sshd, systemd's), each of them a change of its own.
//!
//! It is done only where the file still is, line for line, what the change made of it, but for what others
//! added or changed around that: every line it added is there, as often as it left it, in the same section and
//! the same order, and none of those it removed is back. Nobody wrote between or next to them; or somebody did,
//! and all of them are plain settings, each on a line of its own, so that one can go without changing what
//! the others mean. What is as it was before the change already, as a line it added is simply gone, needs no
//! undoing, and the rest of the change is looked at alone. Where a value that the change had put in the place of
//! another one is gone, or a section it brought, and nothing says that somebody only wrote them otherwise, that is
//! done as well, but not without a word ([`nearly`]). In anything else (one of its lines edited, doubled
//! or moved, a block in braces, YAML, a script) the caller puts the whole file back and keeps the edited one.
//!
//! Bytes, not text: a file with a Latin-1 comment is taken back like any other.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

/// The most bytes a file may have, and the most lines a part that differs, to be compared line by line.
pub const LARGEST: usize = 1 << 20;
const MOST: usize = 3000;

type Line<'a> = &'a [u8];

/// Files where a line is an entry of a list, and not the value of what its first word names: two of them
/// can start alike.
const LISTS: [&str; 11] = ["fstab", "crypttab", "authorized_keys", "known_hosts", "/etc/hosts", "exports", "cron", "modprobe.d", "modules", "rules.d", "tmpfiles.d"];

/// Words that start or end a block of lines: in a script, and sshd's and ssh's sections.
const BLOCKS: [&str; 14] = ["if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "match", "host"];

/// For each line of `a` its place in `b`: those of a longest common subsequence. None where too much
/// differs.
fn same<T: PartialEq>(a: &[T], b: &[T]) -> Option<Vec<Option<usize>>> {
    let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let tail = a[head..].iter().rev().zip(b[head..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (am, bm) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    if am.len() > MOST || bm.len() > MOST {
        return None;
    }
    let (t, m) = (super::common(am, bm), bm.len());
    let mut to: Vec<Option<usize>> = (0..head).map(Some).collect();
    let (mut i, mut j) = (0, 0);
    while i < am.len() {
        let hit = j < m && am[i] == bm[j];
        if !hit && j < m && t[(i + 1) * (m + 1) + j] < t[i * (m + 1) + j + 1] {
            j += 1;
            continue;
        }
        to.push(hit.then_some(head + j));
        (i, j) = (i + 1, j + usize::from(hit));
    }
    to.extend((b.len() - tail..b.len()).map(Some));
    Some(to)
}

/// Where `a` and `b` differ: the lines of `a`, and those that `b` has in their place.
fn hunks<T: PartialEq>(a: &[T], b: &[T]) -> Option<Vec<(Range<usize>, Range<usize>)>> {
    let to = same(a, b)?;
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    for (x, y) in to.iter().enumerate().filter_map(|(x, y)| Some((x, (*y)?))).chain([(a.len(), b.len())]) {
        if x > i || y > j {
            out.push((i..x, j..y));
        }
        (i, j) = (x + 1, y + 1);
    }
    Some(out)
}

/// A section's header, `[Login]`.
fn header(l: Line) -> bool {
    let l = l.trim_ascii();
    l.starts_with(b"[") && l.ends_with(b"]")
}

/// A line that sets nothing: blank, a comment, a section's header.
fn frame(l: Line) -> bool {
    let l = l.trim_ascii();
    // (//server/share /mnt in fstab is no comment)
    let mount = || l.split(|c| c.is_ascii_whitespace()).filter(|w| !w.is_empty()).nth(1).is_some_and(|w| w.starts_with(b"/"));
    l.is_empty() || l.starts_with(b"#") || l.starts_with(b";") || l.starts_with(b"//") && !mount() || header(l)
}

/// A setting that is one line and means the same wherever it stands in its section, or a line that sets
/// nothing.
fn plain(l: Line) -> bool {
    let word = String::from_utf8_lossy(l.split(|c| c.is_ascii_whitespace()).next().unwrap_or_default()).to_ascii_lowercase();
    let end = l.trim_ascii_end().last().copied().unwrap_or(b' ');
    frame(l) || !(l[0].is_ascii_whitespace() || b"{}()<\"'".contains(&l[0]) || b"{([,\\:|&".contains(&end) || l.starts_with(b"/*") || word == "-" || word.ends_with(':') || BLOCKS.contains(&word.as_str()) || l.windows(2).any(|w| w == b"<<"))
}

/// Whether `path` is a list, and which.
fn list(path: &str) -> Option<&'static str> {
    LISTS.into_iter().find(|f| path.contains(f))
}

/// What a line sets: its first word, up to a blank or an =; in a list what names the entry, so that the same
/// one is known again with other options, and the whole line where nothing does. And whether a line with
/// another name is something else for certain, and not this one after an edit: a cron line, a swap area or a
/// sudo rule can start with anything then.
fn key<'a>(path: &str, l: Line<'a>) -> (Line<'a>, bool) {
    let words = || l.split(|c| c.is_ascii_whitespace()).filter(|w| !w.is_empty());
    let word = |n| words().nth(n).unwrap_or(l);
    match list(path) {
        None => {
            let (name, value) = l.split_at(l.iter().position(|c| c.is_ascii_whitespace() || *c == b'=').unwrap_or(l.len()));
            let known = value.trim_ascii_start().starts_with(b"=") || ["sshd_config", "ssh_config", "apt.conf", "login.defs"].iter().any(|f| path.contains(f));
            // (in a script NAME=VALUE may have become export NAME=VALUE)
            (name, known && plain(l) && ![".sh", "profile", "bashrc"].iter().any(|f| path.ends_with(f)))
        }
        // the key itself
        Some("authorized_keys" | "known_hosts") => words().find(|w| w.starts_with(b"AAAA")).map_or((l, false), |w| (w, true)),
        // where it is mounted; swap has no such place
        Some("fstab") if word(1).starts_with(b"/") => (word(1), true),
        Some("fstab") => (word(0), false),
        Some("crypttab" | "exports" | "modules") => (word(0), true),
        // the module, the path
        Some("modprobe.d" | "tmpfiles.d") => (word(1), true),
        Some(_) => (l, false),
    }
}

/// A line, after the header of the section it stands in.
type Placed<'a> = (Line<'a>, Line<'a>);

fn placed<'a>(v: &[Line<'a>]) -> Vec<Placed<'a>> {
    let mut section: Line = b"";
    let mut of = |l: &Line<'a>| {
        if header(l) {
            section = l.trim_ascii();
        }
        (section, *l)
    };
    v.iter().map(&mut of).collect()
}

/// [`placed`] for telling where lines went: a blank line or a comment is the same one below another section. At the
/// end of smb.conf it goes to whichever share is the last.
fn loosely<'a>(v: &[Line<'a>]) -> Vec<Placed<'a>> {
    placed(v).into_iter().map(|(s, l)| if frame(l) && !header(l) { (&b""[..], l) } else { (s, l) }).collect()
}

/// How often each line that sets something stands in each section.
type Settings<'a> = HashMap<Placed<'a>, usize>;

fn settings<'a>(v: &[Line<'a>]) -> Settings<'a> {
    let mut out = HashMap::new();
    for l in placed(v).into_iter().filter(|(_, l)| !frame(l)) {
        *out.entry(l).or_insert(0) += 1;
    }
    out
}

fn count(of: &Settings, l: &Placed) -> usize {
    of.get(l).copied().unwrap_or(0)
}

/// What a line sets, and in which section: a list has none, whatever stands in brackets there.
fn name(path: &str, (section, l): &Placed) -> (Vec<u8>, Vec<u8>) {
    (if list(path).is_some() { Vec::new() } else { section.to_vec() }, key(path, l).0.to_ascii_lowercase())
}

/// Every name that a line of somebody else's may go by. In a file of keys that is each word that looks like one, as
/// its options or its comment can hold a wrong one, and without the control characters that sshd skips in it: who
/// is to be kept out may have written it.
fn names(path: &str, l: &Placed) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut v = vec![name(path, l)];
    if matches!(list(path), Some("authorized_keys" | "known_hosts")) {
        let words = l.1.split(|c| matches!(c, b' ' | b'\t')).map(|w| w.iter().filter(|c| c.is_ascii_graphic()).map(u8::to_ascii_lowercase).collect::<Vec<u8>>());
        v.extend(words.filter(|w| w.starts_with(b"aaaa")).map(|w| (Vec::new(), w)));
    }
    v
}

/// Whether `path` is a file of the panel's own that adds to somebody else's: what is in it means something
/// without the rest of it. A unit or a repository of the panel's doesn't.
fn own_dropin(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(dir, name)| dir.ends_with(".d") && name.contains("ctrlpanel"))
}

/// What a change found and what it left, `b` and `a`, but for what `n` has as it was before the change already: lines
/// it added that are simply gone, and lines it removed that are there again. None where one of them may have been
/// edited or moved; `sure`: also where that is only unlikely.
fn without_undone<'a>(path: &str, b: &[Line<'a>], a: &[Line<'a>], n: &[Line<'a>], sure: bool) -> Option<(Vec<Line<'a>>, Vec<Line<'a>>)> {
    let (at, own) = (same(&loosely(a), &loosely(n))?, hunks(&loosely(a), &loosely(b))?);
    let ([old, left, is], [b, a, n]) = ([settings(b), settings(a), settings(n)], [placed(b), placed(a), placed(n)]);
    let undone = |l: &Placed| count(&old, l) != count(&left, l) && count(&is, l) == count(&old, l);
    // what the change replaced and isn't there again: it wouldn't come back in anything's place
    let replaced: HashSet<_> = old.keys().filter(|l| count(&old, l) > count(&left, l) && !undone(l)).map(|l| name(path, l)).collect();
    // what others have set since. (A line that is only indented sets the same, but in a block)
    let block = n.iter().position(|(_, l)| !frame(l) && !l[0].is_ascii_whitespace() && !plain(l)).unwrap_or(n.len());
    let since = || n.iter().enumerate().filter(|(_, l)| !frame(l.1) && count(&is, l) > count(&left, l) && !undone(l));
    let theirs: HashSet<_> = since().flat_map(|(i, (s, l))| names(path, &(s, if i < block { l.trim_ascii_start() } else { l }))).collect();
    // (a section that stood there as a comment is one that was switched on, not one with another name)
    let dormant: HashSet<Line> = a.iter().filter_map(|l| l.1.trim_ascii().strip_prefix(b"#")).map(<[u8]>::trim_ascii).filter(|l| header(l)).collect();
    let (lines, headers): (HashSet<Line>, HashSet<Line>) = (since().filter(|(_, l)| !dormant.contains(l.0)).map(|(_, l)| l.1).collect(), n.iter().map(|l| l.0).collect());
    // a section with another name has at least the lines it had
    let sections = |v: &[Placed<'a>]| {
        let mut of: HashMap<Line<'a>, HashSet<Line<'a>>> = HashMap::new();
        for (s, l) in v.iter().filter(|(_, l)| !sure && !frame(l) && !header(l)) {
            of.entry(s).or_default().insert(l);
        }
        of
    };
    let (ours, all) = (sections(&a), sections(&n));
    let renamed: HashSet<Line> = ours.iter().filter(|(s, _)| !all.contains_key(*s)).filter(|(_, its)| all.iter().any(|(h, v)| !ours.contains_key(h) && its.is_subset(v))).map(|(s, _)| *s).collect();
    // (a line that is there again may stand elsewhere: that has to make no difference)
    let loose = n.iter().all(|(_, l)| plain(l));
    let (mut again, mut gone) = (HashSet::new(), HashSet::new());
    for (was, back) in own {
        for i in back.clone().filter(|i| undone(&b[*i])) {
            if !loose || theirs.contains(&name(path, &b[i])) {
                return None;
            }
            again.insert(i);
        }
        // the comments that stood there before are back: it was taken back, and no section got another name
        let as_before = b[back.clone()].iter().any(|l| !l.1.trim_ascii().is_empty()) && b[back.clone()].iter().all(|l| frame(l.1) && n.iter().any(|x| x.1 == l.1));
        for i in was.filter(|i| undone(&a[*i])) {
            let its = name(path, &a[i]);
            // the value the change had set is gone, with nobody's in its place: the one before it comes back. (In a
            // list that would let somebody in again, or mount something)
            let value = !sure && list(path).is_none() && key(path, a[i].1).1;
            // somebody edited it, or gave its section another name
            if at[i].is_some() || theirs.contains(&its) || replaced.contains(&its) && !value || !as_before && lines.contains(a[i].1) && !headers.contains(a[i].0) && (sure || renamed.contains(a[i].0)) {
                return None;
            }
            // without a name to go by: nothing has taken its place, and it took nobody's
            let lo = at[..i].iter().rev().find_map(|i| *i).map_or(0, |i| i + 1);
            let hi = at[i..].iter().find_map(|i| *i).unwrap_or(n.len());
            // (a section stands beside another one, and in the place of none)
            let section = !sure && !a[i].0.is_empty() && !headers.contains(a[i].0) && !renamed.contains(a[i].0);
            if !key(path, a[i].1).1 && !section && !n[lo..hi].iter().chain(&b[back.clone()]).all(|l| frame(l.1) || undone(l)) {
                return None;
            }
            gone.insert(i);
        }
    }
    let without = |v: &[Placed<'a>], out: HashSet<usize>| v.iter().enumerate().filter(|(i, _)| !out.contains(i)).map(|(_, l)| l.1).collect::<Vec<_>>();
    let (b, a) = (without(&b, again), without(&a, gone));
    // the rest of it has to be as the change left it
    let (old, left) = (settings(&b), settings(&a));
    let still = old.keys().chain(left.keys()).all(|l| count(&old, l) == count(&left, l) || count(&is, l) == count(&left, l));
    still.then_some((b, a))
}

/// `now` without the change that made `after` of `before` (None: there was no such file). The outer None:
/// it isn't clear which lines are the change's. The inner None: nothing is left in the file, and it goes.
pub fn take_back(path: &str, before: Option<&[u8]>, after: Option<&[u8]>, now: &[u8]) -> Option<Option<Vec<u8>>> {
    taken(path, before, after, now, true)
}

/// [`take_back`] where it isn't certain what became of the change's lines, but likely that they were only taken out:
/// a value that it had replaced comes back, and every later edit stays. Whoever asked for it has to be told.
pub fn nearly(path: &str, before: Option<&[u8]>, after: Option<&[u8]>, now: &[u8]) -> Option<Option<Vec<u8>>> {
    taken(path, before, after, now, false)
}

/// Whether a rollback that makes `then` of `now` takes or brings back a line that a later change, which made `after`
/// of `before`, had set or taken out: who set it last isn't the change that is rolled back.
pub fn set_again(now: &[u8], then: &[u8], before: &[u8], after: &[u8]) -> bool {
    let lines = [now, then, before, after].map(|t| t.split(|c| *c == b'\n').collect::<Vec<Line>>());
    let [now, then, before, after] = lines.each_ref().map(|v| settings(v));
    now.keys().chain(then.keys()).any(|l| count(&now, l) != count(&then, l) && count(&after, l) != count(&before, l))
}

fn taken(path: &str, before: Option<&[u8]>, after: Option<&[u8]>, now: &[u8], sure: bool) -> Option<Option<Vec<u8>>> {
    if [before, after, Some(now)].iter().flatten().any(|t| t.len() > LARGEST) {
        return None;
    }
    // (the end of the last line starts an empty one, so that a file without it is told from one with it)
    let lines = |t: Option<&'_ [u8]>| t.map(|t| t.split(|c| *c == b'\n').map(<[u8]>::to_vec).collect::<Vec<_>>()).unwrap_or_default();
    let (b, a, n) = (lines(before), lines(after), lines(Some(now)));
    let [b, a, n] = [&b, &a, &n].map(|v| v.iter().map(Vec::as_slice).collect::<Vec<Line>>());
    // (each line with its section: `enabled=1` in another one is another line)
    let (at, own) = (same(&loosely(&a), &loosely(&n))?, hunks(&loosely(&a), &loosely(&b))?);

    // what the change did is still so: each line it added is there as often as it left it, and none that it
    // removed is back. What isn't may be as it was before the change; then the rest of it is taken back
    let [old, left, is] = [&b, &a, &n].map(|v| settings(v));
    if old.keys().chain(left.keys()).any(|l| count(&old, l) != count(&left, l) && count(&is, l) != count(&left, l)) {
        let (b, a) = without_undone(path, &b, &a, &n, sure)?;
        // nothing of it is left to take back: the file stays as it is, to the byte. Only one that the change made
        // goes, if nothing but its own comments is left in it
        if settings(&b) == settings(&a) {
            let bare = n.iter().all(|l| l.trim_ascii().is_empty() || frame(l) && a.contains(l));
            return Some((before.is_some() || !bare).then(|| now.to_vec()));
        }
        return taken(path, before.map(|_| b.join(&b'\n')).as_deref(), after.map(|_| a.join(&b'\n')).as_deref(), now, sure);
    }
    // nor has somebody set the same anew: there would be two lines for one thing. Or, in a list, one that lets in
    // whom the rollback was to keep out: a key's line copied and changed
    let theirs: HashSet<_> = is.keys().filter(|l| count(&is, l) > count(&left, l)).flat_map(|l| names(path, l)).collect();
    let changed = |l: &Placed| count(&old, l) > count(&left, l) || list(path).is_some() && count(&old, l) < count(&left, l);
    if old.keys().chain(left.keys()).any(|l| changed(l) && plain(l.1) && theirs.contains(&name(path, l))) {
        return None;
    }
    let mut mine = vec![false; n.len()];
    for i in own.iter().flat_map(|(was, _)| was.clone()) {
        match at[i] {
            Some(j) => mine[j] = true,
            // it is there, but not in its order
            None if !frame(a[i]) => return None,
            None => {}
        }
    }
    // a section that the change brought, with somebody else's settings in it by now
    let needed = |j: usize| header(n[j]) && (j + 1..n.len()).take_while(|k| !header(n[*k])).any(|k| !mine[k] && !frame(n[k]));

    let (mut out, mut done): (Vec<Line>, usize) = (Vec::new(), 0);
    for (was, back) in own {
        // its place now: between the nearest lines around it that are still there
        let lo = at[..was.start].iter().rev().find_map(|i| *i).map_or(0, |i| i + 1);
        let hi = at[was.end..].iter().find_map(|i| *i).unwrap_or(n.len());
        // (two of the change's own, with nothing left between them)
        if lo < done {
            return None;
        }
        let (its, back, here) = (&a[was.clone()], &b[back], &n[lo..hi]);
        out.extend(&n[done..lo]);
        done = hi;
        if here == its {
            out.extend(back);
            continue;
        }
        if !its.iter().chain(back).chain(here).all(|l| plain(l)) {
            return None;
        }
        // theirs stand before or after this change's lines, and not in a section it brought: those are replaced
        let whole = before.is_some() && !its.is_empty() && !its.iter().chain(back).any(|l| header(l));
        if whole && let Some(i) = at[was.start].filter(|i| i + its.len() <= hi && n[*i..].starts_with(its)) {
            out.extend(n[lo..i].iter().chain(back).chain(&n[i + its.len()..hi]));
            continue;
        }
        // among them: its settings go, and what is around them stays for the others. A section it brought stays
        // for theirs only in the panel's drop-ins: anywhere else it is a rest that may be worse than nothing (a
        // repository without its address, a unit without its command)
        let mut part: Vec<Line> = Vec::new();
        let mut place = None;
        for (j, l) in (lo..).zip(here) {
            if mine[j] && needed(j) && !own_dropin(path) {
                return None;
            }
            if !mine[j] || frame(l) && !header(l) || needed(j) {
                part.push(l);
            } else {
                place.get_or_insert(part.len());
            }
        }
        let mut place = place.unwrap_or(0);
        for l in back {
            // after what stood before it, where that is still there; in its own section in any case
            if let Some(i) = part.iter().position(|p| frame(l) && !l.is_empty() && p.trim_ascii() == l.trim_ascii()) {
                place = i + 1;
            } else if !l.is_empty() {
                if header(l) {
                    place = part.len() - usize::from(part.last().is_some_and(|l| l.is_empty()));
                }
                part.insert(place, l);
                place += 1;
            }
        }
        out.extend(part);
    }
    out.extend(&n[done..]);
    // whatever stood where: what the change did is undone, everything else is there, each in its section
    let made = settings(&out);
    if [&made, &is, &left, &old].iter().flat_map(|of| of.keys()).any(|l| count(&made, l) + count(&left, l) != count(&is, l) + count(&old, l)) {
        return None;
    }
    // nor is a section there twice that was there once: what somebody made anew under its name would be mixed with it
    let mut headers: HashMap<Line, [usize; 3]> = HashMap::new();
    for (i, v) in [&out, &n, &b].into_iter().enumerate() {
        v.iter().filter(|l| header(l)).for_each(|l| headers.entry(l.trim_ascii()).or_default()[i] += 1);
    }
    if list(path).is_none() && headers.values().any(|[out, now, before]| *out > 1 && out > now && out > before) {
        return None;
    }
    if out.iter().all(|l| frame(l)) {
        let its: HashSet<Line> = a.iter().copied().collect();
        match (before, out.iter().all(|l| l.trim_ascii().is_empty() || its.contains(l))) {
            // a file the change made goes with its last setting, and so does another of the panel's own
            (None, true) => return Some(None),
            (Some(_), true) if path.contains("ctrlpanel") => return Some(None),
            // but not without a word where somebody wrote a comment into it
            (None, false) => return None,
            _ => {}
        }
    }
    Some(Some(out.join(&b'\n')))
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "# Managed\n[Login]\n";

    /// What is left of `now`: the text, "gone", or "unclear".
    fn left(path: &str, before: Option<&str>, after: Option<&str>, now: &str) -> String {
        match take_back(path, before.map(str::as_bytes), after.map(str::as_bytes), now.as_bytes()) {
            Some(Some(t)) => String::from_utf8(t).unwrap(),
            Some(None) => "gone".into(),
            None => "unclear".into(),
        }
    }

    /// [`left`] by [`nearly`].
    fn almost(path: &str, before: Option<&str>, after: Option<&str>, now: &str) -> String {
        match nearly(path, before.map(str::as_bytes), after.map(str::as_bytes), now.as_bytes()) {
            Some(Some(t)) => String::from_utf8(t).unwrap(),
            Some(None) => "gone".into(),
            None => "unclear".into(),
        }
    }

    /// A value that was replaced and is gone since, and a section that was brought and is gone: the first comes back,
    /// and later edits stay in any case. Not where somebody has written it otherwise, nor in a list.
    #[test]
    fn what_is_likely_gone_leaves_later_edits() {
        const SSHD: &str = "/etc/ssh/sshd_config";
        const SMB: &str = "/etc/samba/smb.conf";
        let share = |n: &str, path: &str| format!("[{n}]\n\tpath = {path}\n\tread only = no\n");
        let conf = |shares: &str| format!("[global]\n\tworkgroup = A\n{shares}");
        for (path, before, after, now, then) in [
            (SSHD, "Port 22\nX11Forwarding yes\nUsePAM yes\n", "Port 22\nX11Forwarding no\nUsePAM yes\n", "Port 22\nUsePAM yes\nAllowAgentForwarding no\n", "Port 22\nX11Forwarding yes\nUsePAM yes\nAllowAgentForwarding no\n"),
            (SSHD, "X11Forwarding yes\nMatch User x\n  Banner a\n", "X11Forwarding no\nMatch User x\n  Banner a\n", "MaxSessions 2\nMatch User x\n  Banner a\n", "X11Forwarding yes\nMaxSessions 2\nMatch User x\n  Banner a\n"),
            (SMB, &conf(""), &conf(&share("dc", "/srv/dc")), &conf(&share("db", "/srv/db")), &conf(&share("db", "/srv/db"))),
            // another name, another value, and lists
            (SMB, &conf(""), &conf(&share("dc", "/srv/dc")), &conf(&share("db", "/srv/dc")), "unclear"),
            (SSHD, "X11Forwarding yes\n", "X11Forwarding no\n", "x11forwarding=yes\nAllowAgentForwarding no\n", "unclear"),
            ("/home/bob/.ssh/authorized_keys", "ssh-ed25519 AAAA1 a\n", "no-pty ssh-ed25519 AAAA1 a\n", "ssh-ed25519 AAAA2 b\n", "unclear"),
            ("/etc/fstab", "UUID=1 / ext4\nUUID=2 /b ext4\n", "UUID=1 / ext4\nUUID=2 /b ext4 ro\n", "UUID=1 / ext4\nUUID=3 /c ext4\n", "unclear"),
            ("/etc/crontab", "0 1 * * * root /a\n", "0 2 * * * root /a\n", "MAILTO=x\n", "unclear"),
        ] {
            assert_eq!(left(path, Some(before), Some(after), now), "unclear", "{path} {now}");
            assert_eq!(almost(path, Some(before), Some(after), now), then, "{path} {now}");
        }
    }

    /// The panel's drop-ins: every setting is a change of its own in one file.
    #[test]
    fn a_setting_goes_and_its_neighbours_stay() {
        const OWN: &str = "/etc/x.conf.d/60-ctrlpanel.conf";
        let f = |t: &str| format!("{H}{t}");
        // the change that made the file: the others' settings keep their section
        assert_eq!(left(OWN, None, Some(&f("A=1\n")), &f("A=1\nB=2\n")), f("B=2\n"));
        assert_eq!(left(OWN, None, Some(&f("A=1\n")), &f("B=2\nA=1\nC=3\n")), f("B=2\nC=3\n"));
        // the last one out takes the file along
        assert_eq!(left(OWN, Some(&f("A=1\n")), Some(&f("A=1\nB=2\n")), &f("B=2\n")), "gone");
        assert_eq!(left("/etc/x.conf", Some(&f("A=1\n")), Some(&f("A=1\nB=2\n")), &f("B=2\n")), H, "another's stays, with its comments");
        // a file that was there: its old value comes back, in its place
        assert_eq!(left("x.conf", Some(&f("A=0\n")), Some(&f("A=1\n")), &f("A=1\nB=2\n")), f("A=0\nB=2\n"));
        assert_eq!(left("x.conf", Some(&f("A=0\nC=3\n")), Some(&f("A=0\n")), &f("A=0\nB=2\n")), f("A=0\nC=3\nB=2\n"));
        // removed by the change, made again since
        assert_eq!(left("x.conf", Some(&f("A=0\n")), None, &f("B=2\n")), f("A=0\nB=2\n"));
        assert_eq!(left("x.conf", Some("[One]\nA=0\n"), None, "[Two]\nB=2\n"), "[Two]\nB=2\n[One]\nA=0\n");
        // a list written after an empty line for it, and a file whose last line has no end
        assert_eq!(left(OWN, None, Some(&f("DNS=\nDNS=1.1.1.1\n")), &f("DNS=\nDNS=1.1.1.1\nLLMNR=no\n")), f("LLMNR=no\n"));
        assert_eq!(left("x.conf", Some("A 0"), Some("A 1"), "A 1\nB 2"), "A 0\nB 2");
    }

    /// A line of the change that isn't as it was left, or an old one that is back, and nobody can say for
    /// certain what is whose: the backup goes back and the edited file is kept.
    #[test]
    fn what_is_not_as_the_change_left_it_is_unclear() {
        const OWN: &str = "/etc/x.conf.d/60-ctrlpanel.conf";
        let f = |t: &str| format!("{H}{t}");
        let (jail, nginx) = ("[sshd]\nenabled = true\n", "[nginx-http-auth]\nenabled = true\n");
        for (why, path, before, after, now) in [
            ("set to something else", OWN, None, Some(f("A=1\n")), f("A=2\nB=2\n")),
            ("the same, over an old value", OWN, Some(f("A=0\n")), Some(f("A=1\n")), f("A=2\nB=2\n")),
            ("its line is gone, and the old value would come out of nowhere", OWN, Some(f("A=0\n")), Some(f("A=1\n")), f("B=2\n")),
            ("there twice", OWN, None, Some(f("A=1\n")), f("A=1\nB=2\nA=1\n")),
            ("in another order", OWN, None, Some(f("A=1\nB=2\n")), f("B=2\nA=1\nC=3\n")),
            ("in another section", "/etc/fail2ban/jail.local", Some("# x\n".into()), Some(format!("# x\n{jail}")), format!("# x\n{nginx}")),
            ("a share taken out, and made again by hand", "/etc/samba/smb.conf", Some("[global]\n[da]\n\tpath = /srv/da\n\tguest ok = yes\n".into()), Some("[global]\n".into()), "[global]\n[da]\n\tread only = yes\n\tvalid users = bob\n".into()),
            ("removed by the change, set again since", OWN, Some(f("A=0\nC=3\n")), Some(f("A=0\n")), f("A=0\nC=4\n")),
            ("the same in a file made again", OWN, Some(f("A=0\n")), None, f("A=2\n")),
            ("the old value is there again beside another one", OWN, Some(f("A=0\n")), Some(f("A=1\n")), f("A=0\nA=3\nB=2\n")),
            ("only somebody's comment would stay of a file the change made", OWN, None, Some(f("A=1\n")), f("A=1\n# mine\n")),
        ] {
            assert_eq!(left(path, before.as_deref(), after.as_deref(), &now), "unclear", "{why}");
        }
    }

    /// `settings set` A, then B, then A back to its default: rolling back the first had nothing left to do, and took
    /// the file with B along. So with a key that was replaced: its owner was locked out.
    #[test]
    fn what_is_gone_already_needs_no_undoing() {
        const OWN: &str = "/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf";
        const KEYS: &str = "/home/bob/.ssh/authorized_keys";
        const REPO: &str = "/etc/yum.repos.d/x.repo";
        let f = |t: &str| format!("# Managed\n{t}");
        let some = |t: &str| Some(t.to_string());
        let repo = |a: u8, b: u8| format!("[a]\nenabled={a}\n[b]\nenabled={b}\n");
        let theirs = "Match User x\n  X11Forwarding yes\n";
        for (why, path, before, after, now, then) in [
            ("taken back since", OWN, None, f("A 1\n"), f("B no\nC no\n"), f("B no\nC no\n")),
            ("in a file with more", OWN, some(&f("B no\n")), f("B no\nA no\n"), f("B no\nC no\n"), f("B no\nC no\n")),
            ("one of two: the other goes", OWN, None, f("A 1\nB 2\n"), f("A 1\nC 3\n"), f("C 3\n")),
            ("the last one", OWN, None, f("A 1\nB 2\n"), f("A 1\n"), "gone".into()),
            ("nothing but its own comment is left", OWN, None, f("A 1\n"), f(""), "gone".into()),
            ("or somebody's", OWN, None, f("A 1\n"), "# A 1\n".into(), "# A 1\n".into()),
            ("a value set back by hand", OWN, some(&f("A 0\n")), f("A 1\n"), f("A 0\nB no\n"), f("A 0\nB no\n")),
            ("one of two values", OWN, some(&f("A 0\nB 0\n")), f("A 1\nB 1\n"), f("A 0\nB 1\nC 3\n"), f("A 0\nB 0\nC 3\n")),
            ("taken out by the change, and set again since", OWN, some(&f("A 0\nC 3\n")), f("A 0\n"), f("A 0\nC 3\nD 4\n"), f("A 0\nC 3\nD 4\n")),
            ("the same in somebody's block is another setting", OWN, None, f("X11Forwarding no\n"), f(theirs), f(theirs)),
            ("a repository on and off again, and another one on", REPO, some(&repo(0, 0)), repo(1, 0), repo(0, 1), repo(0, 1)),
            ("a key that was replaced", KEYS, None, "ssh-ed25519 AAAA1 a\n".into(), "ssh-ed25519 AAAA2 b\n".into(), "ssh-ed25519 AAAA2 b\n".into()),
            ("a mount", "/etc/fstab", some("UUID=1 / ext4\n"), "UUID=1 / ext4\nUUID=2 /b ext4\n".into(), "UUID=1 / ext4\nUUID=3 /c ext4\n".into(), "UUID=1 / ext4\nUUID=3 /c ext4\n".into()),
            ("an export", "/etc/exports.d/ctrlpanel.exports", None, "/a *(ro)\n".into(), "/b *(ro)\n".into(), "/b *(ro)\n".into()),
            ("a cron job, and nothing in its place", "/etc/crontab", some("0 1 * * * root /a\n"), "0 1 * * * root /a\n0 2 * * * root /b\n0 3 * * * root /c\n".into(), "0 9 * * * root /z\n0 1 * * * root /a\n0 3 * * * root /c\n".into(), "0 9 * * * root /z\n0 1 * * * root /a\n".into()),
            ("two repositories by their comments, and the first off again: both have a line that is the same", "/etc/pacman.conf", some("[core]\nInclude = /m\n#[multi]\n#Include = /m\n#[test]\n#Include = /m\n"), "[core]\nInclude = /m\n[multi]\nInclude = /m\n#[test]\n#Include = /m\n".into(), "[core]\nInclude = /m\n#[multi]\n#Include = /m\n[test]\nInclude = /m\n".into(), "[core]\nInclude = /m\n#[multi]\n#Include = /m\n[test]\nInclude = /m\n".into()),
            ("a repository added and removed again, after another was switched on", "/etc/pacman.conf", some("[core]\nInclude = /m\n#[test]\n#Include = /m\n"), "[core]\nInclude = /m\n#[test]\n#Include = /m\n[multi]\nInclude = /m\n".into(), "[core]\nInclude = /m\n[test]\nInclude = /m\n".into(), "[core]\nInclude = /m\n[test]\nInclude = /m\n".into()),
            ("a line of a block", "x.sh", some("a\n"), "a\nif b\nthen\n c\n d\nfi\n".into(), "a\nif b\nthen\n c\nfi\n".into(), "a\n".into()),
        ] {
            assert_eq!(left(path, before.as_deref(), Some(&after), &now), then, "{why}");
        }
        // a share taken out, and another one added at the end since: the one comes back, and the other stays
        let share = |n: &str| format!("\n# BEGIN {n}\n[{n}]\n\tpath = /srv/{n}\n\tread only = yes\n# END {n}\n");
        let conf = |shares: &str| format!("[global]\n\tworkgroup = A\n{shares}");
        let (one, two, three) = (share("a"), share("b"), share("c"));
        for (one, by) in [(one.as_str(), three.as_str()), ("", three.as_str()), ("", "\n[hand]\n\tpath = /x\n")] {
            let now = conf(&format!("{one}\n{by}"));
            let got = left("/etc/samba/smb.conf", Some(&conf(&format!("{one}{two}"))), Some(&conf(&format!("{one}\n"))), &now);
            assert_eq!(got.replace("\n\n", "\n"), conf(&format!("{one}{two}{by}")).replace("\n\n", "\n"), "{one} {by}");
        }
    }

    /// Settings of one file set, changed and taken back again in any order, and one of those changes rolled back: its
    /// setting has the value from before it, or keeps the one it has, and every other setting stays.
    #[test]
    fn any_change_among_later_ones() {
        let line = |path: &str, k: usize, x: usize| match list(path) {
            Some("authorized_keys") => format!("no-pty,from=\"10.0.0.{x}\" ssh-ed25519 AAAA{k} a{k}"),
            Some(_) => format!("UUID={k} /srv/{k} ext4 nofail,commit={x} 0 0"),
            None => format!("Key{k} {x}"),
        };
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        // (setting, value) in the order they were first set; none: no file
        let text = |path: &str, v: &[(usize, usize)]| (!v.is_empty()).then(|| v.iter().fold("# Managed\n".to_string(), |t, (k, x)| format!("{t}{}\n", line(path, *k, *x))));
        let get = |v: &[(usize, usize)], k: usize| v.iter().find(|x| x.0 == k).map(|x| x.1);
        let (mut kept, mut back, mut unclear, mut likely) = (0, 0, 0, 0);
        for n in 0..4_000 {
            let path = ["/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf", "/home/bob/.ssh/authorized_keys", "/etc/fstab"][n % 3];
            let mut now: Vec<(usize, usize)> = Vec::new();
            let mut changes = Vec::new();
            for _ in 0..1 + below(8) {
                let (was, k, v) = (now.clone(), below(5), below(3));
                now.retain(|x| x.0 != k || v > 0);
                match now.iter_mut().find(|x| x.0 == k) {
                    Some(x) => x.1 = v,
                    None if v > 0 => now.push((k, v)),
                    None => {}
                }
                changes.push((k, was, now.clone()));
            }
            let (k, was, then) = changes.swap_remove(below(changes.len()));
            let Some(file) = text(path, &now).filter(|_| was != then && now != then) else { continue };
            let l = left(path, text(path, &was).as_deref(), text(path, &then).as_deref(), &file);
            let (old, new, is) = (get(&was, k), get(&then, k), get(&now, k));
            let what = format!("{path} {was:?} {then:?} {now:?}: {l}");
            // another value than those two, or none in place of the old one: nobody knows what is meant by now
            if is != old && is != new {
                assert_eq!(l, "unclear", "{what}");
                unclear += 1;
                // with nobody's value in its place the old one comes back, and every other setting stays
                let l = almost(path, text(path, &was).as_deref(), text(path, &then).as_deref(), &file);
                if is.is_none() && new.is_some() && list(path).is_none() {
                    let mut lines: Vec<&str> = l.lines().filter(|l| !l.starts_with('#')).collect();
                    let mut want: Vec<String> = now.iter().copied().chain(old.map(|o| (k, o))).map(|(k, x)| line(path, k, x)).collect();
                    lines.sort();
                    want.sort();
                    assert_eq!(lines, want, "{what} {l}");
                    likely += 1;
                } else if is.is_some() || list(path).is_some() {
                    assert_eq!(l, "unclear", "{what}");
                }
                continue;
            }
            let mut lines: Vec<&str> = l.lines().filter(|l| *l != "gone" && !l.starts_with('#')).collect();
            let mut want: Vec<String> = now.iter().filter(|x| x.0 != k).copied().chain(old.map(|o| (k, o))).map(|(k, x)| line(path, k, x)).collect();
            lines.sort();
            want.sort();
            assert_eq!(lines, want, "{what}");
            if is == old { kept += 1 } else { back += 1 }
        }
        assert!(kept > 100 && back > 100 && unclear > 100 && likely > 3, "{kept} {back} {unclear} {likely}");
    }

    /// The other side of it: it isn't gone, but edited. Called gone, it stayed after "rolled back".
    #[test]
    fn what_was_edited_is_not_gone() {
        const OWN: &str = "/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf";
        const KEYS: &str = "/home/bob/.ssh/authorized_keys";
        const KEY: &str = "ssh-ed25519 AAAA1BC c@x\n";
        for (path, before, after, now) in [
            (OWN, None, "LogLevel VERBOSE\n", "loglevel=DEBUG\nB no\n"),
            (OWN, None, "LogLevel VERBOSE\n", "B no\n LogLevel VERBOSE\n"),
            (OWN, None, "LogLevel VERBOSE\n", "LogLevel VERBOSE\r\nB no\r\n"),
            // the old value of a line that is gone, and one that is there again in somebody's block
            (OWN, Some("A 0\n"), "A 1\n", "B no\n"),
            (OWN, Some("A 0\nB no\n"), "B no\n", "B no\nMatch User x\nA 0\n"),
            // his key by whoever is to be kept out: under a wrong one, in two halves, under a header, with a copy
            (KEYS, None, KEY, "environment=\"X= AAAA2\" ssh-ed25519 AAAA1BC c@x\n"),
            (KEYS, None, KEY, "ssh-ed25519 AAAA1\u{b}BC c@x\nssh-ed25519 AAAA2 b\n"),
            (KEYS, None, KEY, "# x\n[x]\nssh-ed25519 AAAA1BC c@x\n"),
            (KEYS, None, KEY, "ssh-ed25519 AAAA1BC c@x\n[x]\nenvironment=\"X= AAAA2\" ssh-ed25519 AAAA1\u{c}BC c@x\n"),
            // a section with another name
            ("/etc/yum.repos.d/x.repo", None, "[a]\nbaseurl=https://x\nenabled=1\n", "[b]\nbaseurl=https://x\nenabled=1\n"),
            // lines that start with anything after an edit
            ("/etc/crontab", Some("0 1 * * * root /a\n"), "0 2 * * * root /a\n", "MAILTO=x\n"),
            ("/etc/hosts", Some("127.0.0.1 localhost\n"), "127.0.0.1 localhost\n10.0.0.5 web\n", "127.0.0.1 localhost\n10.0.0.6 web\n"),
            ("/etc/fstab", Some("UUID=1 / ext4\n"), "UUID=1 / ext4\nUUID=2 none swap sw 0 0\n", "UUID=1 / ext4\n/dev/sdb2 none swap sw 0 0\n"),
            ("/etc/fstab", Some("UUID=1 / ext4\n"), "UUID=1 / ext4\n//nas/a /mnt/a cifs ro 0 0\n", "UUID=1 / ext4\n//nas/a /mnt/a cifs rw 0 0\n"),
            ("/etc/sudoers.d/60-ctrlpanel", None, "bob ALL=(ALL) ALL\n", "bob,ann ALL=(ALL) ALL\n"),
            ("/etc/profile.d/60-ctrlpanel-tmout.sh", None, "TMOUT=900\n", "readonly TMOUT=60\n"),
            ("nginx.conf", Some("a {\n  b 1;\n}\n"), "a {\n  b 1;\n  c 2;\n}\n", "a {\n  b 1;\n  include c;\n}\n"),
        ] {
            assert_eq!(left(path, before, Some(after), now), "unclear", "{path} {now}");
        }
    }

    /// Two repositories have an `enabled` each, and two jails: a line is its section's, and what stands in
    /// another one is another setting.
    #[test]
    fn a_line_belongs_to_its_section() {
        let repo = |app: &str, extras: &str| format!("[appstream]\nname=App\n{app}\n[extras]\nname=Extras\n{extras}gpgcheck=1\n");
        let (on, off) = ("enabled=1\n", "enabled=0\n");
        assert_eq!(left("/etc/yum.repos.d/a.repo", Some(&repo(on, off)), Some(&repo(on, on)), &repo(off, on)), repo(off, off));
        assert_eq!(left("/etc/yum.repos.d/a.repo", Some(&repo(on, "")), Some(&repo(on, on)), &repo(off, on)), repo(off, ""));
        // the same key set anew under another header is no other value for this one
        assert_eq!(left("/etc/yum.repos.d/a.repo", Some(&repo(on, off)), Some(&repo(on, "")), &repo("enabled=true\n", "")), repo("enabled=true\n", off));
        // one that the change brought, between others that somebody edited and added since
        let three = |a: &str, rest: &str| format!("[a]\n{a}[b]\n{on}{rest}");
        assert_eq!(left("/etc/yum.repos.d/a.repo", Some(&three(on, "")), Some(&three(on, "[c]\nenabled=1\n")), &three(off, "[c]\nenabled=1\n[d]\nenabled=1\n")), three(off, "[d]\nenabled=1\n"));
        // a section the change brought, and somebody's own after it: his keeps its lines, and no empty header stays
        let (conf, multi) = ("[options]\nColor\n", "[multilib]\nInclude = /etc/pacman.d/mirrorlist\n");
        let own = "[custom]\nInclude = /etc/pacman.d/mirrorlist\n";
        assert_eq!(left("/etc/pacman.conf", Some(conf), Some(&format!("{conf}{multi}")), &format!("{conf}{multi}{own}")), format!("{conf}{own}"));
    }

    /// A repository with only a priority, or a unit without its command, is worse than none: dnf stopped at
    /// the one that was left. In a drop-in of the panel's the section stays for whoever added to it.
    #[test]
    fn no_rest_of_a_section_the_change_brought_is_left_behind() {
        let (repo, unit) = ("[hashicorp]\nbaseurl=https://x\nenabled=1\n", "[Unit]\nDescription=x\n[Service]\nExecStart=/a\n[Install]\nWantedBy=multi-user.target\n");
        let nice = unit.replace("ExecStart=/a\n", "ExecStart=/a\nNice=5\n");
        for (path, made, now) in [
            ("/etc/yum.repos.d/hashicorp.repo", repo, format!("{repo}priority=50\n")),
            ("/etc/systemd/system/ctrlpanel-aidecheck.service", unit, nice.clone()),
        ] {
            assert_eq!(left(path, None, Some(made), &now), "unclear", "{path}");
        }
        assert_eq!(left("/etc/systemd/system/a.service.d/ctrlpanel.conf", None, Some(unit), &nice), "[Service]\nNice=5\n");
        let conf = "[options]\nColor\n";
        let multi = format!("{conf}[multilib]\nInclude = /etc/pacman.d/mirrorlist\n");
        assert_eq!(left("/etc/pacman.conf", Some(conf), Some(&multi), &format!("{multi}Usage = Sync\n")), "unclear");
        assert_eq!(left("/etc/pacman.conf", Some(conf), Some(&multi), &multi.replace("Color", "Color\nVerbosePkgLists")), "[options]\nColor\nVerbosePkgLists\n");
    }

    /// The marked block at the top of sshd_config, in a file with sections of its own.
    #[test]
    fn a_block_in_a_shared_file_keeps_what_others_put_into_it() {
        let rest = "Port 22\n\nMatch User bob\n  X11Forwarding no\n";
        let f = |t: &str| format!("# BEGIN x\n{t}# END x\n{rest}");
        let now = f("MaxAuthTries 4\nPasswordAuthentication no\n");
        assert_eq!(left("/etc/ssh/sshd_config", Some(rest), Some(&f("MaxAuthTries 4\n")), &now), f("PasswordAuthentication no\n"));
        // an edit elsewhere in the file stays as well
        let port = f("MaxAuthTries 4\n").replace("Port 22", "Port 2222");
        assert_eq!(left("/etc/ssh/sshd_config", Some(rest), Some(&f("MaxAuthTries 4\n")), &port), rest.replace("Port 22", "Port 2222"));
        // the same keyword, set by somebody further down in the meantime
        assert_eq!(left("/etc/ssh/sshd_config", Some("MaxAuthTries 6\nPort 22\n"), Some("Port 22\n"), "Port 22\nmaxauthtries 3\n"), "unclear");
        // a section that starts next to it takes lines in: not plain
        assert_eq!(left("/etc/ssh/sshd_config", None, Some("X 1\n"), "X 1\nMatch all\nY 2\n"), "unclear");
    }

    /// Lines that stand in a block mean something only there: they are touched only where nobody was near.
    #[test]
    fn blocks_are_put_back_whole_or_not_at_all() {
        let yaml = "network:\n  ethernets:\n    eth0:\n      dhcp4: true\n";
        assert_eq!(left("n.yaml", None, Some(yaml), &format!("{yaml}      mtu: 9000\n")), "unclear");
        let nginx = "events {\n  worker_connections 768;\n}\nhttp {\n  gzip on;\n}\n";
        let more = nginx.replace("768", "1024");
        assert_eq!(left("nginx.conf", Some(nginx), Some(&more), &more.replace("gzip on", "gzip off")), nginx.replace("gzip on", "gzip off"));
        assert_eq!(left("nginx.conf", Some(nginx), Some(&more), &more.replace("1024;", "1024;\n  multi_accept on;")), "unclear");
        let sh = "#!/bin/sh\nif true\nthen\nexport A=1\nfi\n";
        assert_eq!(left("a.sh", None, Some(sh), &sh.replace("A=1\n", "A=1\nexport B=1\n")), "unclear");
        assert_eq!(left("j.json", None, Some("{\n\"a\": 1\n}\n"), "{\n\"a\": 1,\n\"b\": 2\n}\n"), "unclear");
        assert_eq!(left("u.service", None, Some("[Service]\nExecStart=/a \\\n-b\n"), "[Service]\nExecStart=/a \\\n-b\nNice=5\n"), "unclear");
    }

    /// Two keys, two mounts or two blocked modules start with the same word, and are not the same thing.
    #[test]
    fn the_lines_of_a_list_are_each_their_own() {
        const KEYS: &str = "/root/.ssh/authorized_keys";
        assert_eq!(left(KEYS, Some("ssh-ed25519 AAAA1 a\n"), Some(""), "ssh-ed25519 AAAA2 b\n"), "ssh-ed25519 AAAA1 a\nssh-ed25519 AAAA2 b\n");
        assert_eq!(left(KEYS, None, Some("ssh-ed25519 AAAA1 a\n"), "ssh-ed25519 AAAA1 a\nssh-ed25519 AAAA2 b\n"), "ssh-ed25519 AAAA2 b\n");
        assert_eq!(left("/etc/fstab", Some("UUID=1 / ext4\nUUID=2 /b ext4\n"), Some("UUID=1 / ext4\n"), "UUID=1 / ext4\nUUID=3 /c ext4\n"), "UUID=1 / ext4\nUUID=2 /b ext4\nUUID=3 /c ext4\n");
        assert_eq!(left("/etc/fstab", Some("UUID=1 none swap sw 0 0\n"), Some(""), "/swap none swap sw 0 0\n"), "UUID=1 none swap sw 0 0\n/swap none swap sw 0 0\n");
        assert_eq!(left("/etc/hosts", Some(""), Some("10.0.0.5 web\n"), "10.0.0.5 web\nfd00::5 web\n"), "fd00::5 web\n");
        assert_eq!(left("/etc/sudoers.d/60-ctrlpanel", None, Some("Defaults use_pty\n"), "Defaults use_pty\nDefaults logfile=/a\n"), "Defaults logfile=/a\n", "no list, and the first word names nothing");
        assert_eq!(left("/etc/modprobe.d/x.conf", None, Some("install a /bin/false\nblacklist a\n"), "install a /bin/false\nblacklist a\ninstall b /bin/false\nblacklist b\n"), "install b /bin/false\nblacklist b\n");
    }

    /// An entry that was edited since is still the change's: left alone, a key that was to go let its owner in, an
    /// export stayed open, and a mount stood in fstab twice, each after "rolled back".
    #[test]
    fn an_edited_entry_of_a_list_does_not_stay() {
        const KEYS: &str = "/home/bob/.ssh/authorized_keys";
        const EXPORTS: &str = "/etc/exports.d/ctrlpanel.exports";
        let (key, shm, sized) = ("ssh-ed25519 AAAA1 contractor@x\n", "tmpfs /dev/shm tmpfs defaults 0 0\n", "tmpfs /dev/shm tmpfs size=2G,nodev 0 0\n");
        let nfs = |n: usize| format!("/srv/data{}\n", ["", " 10.0.0.0/24(rw)", " 10.0.0.0/24(rw) 10.1.0.0/24(rw)", " 10.0.0.0/24(rw) 10.1.0.0/24(rw) 10.2.0.0/24(rw)"][n]);
        for (path, before, after, now) in [
            (KEYS, None, key.to_string(), format!("from=\"10.0.0.0/8\" {key}")),
            (KEYS, None, key.into(), key.replace("@x", "@y")),
            (KEYS, None, key.into(), format!("{key}{}", key.replace("@x", "@y"))),
            (KEYS, Some(key.to_string()), String::new(), format!("from=\"10.0.0.0/8\" {key}")),
            (EXPORTS, None, nfs(1), nfs(2)),
            (EXPORTS, Some(nfs(1)), nfs(2), nfs(3)),
            ("/etc/fstab", Some(shm.into()), "tmpfs /dev/shm tmpfs nodev 0 0\n".into(), sized.into()),
            ("/etc/fstab", Some(shm.into()), String::new(), sized.into()),
            ("/etc/cron.d/x", None, "0 5 * * * root /a\n".into(), "0 6 * * * root /a\n".into()),
        ] {
            assert_eq!(left(path, before.as_deref(), Some(&after), &now), "unclear", "{path} {now}");
        }
    }

    /// Whatever was edited, by whom and where: with no later edit the file is as it was before, to the byte, and
    /// none of the lines somebody added since is ever missing without a word.
    #[test]
    fn random_edits_lose_nothing() {
        const LINES: [&str; 14] = ["A 1", "A 2", "B=1", "B=", "C 1", "# x", "# y", "", "[S]", "[T]", "  in 1", "if a {", "\u{fc} 1", "D"];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let of = |t: &str| {
            let mut section = "";
            t.split('\n').filter_map(|l| if header(l.as_bytes()) { section = l; None } else { (!frame(l.as_bytes())).then(|| (section.to_string(), l.to_string())) }).collect::<Vec<_>>()
        };
        let count = |t: &str, l: &(String, String)| of(t).iter().filter(|x| *x == l).count();
        let mut taken = 0;
        for round in 0..5_000 {
            let mut edited = |t: &str| {
                let mut v: Vec<&str> = t.split('\n').collect();
                for _ in 0..below(4) {
                    let at = below(v.len() + 1);
                    match below(3) {
                        0 if at < v.len() => v[at] = LINES[below(LINES.len())],
                        1 if at < v.len() && v.len() > 1 => drop(v.remove(at)),
                        _ => v.insert(at, LINES[below(LINES.len())]),
                    }
                }
                v.join("\n")
            };
            let (first, none) = (edited("A 0\nB=0\n[S]\nC 0\n"), round % 5 == 0);
            let before = (!none).then_some(first.as_str());
            let after = edited(&first);
            assert_eq!(left("x.conf", before, Some(&after), &after), before.unwrap_or("gone"), "{before:?} {after:?}");
            // a line nobody else writes
            let now = edited(&after).replacen('\n', "\nmine 1\n", 1);
            let l = left("x.conf", before, Some(&after), &now);
            assert!(l == "unclear" || l.contains("mine 1") == now.contains("mine 1"), "{before:?} {after:?} {now:?}: {l:?}");
            // and nothing else happened: the lines the change added are gone, those it removed are back, and all
            // the others are there, each in its section
            if l != "unclear" {
                let (l, before) = (if l == "gone" { "" } else { l.as_str() }, before.unwrap_or(""));
                for x in [l, before, &after, &now].into_iter().flat_map(of) {
                    let changed = count(before, &x) != count(&after, &x);
                    assert_eq!(count(l, &x), count(if changed { before } else { &now }, &x), "{x:?}: {before:?} {after:?} {now:?}: {l:?}");
                }
                taken += 1;
            }
        }
        assert!(taken > 1000, "only {taken}");
    }

    /// Bytes that aren't UTF-8 stay as they are, and a file too large to compare isn't compared.
    #[test]
    fn any_bytes_and_any_size() {
        assert_eq!(take_back("x", Some(b"A 0\n# J\xf6rg\n"), Some(b"A 1\n# J\xf6rg\n"), b"A 1\n# J\xf6rg\nB \xff\n"), Some(Some(b"A 0\n# J\xf6rg\nB \xff\n".to_vec())));
        let big = "x y\n".repeat(LARGEST / 4 + 1);
        assert_eq!(left("x", None, Some("a 1\n"), &big), "unclear");
        let many: String = (0..MOST + 10).map(|i| format!("k{i} 1\n")).collect();
        assert_eq!(left("x", None, Some(&many), &many.replace(" 1", " 2")), "unclear");
        // a long file with one place that differs is no trouble
        assert_eq!(left("x", Some(&many), Some(&format!("{many}z 1\n")), &format!("a 1\n{many}z 1\n")), format!("a 1\n{many}"));
        // nor are as many lines as may differ, all of them gone or there again
        let (rest, some): (String, String) = ((0..6_000).map(|i| format!("k{i}=1\n")).collect(), (0..MOST - 10).map(|i| format!("0 1 * * {i} root /a\n")).collect());
        let with = format!("{rest}{some}");
        for (path, before, after, now, clear) in [("cron", &rest, &with, format!("{rest}# x\n"), true), ("cron", &rest, &with, format!("{rest}y=1\n"), false), ("x", &with, &rest, format!("{with}y=1\n"), true)] {
            assert!(left(path, Some(before), Some(after), &now) == if clear { &now } else { "unclear" }, "{path} {clear}");
        }
        assert_eq!(left("x", None, None, ""), "gone");
        assert_eq!(left("x", Some(""), Some("a 1\n"), ""), "", "somebody emptied it");
    }
}
