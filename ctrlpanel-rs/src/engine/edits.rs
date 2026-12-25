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
//! the others mean. In anything else (one of its lines edited, doubled or moved, a block in braces, YAML, a
//! script) the caller puts the whole file back and keeps the edited one.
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
fn same(a: &[Line], b: &[Line]) -> Option<Vec<Option<usize>>> {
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
fn hunks(a: &[Line], b: &[Line]) -> Option<Vec<(Range<usize>, Range<usize>)>> {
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
    l.is_empty() || l.starts_with(b"#") || l.starts_with(b";") || l.starts_with(b"//") || header(l)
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
/// one is known again with other options, and the whole line where nothing does for certain.
fn key<'a>(path: &str, l: Line<'a>) -> Line<'a> {
    let words = || l.split(|c| c.is_ascii_whitespace()).filter(|w| !w.is_empty());
    let word = |n| words().nth(n).unwrap_or(l);
    match list(path) {
        None => &l[..l.iter().position(|c| c.is_ascii_whitespace() || *c == b'=').unwrap_or(l.len())],
        // the key itself
        Some("authorized_keys" | "known_hosts") => words().find(|w| w.starts_with(b"AAAA")).unwrap_or(l),
        // where it is mounted; swap has no such place
        Some("fstab") if word(1).starts_with(b"/") => word(1),
        Some("fstab" | "crypttab" | "exports") => word(0),
        // the module, the path
        Some("modprobe.d" | "tmpfiles.d") => word(1),
        Some(_) => l,
    }
}

/// How often each line that sets something stands in each section.
fn settings<'a>(v: &[Line<'a>]) -> HashMap<(Line<'a>, Line<'a>), usize> {
    let (mut section, mut out): (Line, _) = (b"", HashMap::new());
    for l in v {
        if header(l) {
            section = l.trim_ascii();
        } else if !frame(l) {
            *out.entry((section, *l)).or_insert(0) += 1;
        }
    }
    out
}

/// Whether `path` is a file of the panel's own that adds to somebody else's: what is in it means something
/// without the rest of it. A unit or a repository of the panel's doesn't.
fn own_dropin(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(dir, name)| dir.ends_with(".d") && name.contains("ctrlpanel"))
}

/// `now` without the change that made `after` of `before` (None: there was no such file). The outer None:
/// it isn't clear which lines are the change's. The inner None: nothing is left in the file, and it goes.
pub fn take_back(path: &str, before: Option<&[u8]>, after: Option<&[u8]>, now: &[u8]) -> Option<Option<Vec<u8>>> {
    if [before, after, Some(now)].iter().flatten().any(|t| t.len() > LARGEST) {
        return None;
    }
    // (the end of the last line starts an empty one, so that a file without it is told from one with it)
    let lines = |t: Option<&'_ [u8]>| t.map(|t| t.split(|c| *c == b'\n').map(<[u8]>::to_vec).collect::<Vec<_>>()).unwrap_or_default();
    let (b, a, n) = (lines(before), lines(after), lines(Some(now)));
    let [b, a, n] = [&b, &a, &n].map(|v| v.iter().map(Vec::as_slice).collect::<Vec<Line>>());
    let (at, own) = (same(&a, &n)?, hunks(&a, &b)?);

    // what the change did is still so: each line it added is there as often as it left it, and none that it
    // removed is back
    let [old, left, is] = [&b, &a, &n].map(|v| settings(v));
    let count = |of: &HashMap<(Line, Line), usize>, l: &(Line, Line)| of.get(l).copied().unwrap_or(0);
    if old.keys().chain(left.keys()).any(|l| count(&old, l) != count(&left, l) && count(&is, l) != count(&left, l)) {
        return None;
    }
    // nor has somebody set the same anew: there would be two lines for one thing. Or, in a list, one that lets in
    // whom the rollback was to keep out: a key's line copied and changed
    let name = |(section, l): &(Line, Line)| (section.to_vec(), key(path, l).to_ascii_lowercase());
    let theirs: HashSet<_> = is.iter().filter(|(l, c)| **c > count(&left, l)).map(|(l, _)| name(l)).collect();
    let changed = |l: &(Line, Line)| count(&old, l) > count(&left, l) || list(path).is_some() && count(&old, l) < count(&left, l);
    if old.keys().chain(left.keys()).any(|l| changed(l) && plain(l.1) && theirs.contains(&name(l))) {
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
            ("taken out by hand", OWN, None, Some(f("A=1\n")), f("B=2\n")),
            ("one of two taken out", OWN, None, Some(f("A=1\nB=2\n")), f("A=1\nC=3\n")),
            ("its line is gone, and the old value would come out of nowhere", OWN, Some(f("A=0\n")), Some(f("A=1\n")), f("B=2\n")),
            ("there twice", OWN, None, Some(f("A=1\n")), f("A=1\nB=2\nA=1\n")),
            ("in another order", OWN, None, Some(f("A=1\nB=2\n")), f("B=2\nA=1\nC=3\n")),
            ("in another section", "/etc/fail2ban/jail.local", Some("# x\n".into()), Some(format!("# x\n{jail}")), format!("# x\n{nginx}")),
            ("removed by the change, set again since", OWN, Some(f("A=0\nC=3\n")), Some(f("A=0\n")), f("A=0\nC=4\n")),
            ("the same in a file made again", OWN, Some(f("A=0\n")), None, f("A=2\n")),
            ("put back already", OWN, Some(f("A=0\nC=3\n")), Some(f("A=0\n")), f("A=0\nC=3\nD=4\n")),
            ("only somebody's comment would stay of a file the change made", OWN, None, Some(f("A=1\n")), f("A=1\n# mine\n")),
        ] {
            assert_eq!(left(path, before.as_deref(), after.as_deref(), &now), "unclear", "{why}");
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
        let sum = |a: &str, b: &str| {
            let mut v = [of(a), of(b)].concat();
            v.sort();
            v
        };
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
            if l != "unclear" && l != "gone" {
                assert_eq!(sum(&l, &after), sum(&now, before.unwrap_or("")), "{before:?} {after:?} {now:?}: {l:?}");
                taken += 1;
            }
        }
        assert!(taken > 500, "only {taken}");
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
        assert_eq!(left("x", None, None, ""), "gone");
        assert_eq!(left("x", Some(""), Some("a 1\n"), ""), "unclear", "somebody emptied it");
    }
}
