// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Taking one change to a file back where somebody has edited the file since: the change's own line edits
//! are reversed in what the file holds now, and every later edit stays. Several settings share one file
//! (the panel's drop-in for sshd, systemd's), each of them a change of its own.
//!
//! It is done only where it is clear which lines are whose. The lines this change wrote are still there and
//! nobody wrote between or next to them; or somebody did, and all of them are plain settings, each on a line
//! of its own, so that one can go without changing what the others mean. In anything else (a block in
//! braces, YAML, a script) the caller puts the whole file back and keeps the edited one.
//!
//! Bytes, not text: a file with a Latin-1 comment is taken back like any other.

use std::collections::HashSet;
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

/// What a line sets: its first word, up to a blank or an =; a list's line is its own.
fn key<'a>(path: &str, l: Line<'a>) -> Line<'a> {
    let end = if LISTS.iter().any(|f| path.contains(f)) { None } else { l.iter().position(|c| c.is_ascii_whitespace() || *c == b'=') };
    &l[..end.unwrap_or(l.len())]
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
    let at = same(&a, &n)?;
    let mut theirs = vec![true; n.len()];
    at.iter().flatten().for_each(|i| theirs[*i] = false);
    let theirs: Vec<Line> = n.iter().zip(theirs).filter(|(l, theirs)| *theirs && !frame(l)).map(|(l, _)| *l).collect();
    let setting = |l: Line| !frame(l) && plain(l);
    let set_since = |l: Line| setting(l) && theirs.iter().any(|t| *t != l && key(path, t).eq_ignore_ascii_case(key(path, l)));

    let (mut out, mut done): (Vec<Line>, usize) = (Vec::new(), 0);
    for (was, back) in hunks(&a, &b)? {
        // its place now: between the nearest lines around it that are still there
        let lo = at[..was.start].iter().rev().find_map(|i| *i).map_or(0, |i| i + 1);
        let hi = at[was.end..].iter().find_map(|i| *i).unwrap_or(n.len());
        // (two of the change's own, with nothing left between them)
        if lo < done {
            return None;
        }
        let (mine, here) = (&a[was.clone()], &n[lo..hi]);
        // (what somebody has put back already isn't put there twice)
        let back: Vec<Line> = b[back].iter().filter(|l| !(setting(l) && theirs.contains(l))).copied().collect();
        // somebody has set the same anew: two lines for one thing
        if back.iter().any(|l| set_since(l)) {
            return None;
        }
        out.extend(&n[done..lo]);
        done = hi;
        if here == mine {
            out.extend(back);
            continue;
        }
        if !mine.iter().chain(&back).chain(here).all(|l| plain(l)) {
            return None;
        }
        // theirs stand before or after this change's lines, and not in a section it brought: those are replaced
        let whole = before.is_some() && !mine.is_empty() && !mine.iter().chain(&back).any(|l| header(l));
        if whole && let Some(i) = at[was.start].filter(|i| i + mine.len() <= hi && n[*i..].starts_with(mine)) {
            out.extend(n[lo..i].iter().chain(&back).chain(&n[i + mine.len()..hi]));
            continue;
        }
        // among them: its settings go, and what is around them stays for the others
        let mut own = Vec::new();
        for i in was {
            match at[i] {
                Some(i) if !frame(n[i]) => own.push(i),
                // changed since; one that is simply gone needs no taking back
                None if !frame(a[i]) && (set_since(a[i]) || back.iter().any(|l| key(path, l).eq_ignore_ascii_case(key(path, a[i])))) => return None,
                _ => {}
            }
        }
        let mut part: Vec<Line> = Vec::new();
        let mut place = None;
        for (i, l) in here.iter().enumerate() {
            if own.contains(&(lo + i)) {
                place.get_or_insert(part.len());
            } else {
                part.push(l);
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
    // a file the change made, or another of the panel's own, goes with its last setting
    let its: HashSet<Line> = a.iter().copied().collect();
    if (before.is_none() || path.contains("ctrlpanel")) && out.iter().all(|l| frame(l) && (l.trim_ascii().is_empty() || its.contains(l))) {
        return Some(None);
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
        let f = |t: &str| format!("{H}{t}");
        // the change that made the file: the others' settings keep their section
        assert_eq!(left("x.conf", None, Some(&f("A=1\n")), &f("A=1\nB=2\n")), f("B=2\n"));
        assert_eq!(left("x.conf", None, Some(&f("A=1\n")), &f("B=2\nA=1\nC=3\n")), f("B=2\nC=3\n"));
        // taken back since: nothing of it is left to take back, or the file goes
        assert_eq!(left("x.conf", None, Some(&f("A=1\n")), &f("B=2\n")), f("B=2\n"));
        assert_eq!(left("x.conf", None, Some(&f("A=1\nB=2\n")), &f("A=1\n")), "gone");
        assert_eq!(left("x.conf", None, Some(&f("A=1\n")), &f("A=1\n# mine\n")), f("# mine\n"));
        // set to something else since: whose value counts isn't guessed
        assert_eq!(left("x.conf", None, Some(&f("A=1\n")), &f("A=2\nB=2\n")), "unclear");
        // a file that was there: its old value comes back, in its place
        assert_eq!(left("x.conf", Some(&f("A=0\n")), Some(&f("A=1\n")), &f("A=1\nB=2\n")), f("A=0\nB=2\n"));
        assert_eq!(left("x.conf", Some(&f("A=0\nC=3\n")), Some(&f("A=0\n")), &f("A=0\nB=2\n")), f("A=0\nC=3\nB=2\n"));
        assert_eq!(left("x.conf", Some(&f("A=0\nC=3\n")), Some(&f("A=0\n")), &f("A=0\nC=4\n")), "unclear", "set again since");
        assert_eq!(left("x.conf", Some(&f("A=0\n")), Some(&f("A=1\n")), &f("B=2\n")), "unclear", "its line is gone, and the old value would come out of nowhere");
        // removed by the change, made again since
        assert_eq!(left("x.conf", Some(&f("A=0\n")), None, &f("B=2\n")), f("A=0\nB=2\n"));
        assert_eq!(left("x.conf", Some(&f("A=0\n")), None, &f("A=2\n")), "unclear");
        assert_eq!(left("x.conf", Some("[One]\nA=0\n"), None, "[Two]\nB=2\n"), "[Two]\nB=2\n[One]\nA=0\n");
        // a list written after an empty line for it, and a file whose last line has no end
        assert_eq!(left("x.conf", None, Some(&f("DNS=\nDNS=1.1.1.1\n")), &f("DNS=\nDNS=1.1.1.1\nLLMNR=no\n")), f("LLMNR=no\n"));
        assert_eq!(left("x.conf", Some("A 0"), Some("A 1"), "A 1\nB 2"), "A 0\nB 2");
        // the last one out of a file of the panel's own takes it along, and leaves another's with its comments
        for (path, end) in [("/etc/x.d/60-ctrlpanel.conf", "gone"), ("/etc/x.conf", H)] {
            assert_eq!(left(path, Some(&f("A=1\n")), Some(&f("A=1\nB=2\n")), &f("B=2\n")), end);
        }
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
        assert_eq!(left("/root/.ssh/authorized_keys", Some("ssh-ed25519 AAAA a\n"), Some(""), "ssh-ed25519 BBBB b\n"), "ssh-ed25519 AAAA a\nssh-ed25519 BBBB b\n");
        assert_eq!(left("/etc/fstab", Some("UUID=1 / ext4\nUUID=2 /b ext4\n"), Some("UUID=1 / ext4\n"), "UUID=1 / ext4\nUUID=3 /c ext4\n"), "UUID=1 / ext4\nUUID=2 /b ext4\nUUID=3 /c ext4\n");
        // one of them is there again already
        assert_eq!(left("/root/.ssh/authorized_keys", Some("k A a\nk B b\n"), None, "k A a\nk C c\n"), "k B b\nk A a\nk C c\n");
        assert_eq!(left("/etc/modprobe.d/x.conf", None, Some("install a /bin/false\nblacklist a\n"), "install a /bin/false\nblacklist a\ninstall b /bin/false\nblacklist b\n"), "install b /bin/false\nblacklist b\n");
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
        for round in 0..20_000 {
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
        }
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
        assert_eq!(left("x", Some(""), Some("a 1\n"), ""), "", "somebody emptied it");
    }
}
