// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Where packages come from: every repository in the package manager's configuration, turning
//! one on or off with the smallest edit to its file, and holding a package at its version.
//!
//! | Format | Files | Off is | Reference |
//! |---|---|---|---|
//! | apt deb822 | /etc/apt/sources.list.d/*.sources | `Enabled: no` in the stanza | sources.list(5), DEB822-STYLE FORMAT |
//! | apt one-line | /etc/apt/sources.list, /etc/apt/sources.list.d/*.list | the line commented out | sources.list(5), ONE-LINE-STYLE FORMAT |
//! | dnf, yum | /etc/yum.repos.d/*.repo | `enabled=0` in the section | dnf.conf(5), [repository] OPTIONS |
//! | pacman | /etc/pacman.conf | (shown only) | pacman.conf(5) |
//!
//! Holds: `apt-mark hold/unhold` (apt-mark(8)), `dnf versionlock add/delete` (the versionlock
//! plugin, dnf-plugins-core), IgnorePkg in pacman.conf's [options] (pacman.conf(5); repeated
//! IgnorePkg lines add up, as `pacman-conf IgnorePkg` shows).

use crate::distro::Family;
use crate::engine::{Plan, Step};

/// One repository.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Repo {
    /// The file it is in.
    pub file: String,
    /// Which one in the file: the stanza (deb822), the line (one-line), or the section id.
    pub at: String,
    /// The URL (or mirror list).
    pub uri: String,
    /// Suites (apt), or the repository's name (dnf).
    pub suites: String,
    /// Components (apt).
    pub components: String,
    /// Turned on.
    pub enabled: bool,
    /// The signing key it is checked with: Signed-By= / signed-by / gpgkey, or "any trusted key".
    pub key: String,
    /// deb, deb-src, rpm, pacman.
    pub kind: String,
}

/// The deb822 stanzas of a .sources file: (index, the stanza's lines as key, value).
fn stanzas(text: &str) -> Vec<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut cur: Vec<(String, String)> = Vec::new();
    for l in text.lines() {
        if l.trim().is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if l.starts_with('#') {
            continue;
        }
        if l.starts_with(' ') || l.starts_with('\t') {
            // a continuation line (Signed-By may hold a whole key)
            if let Some(last) = cur.last_mut() {
                last.1.push('\n');
                last.1.push_str(l.trim());
            }
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            cur.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The repositories of a deb822 .sources file.
pub fn parse_deb822(file: &str, text: &str) -> Vec<Repo> {
    stanzas(text)
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            let get = |k: &str| s.iter().find(|(x, _)| x.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone()).unwrap_or_default();
            let key = get("Signed-By");
            Repo {
                file: file.into(),
                at: i.to_string(),
                uri: get("URIs"),
                suites: get("Suites"),
                components: get("Components"),
                enabled: !matches!(get("Enabled").to_ascii_lowercase().as_str(), "no" | "false" | "0"),
                key: if key.is_empty() { "any trusted key".into() } else if key.contains("BEGIN PGP") { "a key in the file".into() } else { key },
                kind: get("Types"),
            }
        })
        .collect()
}

/// The repositories of a one-line .list file (commented-out entries count, as off).
pub fn parse_list(file: &str, text: &str) -> Vec<Repo> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let off = raw.trim_start().starts_with('#');
        let l = raw.trim_start().trim_start_matches('#').trim();
        let Some(kind) = ["deb-src ", "deb "].iter().find(|k| l.starts_with(*k)) else { continue };
        let mut rest = l[kind.len()..].trim();
        let mut key = "any trusted key".to_string();
        if rest.starts_with('[') {
            // options that never close: a comment that only looks like an entry, or a line apt
            // refuses
            let Some(end) = rest.find(']') else { continue };
            for o in rest[1..end].split_whitespace() {
                if let Some(v) = o.strip_prefix("signed-by=") {
                    key = v.to_string();
                }
            }
            rest = rest[end + 1..].trim();
        }
        let w: Vec<&str> = rest.split_whitespace().collect();
        if w.len() < 2 {
            continue;
        }
        out.push(Repo { file: file.into(), at: n.to_string(), uri: w[0].into(), suites: w[1].into(), components: w[2..].join(" "), enabled: !off, key, kind: kind.trim().into() });
    }
    out
}

/// The repositories of a dnf .repo file.
pub fn parse_repo(file: &str, text: &str) -> Vec<Repo> {
    let mut out: Vec<Repo> = Vec::new();
    for l in text.lines().map(str::trim) {
        if let Some(id) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            out.push(Repo { file: file.into(), at: id.into(), suites: id.into(), enabled: true, key: "none (gpgcheck off?)".into(), kind: "rpm".into(), ..Default::default() });
            continue;
        }
        let Some(r) = out.last_mut() else { continue };
        let Some((k, v)) = l.split_once('=') else { continue };
        match k.trim() {
            "baseurl" | "metalink" | "mirrorlist" if r.uri.is_empty() => r.uri = v.trim().to_string(),
            "name" => r.suites = format!("{} ({})", r.at, v.trim()),
            "enabled" => r.enabled = v.trim() != "0",
            "gpgkey" => r.key = v.trim().to_string(),
            _ => {}
        }
    }
    out
}

/// The repositories of pacman.conf (sections other than [options]).
pub fn parse_pacman(text: &str) -> Vec<Repo> {
    let mut out: Vec<Repo> = Vec::new();
    for raw in text.lines() {
        let l = raw.trim();
        if let Some(id) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')).filter(|x| *x != "options") {
            out.push(Repo { file: "/etc/pacman.conf".into(), at: id.into(), suites: id.into(), enabled: true, key: "pacman keyring (SigLevel)".into(), kind: "pacman".into(), ..Default::default() });
        } else if let Some(r) = out.last_mut()
            && let Some((k, v)) = l.split_once('=')
            && r.uri.is_empty()
            && matches!(k.trim(), "Server" | "Include")
        {
            r.uri = v.trim().to_string();
        }
    }
    out
}

/// Every repository the package manager reads.
pub fn all(fam: Family) -> Vec<Repo> {
    let mut out = Vec::new();
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let dir = |d: &str, ext: &str| -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path().to_string_lossy().into_owned()).filter(|p| p.ends_with(ext)).collect();
        v.sort();
        v
    };
    match fam {
        Family::Debian => {
            out.extend(parse_list("/etc/apt/sources.list", &read("/etc/apt/sources.list")));
            for f in dir("/etc/apt/sources.list.d", ".list") {
                out.extend(parse_list(&f, &read(&f)));
            }
            for f in dir("/etc/apt/sources.list.d", ".sources") {
                out.extend(parse_deb822(&f, &read(&f)));
            }
        }
        Family::Rhel => {
            for f in dir("/etc/yum.repos.d", ".repo") {
                out.extend(parse_repo(&f, &read(&f)));
            }
        }
        Family::Arch => out.extend(parse_pacman(&read("/etc/pacman.conf"))),
        Family::Other => {}
    }
    out
}

/// `text` with repository `r` turned on or off, by the smallest edit its format allows.
pub fn toggled(text: &str, r: &Repo, on: bool) -> Result<String, String> {
    let idx: usize = r.at.parse().unwrap_or(usize::MAX);
    let mut out = String::new();
    if r.file.ends_with(".sources") {
        // walk the stanzas; in the one wanted, set or drop "Enabled: no"
        let mut stanza = 0usize;
        let mut in_stanza = false;
        let mut done = false;
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let blank = l.trim().is_empty();
            if blank && in_stanza {
                if stanza == idx && !done && !on {
                    out.push_str("Enabled: no\n");
                    done = true;
                }
                in_stanza = false;
                stanza += 1;
            } else if !blank && !l.starts_with('#') {
                in_stanza = true;
            }
            if stanza == idx && in_stanza && l.to_ascii_lowercase().starts_with("enabled:") {
                done = true;
                if !on {
                    out.push_str("Enabled: no\n");
                }
                continue;
            }
            out.push_str(l);
            out.push('\n');
            // the last stanza ends with the file
            if i == lines.len() - 1 && in_stanza && stanza == idx && !done && !on {
                out.push_str("Enabled: no\n");
                done = true;
            }
        }
        if !done && !on {
            return Err("couldn't find that repository in its file".into());
        }
        return Ok(out);
    }
    if r.file.ends_with(".repo") {
        let mut sec = String::new();
        let mut done = false;
        for l in text.lines() {
            let t = l.trim();
            if let Some(id) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
                if sec == r.at && !done {
                    out.push_str(&format!("enabled={}\n", u8::from(on)));
                    done = true;
                }
                sec = id.to_string();
            }
            // the key itself: enabled_metadata=1 (Fedora's third-party files) is another setting
            if sec == r.at && t.split_once('=').is_some_and(|(k, _)| k.trim() == "enabled") {
                out.push_str(&format!("enabled={}\n", u8::from(on)));
                done = true;
                continue;
            }
            out.push_str(l);
            out.push('\n');
        }
        if sec == r.at && !done {
            out.push_str(&format!("enabled={}\n", u8::from(on)));
        }
        return Ok(out);
    }
    if r.file.ends_with(".list") {
        for (n, l) in text.lines().enumerate() {
            if n == idx {
                let bare = l.trim_start().trim_start_matches('#').trim_start();
                out.push_str(&if on { bare.to_string() } else { format!("# {bare}") });
            } else {
                out.push_str(l);
            }
            out.push('\n');
        }
        return Ok(out);
    }
    Err(format!("{} can't be turned on or off here: edit it (e)", r.file))
}

/// The plan that turns `r` on or off.
pub fn toggle_plan(r: &Repo, on: bool) -> Result<Plan, String> {
    let text = std::fs::read_to_string(&r.file).map_err(|e| format!("{}: {e}", r.file))?;
    let new = toggled(&text, r, on)?;
    let mut p = Plan::new(format!("Turn {} {} ({})", if on { "on" } else { "off" }, r.uri, r.suites), "packages").step(Step::Write { path: r.file.clone(), content: new, mode: 0o644 });
    p.notes.push("the package lists change at the next refresh (r in Packages)".into());
    if !on && (r.suites.contains("security") || r.uri.contains("security")) {
        p.notes.push("this is a security repository: with it off, security updates stop".into());
    }
    Ok(p)
}

/// pacman.conf with `pkg` added to IgnorePkg in [options] (hold), or taken out of every
/// IgnorePkg line (release; a line left empty goes). A new line goes under pacman's commented
/// `#IgnorePkg` template in the first [options], else right after that header.
pub fn pacman_ignore(text: &str, pkg: &str, hold: bool) -> Result<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let header = |l: &str| l.trim().strip_prefix('[').and_then(|x| x.strip_suffix(']')).map(str::to_string);
    // the section each line is in
    let mut sec = String::new();
    let secs: Vec<String> = lines
        .iter()
        .map(|l| {
            if let Some(h) = header(l) {
                sec = h;
            }
            sec.clone()
        })
        .collect();
    let ignore = |l: &str| l.split_once('=').filter(|(k, _)| k.trim() == "IgnorePkg" && !l.trim_start().starts_with('#')).map(|(_, v)| v.split_whitespace().map(str::to_string).collect::<Vec<_>>());
    let held = lines.iter().zip(&secs).any(|(l, s)| s == "options" && ignore(l).is_some_and(|v| v.iter().any(|x| x == pkg)));
    if hold == held {
        return Err(format!("{pkg} is {} held", if hold { "already" } else { "not" }));
    }
    let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    if hold {
        if let Some(i) = (0..lines.len()).find(|&i| secs[i] == "options" && ignore(lines[i]).is_some()) {
            out[i] = format!("{} {pkg}", lines[i].trim_end());
        } else {
            let first = (0..lines.len()).find(|&i| header(lines[i]).as_deref() == Some("options")).ok_or("pacman.conf has no [options] section")?;
            let end = (first + 1..lines.len()).find(|&i| header(lines[i]).is_some()).unwrap_or(lines.len());
            let at = (first + 1..end).find(|&i| lines[i].trim_start().trim_start_matches('#').trim_start().starts_with("IgnorePkg")).map_or(first + 1, |i| i + 1);
            out.insert(at, format!("IgnorePkg   = {pkg}"));
        }
    } else {
        let mut keep = Vec::with_capacity(out.len());
        for (i, l) in out.into_iter().enumerate() {
            match ignore(lines[i]).filter(|_| secs[i] == "options") {
                Some(v) if v.iter().any(|x| x == pkg) => {
                    let rest: Vec<&String> = v.iter().filter(|x| *x != pkg).collect();
                    if !rest.is_empty() {
                        let key = lines[i].split_once('=').map_or("IgnorePkg ", |(k, _)| k);
                        keep.push(format!("{key}= {}", rest.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ")));
                    }
                }
                _ => keep.push(l),
            }
        }
        out = keep;
    }
    Ok(out.join("\n") + if text.ends_with('\n') { "\n" } else { "" })
}

/// Packages held at their version now.
pub fn holds(fam: Family) -> Vec<String> {
    holds_read(fam).unwrap_or_default()
}

/// [`holds`], or None where the list can't be had (no versionlock plugin, say).
fn holds_read(fam: Family) -> Option<Vec<String>> {
    let o = match fam {
        Family::Debian => crate::util::run(&["apt-mark", "showhold"]),
        Family::Rhel => crate::util::run(&["dnf", "-q", "versionlock", "list"]),
        Family::Arch => crate::util::run(&["pacman-conf", "IgnorePkg"]),
        _ => return None,
    };
    o.ok().then(|| parse_holds(fam, &o.out))
}

/// The held package names: one per line from apt-mark; dnf 4's versionlock prints
/// name-epoch:version-release.*, dnf5's a block per package with `Package name: NAME`.
pub fn parse_holds(fam: Family, out: &str) -> Vec<String> {
    let lines = out.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    match fam {
        Family::Rhel => lines
            .filter_map(|l| {
                if let Some(n) = l.strip_prefix("Package name:") {
                    return Some(n.trim().to_string());
                }
                if l.contains(" = ") || l.ends_with(':') {
                    return None;
                }
                // name-epoch:version-release.arch: the name is what is left before the last two hyphens
                let parts: Vec<&str> = l.rsplitn(3, '-').collect();
                (parts.len() == 3).then(|| parts[2].to_string())
            })
            .collect(),
        _ => lines.map(str::to_string).collect(),
    }
}

/// The plan that holds `pkg` at its version, or lets it be updated again. Refused where it is so
/// already: nothing would change, but the rollback would do the opposite.
pub fn hold_plan(fam: Family, pkg: &str, hold: bool) -> Result<Plan, String> {
    if hold && crate::sys::manage::valid_package(pkg) {
        crate::sys::manage::not_installed(&crate::security::Ctx::system(fam), pkg)?;
    }
    if fam == Family::Rhel && !crate::util::run(&["dnf", "versionlock", "--help"]).ok() {
        return Err("holding a package needs dnf's versionlock plugin: dnf install 'dnf-command(versionlock)' (or Packages › Recommended)".into());
    }
    hold_plan_of(fam, pkg, hold, holds_read(fam).as_deref())
}

/// [`hold_plan`] where these packages are held now (None: not known).
fn hold_plan_of(fam: Family, pkg: &str, hold: bool, held: Option<&[String]>) -> Result<Plan, String> {
    if !crate::sys::manage::valid_package(pkg) {
        return Err(format!("{pkg:?} isn't a package name"));
    }
    if let Some(held) = held.filter(|_| fam != Family::Arch) {
        let is = |p: &str| held.iter().any(|h| h == p);
        if hold && is(pkg) {
            return Err(format!("{pkg} is held already"));
        }
        // apt-mark lists libc6:amd64 as libc6 where that is the machine's own architecture
        if !hold && !is(pkg) && !is(pkg.split(':').next().unwrap_or(pkg)) {
            return Err(format!("{pkg} isn't held"));
        }
    }
    let (a, b): (Vec<&str>, Vec<&str>) = match (fam, hold) {
        (Family::Debian, true) => (vec!["apt-mark", "hold", pkg], vec!["apt-mark", "unhold", pkg]),
        (Family::Debian, false) => (vec!["apt-mark", "unhold", pkg], vec!["apt-mark", "hold", pkg]),
        (Family::Rhel, true) => (vec!["dnf", "-y", "versionlock", "add", pkg], vec!["dnf", "-y", "versionlock", "delete", pkg]),
        (Family::Rhel, false) => (vec!["dnf", "-y", "versionlock", "delete", pkg], vec!["dnf", "-y", "versionlock", "add", pkg]),
        (Family::Arch, _) => {
            let text = std::fs::read_to_string("/etc/pacman.conf").map_err(|e| format!("/etc/pacman.conf: {e}"))?;
            let new = pacman_ignore(&text, pkg, hold)?;
            let mode = std::fs::metadata("/etc/pacman.conf").map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o7777).unwrap_or(0o644);
            let mut p = Plan::new(format!("{} {pkg}", if hold { "Hold" } else { "Release the hold on" }), "packages").step(Step::Write { path: "/etc/pacman.conf".into(), content: new, mode });
            if hold {
                p.notes.push(format!("pacman -Syu skips {pkg} (with a warning) until the hold is released, security fixes included; Arch doesn't support partial upgrades, so holding a library others need can break them"));
            }
            return Ok(p);
        }
        _ => return Err("holding packages isn't supported here".into()),
    };
    let mut p = Plan::new(format!("{} {pkg}", if hold { "Hold" } else { "Release the hold on" }), "packages").step(Step::run_undo(&a, &b));
    if held.is_none() {
        p.notes.push(format!("which packages are held can't be read here, so whether {pkg} is already {} isn't known", if hold { "one of them" } else { "free" }));
    }
    if hold {
        p.notes.push(format!("{pkg} stays at its version through upgrades, security fixes included, until the hold is released"));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCES: &str = "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble noble-updates\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: noble-security\nComponents: main\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n";

    /// Held packages as dnf 4's and dnf5's versionlock print them, by name.
    #[test]
    fn versionlock_lists() {
        assert_eq!(parse_holds(Family::Rhel, "bash-0:5.1.8-9.el9.*\npython3-libs-0:3.9.18-1.el9.*\n"), ["bash", "python3-libs"]);
        let dnf5 = "# Added by 'versionlock add' command on 2026-12-09 04:20:45\nPackage name: bash\nevr = 5.2.32-1.fc41\n\n# Added by 'versionlock add' command on 2026-12-09 04:21:00\nPackage name: python3-libs\nevr = 3.13.0-1.fc41\n";
        assert_eq!(parse_holds(Family::Rhel, dnf5), ["bash", "python3-libs"]);
        assert_eq!(parse_holds(Family::Debian, "vim\nopenssl\n"), ["vim", "openssl"]);
    }

    /// Holding what is held already changed nothing, but its rollback released the hold; and a release of
    /// what wasn't held ended in a hold, with no more security updates.
    #[test]
    fn a_hold_that_is_there_already() {
        assert!(hold_plan_of(Family::Debian, "openssl:amd64", false, Some(&["openssl".to_string()])).is_ok());
        let list = ["openssl".to_string()];
        let held = Some(&list[..]);
        for fam in [Family::Debian, Family::Rhel] {
            assert!(hold_plan_of(fam, "openssl", true, held).unwrap_err().contains("held already"));
            assert!(hold_plan_of(fam, "bash", false, held).unwrap_err().contains("isn't held"));
            assert!(hold_plan_of(fam, "bash", true, held).is_ok() && hold_plan_of(fam, "openssl", false, held).is_ok());
            // the list couldn't be read: nothing is refused on a guess
            let p = hold_plan_of(fam, "bash", false, None).unwrap();
            assert!(p.notes.iter().any(|n| n.contains("can't be read here")), "{:?}", p.notes);
            assert!(!hold_plan_of(fam, "bash", true, held).unwrap().notes.iter().any(|n| n.contains("can't be read")));
        }
    }

    /// Each format read, on and off.
    #[test]
    fn parses() {
        let r = parse_deb822("/x.sources", SOURCES);
        assert_eq!(r.len(), 2);
        assert_eq!((r[1].uri.as_str(), r[1].suites.as_str(), r[1].enabled), ("http://security.ubuntu.com/ubuntu/", "noble-security", true));
        let l = parse_list("/d.list", "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu   noble stable\n# deb http://old.example/ focal main\n# just a comment\n");
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].key.as_str(), l[0].suites.as_str(), l[0].components.as_str(), l[0].enabled), ("/etc/apt/keyrings/docker.asc", "noble", "stable", true));
        assert!(!l[1].enabled);
        // options that never close, some cut inside a character: no entry, and no panic
        for l in ["deb [", "# deb [", "deb-src [arch=amd64 signed-by=…", "# deb [arch=é"] {
            assert!(parse_list("/d.list", &format!("{l}\ndeb http://a/ noble main\n")).iter().map(|r| r.at.as_str()).eq(["1"]), "{l}");
        }
        let d = parse_repo("/e.repo", "[epel]\nname=Extra Packages\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-9\nenabled=0\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-9\n");
        assert_eq!((d[0].at.as_str(), d[0].enabled, d[0].key.as_str()), ("epel", false, "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-9"));
        let p = parse_pacman("[options]\nSigLevel = Required\n[core]\nInclude = /etc/pacman.d/mirrorlist\n");
        assert_eq!((p.len(), p[0].uri.as_str()), (1, "/etc/pacman.d/mirrorlist"));
    }

    /// Turning one off and on again gives back the file; the other entries are untouched.
    #[test]
    fn toggles() {
        let r = parse_deb822("/x.sources", SOURCES);
        let off = toggled(SOURCES, &r[1], false).unwrap();
        assert!(parse_deb822("/x.sources", &off)[0].enabled && !parse_deb822("/x.sources", &off)[1].enabled);
        let first_off = toggled(SOURCES, &r[0], false).unwrap();
        assert!(!parse_deb822("/x.sources", &first_off)[0].enabled && parse_deb822("/x.sources", &first_off)[1].enabled);
        let back = toggled(&off, &parse_deb822("/x.sources", &off)[1], true).unwrap();
        assert_eq!(back, SOURCES);
        let list = "deb http://a/ noble main\ndeb http://b/ noble main\n";
        let l = parse_list("/d.list", list);
        let off = toggled(list, &l[1], false).unwrap();
        assert_eq!(off, "deb http://a/ noble main\n# deb http://b/ noble main\n");
        assert_eq!(toggled(&off, &parse_list("/d.list", &off)[1], true).unwrap(), list);
        let repo = "[a]\nname=A\nenabled=1\n[b]\nname=B\n";
        let rr = parse_repo("/r.repo", repo);
        assert_eq!(toggled(repo, &rr[0], false).unwrap(), "[a]\nname=A\nenabled=0\n[b]\nname=B\n");
        assert_eq!(toggled(repo, &rr[1], false).unwrap(), "[a]\nname=A\nenabled=1\n[b]\nname=B\nenabled=0\n");
        // enabled_metadata (Fedora's third-party files) is another setting, and stays
        let repo = "[steam]\nenabled = 0\nenabled_metadata=1\n";
        assert_eq!(toggled(repo, &parse_repo("/r.repo", repo)[0], true).unwrap(), "[steam]\nenabled=1\nenabled_metadata=1\n");
    }

    /// IgnorePkg: a hold goes under pacman's commented template, a second one onto that line,
    /// and releasing both gives back the file byte for byte; a second [options] (as Arch's
    /// container image appends) is left alone.
    #[test]
    fn pacman_holds() {
        let conf = "[options]\nHoldPkg     = pacman glibc\n# Pacman won't upgrade packages listed in IgnorePkg and members of IgnoreGroup\n#IgnorePkg   =\n#IgnoreGroup =\n\n[core]\nInclude = /etc/pacman.d/mirrorlist\n\n[options]\nNoExtract = usr/share/man/*\n";
        let one = pacman_ignore(conf, "tree", true).unwrap();
        assert!(one.contains("#IgnorePkg   =\nIgnorePkg   = tree\n#IgnoreGroup"), "{one}");
        let two = pacman_ignore(&one, "curl", true).unwrap();
        assert!(two.contains("\nIgnorePkg   = tree curl\n"), "{two}");
        assert!(pacman_ignore(&two, "tree", true).unwrap_err().contains("already held"));
        let back = pacman_ignore(&pacman_ignore(&two, "tree", false).unwrap(), "curl", false).unwrap();
        assert_eq!(back, conf);
        assert!(pacman_ignore(conf, "tree", false).unwrap_err().contains("not held"));
        // a commented IgnorePkg line naming it isn't a hold
        assert!(pacman_ignore("[options]\n#IgnorePkg = tree\n", "tree", true).is_ok());
        assert!(pacman_ignore("[core]\nInclude = x\n", "tree", true).is_err(), "no [options]");
    }

}
