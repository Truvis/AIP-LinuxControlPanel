// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What each third-party repository in the catalog writes, per release: the vendor's signing
//! key (where it is downloaded from, the file it goes to) and the vendor's own repository
//! definition, from its install instructions (cited at its catalog entry). A function returns
//! None for a release the vendor doesn't build for, which the catalog shows as not available.
//! Keys go in files of their own (/etc/apt/keyrings, /etc/pki/rpm-gpg), named by Signed-By or
//! gpgkey=, never into apt's or rpm's global trust, so a key vouches for its repository only.

use crate::distro::Family;
use crate::sys::repocat::{Env, Setup};

/// The Debian releases vendors build for (12, 13).
const DEBIAN: &[&str] = &["bookworm", "trixie"];

/// Ubuntu's version for a codename (vendors name their directories by version).
pub fn ubuntu_version(codename: &str) -> Option<&'static str> {
    Some(match codename {
        "jammy" => "22.04",
        "noble" => "24.04",
        "questing" => "25.10",
        "resolute" => "26.04",
        "stonking" => "26.10",
        _ => return None,
    })
}

/// Whether a release is Ubuntu or one of its derivatives.
pub fn ubuntuish(e: &Env) -> bool {
    e.id == "ubuntu" || e.like.iter().any(|l| l == "ubuntu")
}

/// A deb822 entry for a third-party apt repository. A flat repository (a suite that is a path,
/// ending in "/") has no Components (sources.list(5)); an empty `arch` leaves Architectures out.
pub fn deb822(name: &str, uri: &str, suite: &str, comps: &str, arch: &str, key: &str) -> String {
    let comps = if comps.is_empty() { String::new() } else { format!("Components: {comps}\n") };
    let arch = if arch.is_empty() { String::new() } else { format!("Architectures: {arch}\n") };
    format!("# {name}, set up by ctrlpanel\nTypes: deb\nURIs: {uri}\nSuites: {suite}\n{comps}{arch}Signed-By: {key}\n")
}

/// "debian" or "ubuntu" when the release is one of `debian`'s or `ubuntu`'s codenames (an
/// empty list: any release, for a vendor with one suite for all) and its architecture is one of
/// `arches` (dpkg's names).
fn apt_dist(e: &Env, debian: &[&str], ubuntu: &[&str], arches: &[&str]) -> Option<&'static str> {
    if e.family != Family::Debian || !arches.contains(&e.arch.as_str()) {
        return None;
    }
    let ok = |list: &[&str]| list.is_empty() || list.contains(&e.codename.as_str());
    if ubuntuish(e) {
        ok(ubuntu).then_some("ubuntu")
    } else if e.id == "debian" {
        ok(debian).then_some("debian")
    } else {
        None
    }
}

/// One deb822 file and one key: the common shape of a vendor's apt setup.
#[allow(clippy::too_many_arguments)]
fn apt(name: &str, file: &'static str, key: &'static str, key_url: String, uri: &str, suite: &str, comps: &str, arch: &str) -> Setup {
    Setup { keys: vec![(key_url, key)], files: vec![(file, deb822(name, uri, suite, comps, arch, key))], ..Default::default() }
}

/// An apt pinning file (apt_preferences(5)) giving `origin`'s packages `priority`, as the
/// vendor's instructions write it, so its build wins over the distribution's.
fn pin(packages: &str, origin: &str, priority: u32) -> String {
    format!("# set up by ctrlpanel with the repository, as its vendor's instructions do\nPackage: {packages}\nPin: origin {origin}\nPin-Priority: {priority}\n")
}

/// Whether the release is RHEL's family (not Fedora) at one of `majors`.
fn el(e: &Env, majors: &[&str]) -> bool {
    e.family == Family::Rhel && e.id != "fedora" && majors.contains(&e.major.as_str())
}

/// Whether the release is Fedora at one of `majors` (an empty list: any).
fn fedora(e: &Env, majors: &[&str]) -> bool {
    e.id == "fedora" && (majors.is_empty() || majors.contains(&e.major.as_str()))
}

/// The release series chosen for the entry, or `default`.
fn series<'a>(e: &'a Env, default: &'a str) -> &'a str {
    if e.series.is_empty() { default } else { &e.series }
}

/// The CPU names rpm vendors build for.
fn rpm_arch(e: &Env) -> bool {
    matches!(e.arch.as_str(), "x86_64" | "aarch64")
}

// ---- Repositories in the catalog before this file: their definitions, extended to the
// releases the vendors added since.

/// Microsoft's repositories for Debian, Ubuntu, Fedora and RHEL's family: those created after
/// April 2025 use the 2025 key, older ones the original key (https://learn.microsoft.com/en-us/linux/packages).
pub fn microsoft(e: &Env) -> Option<Setup> {
    let (dist, ver, new) = match e.family {
        Family::Debian if ubuntuish(e) => ("ubuntu", ubuntu_version(&e.codename)?, !matches!(e.codename.as_str(), "jammy" | "noble")),
        Family::Debian if e.id == "debian" => match e.codename.as_str() {
            "bookworm" => ("debian", "12", false),
            "trixie" => ("debian", "13", true),
            _ => return None,
        },
        Family::Rhel if fedora(e, &["43", "44", "45"]) => ("fedora", e.major.as_str(), true),
        Family::Rhel if el(e, &["8", "9", "10"]) => ("rhel", e.major.as_str(), e.major == "10"),
        _ => return None,
    };
    let url = if new { "https://packages.microsoft.com/keys/microsoft-2025.asc" } else { "https://packages.microsoft.com/keys/microsoft.asc" };
    if e.family == Family::Debian {
        if !["amd64", "arm64", "armhf"].contains(&e.arch.as_str()) {
            return None;
        }
        let key = if new { "/etc/apt/keyrings/microsoft-2025.asc" } else { "/etc/apt/keyrings/microsoft.asc" };
        return Some(apt("Microsoft packages", "/etc/apt/sources.list.d/microsoft-prod.sources", key, url.into(), &format!("https://packages.microsoft.com/{dist}/{ver}/prod"), &e.codename, "main", &e.arch));
    }
    let key = if new { "/etc/pki/rpm-gpg/microsoft-2025.asc" } else { "/etc/pki/rpm-gpg/microsoft.asc" };
    let repo = format!("[packages-microsoft-com-prod]\nname=Microsoft packages (set up by ctrlpanel)\nbaseurl=https://packages.microsoft.com/{dist}/{ver}/prod/\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/microsoft-prod.repo", repo)], ..Default::default() })
}

/// Docker CE for Fedora, RHEL and CentOS Stream (the releases Docker lists).
pub fn docker_rpm(e: &Env) -> Option<Setup> {
    let ok = match e.id.as_str() {
        "fedora" => matches!(e.major.as_str(), "43" | "44" | "45"),
        "rhel" => matches!(e.major.as_str(), "8" | "9" | "10"),
        "centos" => matches!(e.major.as_str(), "9" | "10"),
        _ => false,
    };
    if !ok {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/docker-ce.asc";
    let repo = format!("[docker-ce-stable]\nname=Docker CE Stable - $basearch (set up by ctrlpanel)\nbaseurl=https://download.docker.com/linux/{}/$releasever/$basearch/stable\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\n", e.id);
    Some(Setup { keys: vec![(format!("https://download.docker.com/linux/{}/gpg", e.id), key)], files: vec![("/etc/yum.repos.d/docker-ce.repo", repo)], ..Default::default() })
}

/// Docker CE for Debian and Ubuntu, as Docker's install guide writes it (docker.sources and
/// docker.asc, so an entry set up from the guide is the same one).
pub fn docker_apt(e: &Env) -> Option<Setup> {
    let dist = apt_dist(e, DEBIAN, &["jammy", "noble", "resolute", "stonking"], &["amd64", "arm64", "armhf", "ppc64el", "s390x"])?;
    Some(apt("Docker CE", "/etc/apt/sources.list.d/docker.sources", "/etc/apt/keyrings/docker.asc", format!("https://download.docker.com/linux/{dist}/gpg"), &format!("https://download.docker.com/linux/{dist}"), &e.codename, "stable", &e.arch))
}

/// Google Chrome for Debian and Ubuntu (64-bit x86 only), as Chrome's own package writes it.
pub fn chrome(e: &Env) -> Option<Setup> {
    apt_dist(e, &[], &[], &["amd64"])?;
    Some(apt("Google Chrome", "/etc/apt/sources.list.d/google-chrome.sources", "/etc/apt/keyrings/google-chrome.asc", "https://dl.google.com/linux/linux_signing_key.pub".into(), "https://dl.google.com/linux/chrome-stable/deb/", "stable", "main", "amd64"))
}

/// HashiCorp's tools for the releases its packaging guide lists.
pub fn hashicorp(e: &Env) -> Option<Setup> {
    if e.family == Family::Debian {
        apt_dist(e, DEBIAN, &["jammy", "noble", "questing", "resolute"], &["amd64", "arm64"])?;
        return Some(apt("HashiCorp", "/etc/apt/sources.list.d/hashicorp.sources", "/etc/apt/keyrings/hashicorp.asc", "https://apt.releases.hashicorp.com/gpg".into(), "https://apt.releases.hashicorp.com", &e.codename, "main", &e.arch));
    }
    let dir = if fedora(e, &["43", "44", "45"]) {
        "fedora"
    } else if el(e, &["8", "9", "10"]) {
        "RHEL"
    } else {
        return None;
    };
    let key = "/etc/pki/rpm-gpg/RPM-GPG-KEY-hashicorp";
    let repo = format!("[hashicorp]\nname=HashiCorp Stable - $basearch (set up by ctrlpanel)\nbaseurl=https://rpm.releases.hashicorp.com/{dir}/$releasever/$basearch/stable\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![("https://rpm.releases.hashicorp.com/gpg".into(), key)], files: vec![("/etc/yum.repos.d/hashicorp.repo", repo)], ..Default::default() })
}

/// The PostgreSQL project's apt repository (PGDG), for the releases its wiki lists (26.10 for
/// amd64 only).
pub fn pgdg(e: &Env) -> Option<Setup> {
    let arches: &[&str] = if e.codename == "stonking" { &["amd64"] } else { &["amd64", "arm64", "ppc64el"] };
    apt_dist(e, DEBIAN, &["jammy", "noble", "resolute", "stonking"], arches)?;
    Some(apt("PostgreSQL (PGDG)", "/etc/apt/sources.list.d/pgdg.sources", "/etc/apt/keyrings/postgresql.asc", "https://www.postgresql.org/media/keys/ACCC4CF8.asc".into(), "https://apt.postgresql.org/pub/repos/apt", &format!("{}-pgdg", e.codename), "main", &e.arch))
}

/// RPM Fusion's free or nonfree repositories, as its release packages define them (the EL
/// metalink over HTTPS, which the same host serves for Fedora).
pub fn rpmfusion(e: &Env, part: &'static str) -> Option<Setup> {
    let kind = if part == "free" { "Free" } else { "Nonfree" };
    if e.id == "fedora" {
        let v: u32 = e.major.parse().ok()?;
        if !(33..=46).contains(&v) {
            return None;
        }
        let (key, url) = if part == "free" {
            ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-fedora-2020", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-free-fedora-2020")
        } else {
            ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-nonfree-fedora-2020", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-nonfree-fedora-2020")
        };
        let section = |id: &str, name: &str, repo: &str| format!("[{id}]\nname=RPM Fusion for Fedora $releasever - {name}\nmetalink=https://mirrors.rpmfusion.org/metalink?repo={repo}&arch=$basearch\nenabled=1\nmetadata_expire=14d\ntype=rpm-md\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\n");
        let (main, upd): (&'static str, &'static str) = if part == "free" { ("/etc/yum.repos.d/rpmfusion-free.repo", "/etc/yum.repos.d/rpmfusion-free-updates.repo") } else { ("/etc/yum.repos.d/rpmfusion-nonfree.repo", "/etc/yum.repos.d/rpmfusion-nonfree-updates.repo") };
        return Some(Setup {
            keys: vec![(url.into(), key)],
            files: vec![(main, section(&format!("rpmfusion-{part}"), kind, &format!("{part}-fedora-$releasever"))), (upd, section(&format!("rpmfusion-{part}-updates"), &format!("{kind} - Updates"), &format!("{part}-fedora-updates-released-$releasever")))],
            ..Default::default()
        });
    }
    let m = e.major.as_str();
    let (key, url): (&'static str, &'static str) = match (part, m) {
        ("free", "8") => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-el-8", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-free-el-8"),
        ("free", "9") => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-el-9", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-free-el-9"),
        ("free", "10") => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-el-10", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-free-el-10"),
        (_, "8") => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-nonfree-el-8", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-nonfree-el-8"),
        (_, "9") => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-nonfree-el-9", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-nonfree-el-9"),
        (_, "10") => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-nonfree-el-10", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-nonfree-el-10"),
        _ => return None,
    };
    let file: &'static str = if part == "free" { "/etc/yum.repos.d/rpmfusion-free-updates.repo" } else { "/etc/yum.repos.d/rpmfusion-nonfree-updates.repo" };
    let repo = format!("[rpmfusion-{part}-updates]\nname=RPM Fusion for EL {m} - {kind} - Updates\nmetalink=https://mirrors.rpmfusion.org/metalink?repo={part}-el-updates-released-{m}&arch=$basearch\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![(file, repo)], ..Default::default() })
}

pub fn rpmfusion_free(e: &Env) -> Option<Setup> {
    rpmfusion(e, "free")
}

pub fn rpmfusion_nonfree(e: &Env) -> Option<Setup> {
    rpmfusion(e, "nonfree")
}

/// EPEL on RHEL itself, as the epel-release package defines it (on AlmaLinux and Rocky the
/// distribution's own epel-release package is used instead).
pub fn epel_rhel(e: &Env) -> Option<Setup> {
    let m = e.major.as_str();
    let repo = match m {
        "8" | "9" => format!("[epel]\nname=Extra Packages for Enterprise Linux {m} - $basearch\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-{m}&arch=$basearch&infra=$infra&content=$contentdir\nenabled=1\ngpgcheck=1\ncountme=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-{m}\n"),
        "10" => "[epel]\nname=Extra Packages for Enterprise Linux $releasever - $basearch\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-$releasever${stream:+s}&arch=$basearch\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-$releasever_major\ngpgcheck=1\nrepo_gpgcheck=0\nmetadata_expire=24h\ncountme=1\nenabled=1\n".into(),
        _ => return None,
    };
    let (key, url): (&'static str, &'static str) = match m {
        "8" => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-8", "https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-8"),
        "9" => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-9", "https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-9"),
        _ => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-10", "https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-10"),
    };
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/epel.repo", repo)], ..Default::default() })
}

/// ELRepo, exactly as its elrepo-release package defines it (http mirrors; every package is
/// signature-checked). EL8 and EL9 also need the 2009 key for packages released before 2025.
/// ELRepo's own elrepo-release package lists its mirrors over plain http, with a mirrorlist on
/// http://mirrors.elrepo.org; elrepo.org and the three mirrors answer the same paths over https
/// (checked for el8, el9 and el10), so they are written with https and the mirrorlist, which has
/// no https, is left out: the metadata can't be changed on the way (the packages are signed
/// either way).
pub fn elrepo(e: &Env) -> Option<Setup> {
    let m = e.major.as_str();
    // el8 has no aarch64 tree
    if m == "8" && e.arch != "x86_64" {
        return None;
    }
    let (keys, gpgkey): (Vec<(String, &'static str)>, &str) = match m {
        "8" | "9" => (
            vec![("https://www.elrepo.org/RPM-GPG-KEY-elrepo.org".into(), "/etc/pki/rpm-gpg/RPM-GPG-KEY-elrepo.org"), ("https://www.elrepo.org/RPM-GPG-KEY-v2-elrepo.org".into(), "/etc/pki/rpm-gpg/RPM-GPG-KEY-v2-elrepo.org")],
            "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-elrepo.org file:///etc/pki/rpm-gpg/RPM-GPG-KEY-v2-elrepo.org",
        ),
        "10" => (vec![("https://www.elrepo.org/RPM-GPG-KEY-v2-elrepo.org".into(), "/etc/pki/rpm-gpg/RPM-GPG-KEY-v2-elrepo.org")], "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-v2-elrepo.org"),
        _ => return None,
    };
    let repo = format!(
        "### Name: ELRepo.org Community Enterprise Linux Repository for el{m}\n### URL: https://elrepo.org/\n\n[elrepo]\nname=ELRepo.org Community Enterprise Linux Repository - el{m}\nbaseurl=https://elrepo.org/linux/elrepo/el{m}/$basearch/\n\thttps://mirrors.coreix.net/elrepo/elrepo/el{m}/$basearch/\n\thttps://mirror.rackspace.com/elrepo/elrepo/el{m}/$basearch/\n\thttps://linux-mirrors.fnal.gov/linux/elrepo/elrepo/el{m}/$basearch/\nenabled=1\ncountme=1\ngpgcheck=1\ngpgkey={gpgkey}\n"
    );
    Some(Setup { keys, files: vec![("/etc/yum.repos.d/elrepo.repo", repo)], ..Default::default() })
}

// ---- Databases

/// PostgreSQL from the PostgreSQL project's dnf repository, as its repository package writes it
/// (the common tools and one server version: 18 unless another series is chosen). The key is per CPU; RHEL 8's
/// postgresql module is turned off first, as the download page says.
pub fn pgdg_rpm(e: &Env) -> Option<Setup> {
    let (key, url): (&'static str, &'static str) = match e.arch.as_str() {
        "x86_64" => ("/etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL", "https://download.postgresql.org/pub/repos/yum/keys/PGDG-RPM-GPG-KEY-RHEL"),
        "aarch64" => ("/etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-AARCH64-RHEL", "https://download.postgresql.org/pub/repos/yum/keys/PGDG-RPM-GPG-KEY-AARCH64-RHEL"),
        _ => return None,
    };
    // Fedora: 44 and 45 on x86_64 only (no aarch64 tree, none for 43)
    let (os, label) = if fedora(e, &["44", "45"]) && e.arch == "x86_64" {
        (format!("fedora/fedora-{}-$basearch", e.major), format!("Fedora {}", e.major))
    } else if el(e, &["8", "9", "10"]) {
        (format!("redhat/rhel-{}-$basearch", e.major), format!("RHEL {}", e.major))
    } else {
        return None;
    };
    let section = |id: &str, what: &str, dir: &str| format!("[{id}]\nname=PostgreSQL {what} for {label} - $basearch (set up by ctrlpanel)\nbaseurl=https://download.postgresql.org/pub/repos/yum/{dir}/{os}\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\nrepo_gpgcheck=1\n");
    let v = series(e, "18");
    let repo = format!("{}\n{}", section("pgdg-common", "common RPMs", "common"), section(&format!("pgdg{v}"), v, v));
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/pgdg-redhat-all.repo", repo)], modules: if e.id == "fedora" { vec![] } else { vec!["postgresql"] } })
}

/// MariaDB Community Server (11.8 LTS unless another series is chosen) from MariaDB's repository, as its repository set-up
/// script writes it, with the server key alone (the script's keyring file also holds MaxScale's
/// and the Enterprise keys).
pub fn mariadb(e: &Env) -> Option<Setup> {
    let v = series(e, "11.8");
    if e.family == Family::Debian {
        // the older series aren't built for the newest releases (404 for trixie and resolute)
        let dist = if matches!(v, "10.11" | "11.4") { apt_dist(e, &["bookworm"], &["jammy", "noble"], &["amd64", "arm64"])? } else { apt_dist(e, DEBIAN, &["jammy", "noble", "resolute"], &["amd64", "arm64"])? };
        return Some(apt(&format!("MariaDB Server {v}"), "/etc/apt/sources.list.d/mariadb.sources", "/etc/apt/keyrings/mariadb.asc", "https://supplychain.mariadb.com/MariaDB-Server-GPG-KEY".into(), &format!("https://dlm.mariadb.com/repo/mariadb-server/{v}/repo/{dist}"), &e.codename, "main", &e.arch));
    }
    if !el(e, &["8", "9", "10"]) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/MariaDB-Server-GPG-KEY";
    let repo = format!("[mariadb-main]\nname=MariaDB Server {v} (set up by ctrlpanel)\nbaseurl=https://dlm.mariadb.com/repo/mariadb-server/{v}/yum/rhel/{}/$basearch\ngpgkey=file://{key}\ngpgcheck=1\nenabled=1\nmodule_hotfixes=1\n", e.major);
    Some(Setup { keys: vec![("https://supplychain.mariadb.com/MariaDB-Server-GPG-KEY".into(), key)], files: vec![("/etc/yum.repos.d/mariadb.repo", repo)], ..Default::default() })
}

/// MySQL (8.4 LTS unless another series is chosen) from Oracle's repository: the server and its tools, as the repository's
/// quick guides write them. RHEL 8's mysql module is turned off first (the guide's step).
pub fn mysql(e: &Env) -> Option<Setup> {
    let url = "https://repo.mysql.com/RPM-GPG-KEY-mysql-2025";
    let v = series(e, "8.4");
    if e.family == Family::Debian {
        // amd64 only: the Release files list no other CPU
        let dist = apt_dist(e, DEBIAN, &["jammy", "noble", "resolute"], &["amd64"])?;
        return Some(apt(&format!("MySQL {v} LTS"), "/etc/apt/sources.list.d/mysql.sources", "/etc/apt/keyrings/mysql.asc", url.into(), &format!("https://repo.mysql.com/apt/{dist}"), &e.codename, &format!("mysql-{v}-lts mysql-tools"), &e.arch));
    }
    if !el(e, &["8", "9", "10"]) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/RPM-GPG-KEY-mysql-2025";
    let m = &e.major;
    let repo = format!(
        "[mysql-{v}-lts-community]\nname=MySQL {v} LTS Community Server (set up by ctrlpanel)\nbaseurl=https://repo.mysql.com/yum/mysql-{v}-community/el/{m}/$basearch/\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\n\n[mysql-tools-{v}-lts-community]\nname=MySQL Tools {v} LTS Community (set up by ctrlpanel)\nbaseurl=https://repo.mysql.com/yum/mysql-tools-{v}-community/el/{m}/$basearch/\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\n"
    );
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/mysql-community.repo", repo)], modules: vec!["mysql"] })
}

/// Redis Open Source from Redis's repository (its install pages for apt and rpm; the rpm
/// repository is built on Rocky Linux 8 and 9). Since 16 December 2026 each has a key of its own, and every
/// version was signed again with it; the one they shared (packages.redis.io/gpg) is gone.
pub fn redis(e: &Env) -> Option<Setup> {
    let url = if e.family == Family::Debian { "https://packages.redis.io/keys/deb" } else { "https://packages.redis.io/keys/rpm" };
    if e.family == Family::Debian {
        apt_dist(e, DEBIAN, &["jammy", "noble", "resolute"], &["amd64", "arm64"])?;
        return Some(apt("Redis", "/etc/apt/sources.list.d/redis.sources", "/etc/apt/keyrings/redis.asc", url.into(), "https://packages.redis.io/deb", &e.codename, "main", &e.arch));
    }
    if !el(e, &["8", "9"]) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/redis.asc";
    let repo = format!("[redis]\nname=Redis (set up by ctrlpanel)\nbaseurl=https://packages.redis.io/rpm/rockylinux{}\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\n", e.major);
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/redis.repo", repo)], ..Default::default() })
}

/// MongoDB Community 9.0 from MongoDB's repository (its install guide per distribution: the
/// Debian suite has component main, Ubuntu's multiverse).
pub fn mongodb(e: &Env) -> Option<Setup> {
    let url = "https://pgp.mongodb.com/server-9.asc";
    if e.family == Family::Debian {
        let dist = apt_dist(e, &["trixie"], &["jammy", "noble", "resolute"], &["amd64", "arm64"])?;
        let comp = if dist == "ubuntu" { "multiverse" } else { "main" };
        return Some(apt("MongoDB 9.0", "/etc/apt/sources.list.d/mongodb-org-9.0.sources", "/etc/apt/keyrings/mongodb-server-9.asc", url.into(), &format!("https://repo.mongodb.org/apt/{dist}"), &format!("{}/mongodb-org/9.0", e.codename), comp, &e.arch));
    }
    if !el(e, &["8", "9", "10"]) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/mongodb-server-9.asc";
    let repo = format!("[mongodb-org-9.0]\nname=MongoDB 9.0 (set up by ctrlpanel)\nbaseurl=https://repo.mongodb.org/yum/redhat/{}/mongodb-org/9.0/$basearch/\ngpgcheck=1\nenabled=1\ngpgkey=file://{key}\n", e.major);
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/mongodb-org-9.0.repo", repo)], ..Default::default() })
}

// ---- Web servers and languages

/// nginx's own packages (stable), as nginx.org's Linux packages page writes them, with its pin
/// so they win over the distribution's nginx. Its key file holds the three keys it lists.
pub fn nginx(e: &Env) -> Option<Setup> {
    let url = "https://nginx.org/keys/nginx_signing.key";
    if e.family == Family::Debian {
        let dist = apt_dist(e, DEBIAN, &["jammy", "noble", "resolute"], &["amd64", "arm64"])?;
        let mut s = apt("nginx (stable)", "/etc/apt/sources.list.d/nginx.sources", "/etc/apt/keyrings/nginx.asc", url.into(), &format!("https://nginx.org/packages/{dist}"), &e.codename, "nginx", &e.arch);
        s.files.push(("/etc/apt/preferences.d/99nginx", "# set up by ctrlpanel with the repository, as nginx.org's instructions do\nPackage: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n".into()));
        return Some(s);
    }
    if !el(e, &["8", "9", "10"]) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/nginx_signing.key";
    let repo = format!("[nginx-stable]\nname=nginx stable repo (set up by ctrlpanel)\nbaseurl=https://nginx.org/packages/centos/{}/$basearch/\ngpgcheck=1\nenabled=1\ngpgkey=file://{key}\nmodule_hotfixes=true\n", e.major);
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/nginx.repo", repo)], ..Default::default() })
}

/// Node.js from NodeSource, one major version per entry: one suite (nodistro) for every
/// Debian and Ubuntu release, with NodeSource's pin over the distribution's nodejs; on dnf,
/// module_hotfixes so RHEL's nodejs module doesn't hide it.
fn nodesource(e: &Env, v: &str) -> Option<Setup> {
    if e.family == Family::Debian {
        apt_dist(e, DEBIAN, &["jammy", "noble", "resolute", "stonking"], &["amd64", "arm64"])?;
        let mut s = apt(&format!("Node.js {v}.x (NodeSource)"), "/etc/apt/sources.list.d/nodesource.sources", "/etc/apt/keyrings/nodesource.asc", "https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key".into(), &format!("https://deb.nodesource.com/node_{v}.x"), "nodistro", "main", &e.arch);
        s.files.push(("/etc/apt/preferences.d/nodejs", pin("nodejs", "deb.nodesource.com", 600)));
        return Some(s);
    }
    if !(fedora(e, &[]) || el(e, &["8", "9", "10"])) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/nodesource.asc";
    let repo = format!("[nodesource-nodejs]\nname=Node.js {v}.x (NodeSource) - $basearch (set up by ctrlpanel)\nbaseurl=https://rpm.nodesource.com/pub_{v}.x/nodistro/nodejs/$basearch\npriority=9\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\nmodule_hotfixes=1\n");
    Some(Setup { keys: vec![("https://rpm.nodesource.com/gpgkey/ns-operations-public.key".into(), key)], files: vec![("/etc/yum.repos.d/nodesource-nodejs.repo", repo)], ..Default::default() })
}

pub fn nodesource_24(e: &Env) -> Option<Setup> {
    nodesource(e, "24")
}

pub fn nodesource_26(e: &Env) -> Option<Setup> {
    nodesource(e, "26")
}

/// PHP from Remi's "safe" repository (php84, php85 and the like, installed side by side;
/// nothing of the distribution's is replaced), as remi-release writes it, over HTTPS. Its
/// packages need EPEL.
pub fn remi(e: &Env) -> Option<Setup> {
    let (key, url): (&'static str, &'static str) = match e.major.as_str() {
        "8" => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-remi.el8", "https://rpms.remirepo.net/RPM-GPG-KEY-remi2018"),
        "9" => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-remi.el9", "https://rpms.remirepo.net/RPM-GPG-KEY-remi2021"),
        "10" => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-remi.el10", "https://rpms.remirepo.net/RPM-GPG-KEY-remi2024"),
        _ => return None,
    };
    if !el(e, &["8", "9", "10"]) {
        return None;
    }
    let m = &e.major;
    let repo = format!("# PHP from Remi's safe repository, set up by ctrlpanel\n[remi-safe]\nname=Safe Remi's RPM repository for Enterprise Linux {m} - $basearch\nmirrorlist=https://rpms.remirepo.net/enterprise/{m}/safe/$basearch/httpsmirror\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/remi-safe.repo", repo)], ..Default::default() })
}

/// PHP from deb.sury.org (Ondřej Surý), for Debian, as its README writes it.
pub fn sury(e: &Env) -> Option<Setup> {
    if ubuntuish(e) {
        return None;
    }
    apt_dist(e, DEBIAN, &[], &["amd64", "arm64", "armhf", "i386"])?;
    Some(apt("PHP (deb.sury.org)", "/etc/apt/sources.list.d/php.sources", "/etc/apt/keyrings/deb.sury.org-php.asc", "https://packages.sury.org/php/apt.gpg".into(), "https://packages.sury.org/php/", &e.codename, "main", &e.arch))
}

/// PHP from the ondrej/php PPA, for Ubuntu (the same maintainer's builds); its key comes from
/// Ubuntu's keyserver by full fingerprint, as add-apt-repository fetches it. 26.04's suite is
/// signed but held no packages on 2026-12-10, so it isn't offered there yet.
pub fn ondrej(e: &Env) -> Option<Setup> {
    apt_dist(e, &[], &["jammy", "noble"], &["amd64", "arm64", "armhf", "i386"]).filter(|d| *d == "ubuntu")?;
    Some(apt(
        "PHP (ondrej/php PPA)",
        "/etc/apt/sources.list.d/ondrej-php.sources",
        "/etc/apt/keyrings/ondrej-php.asc",
        "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0xB8DC7E53946656EFBCE4C1DD71DAEAAB4AD4CAB6".into(),
        "https://ppa.launchpadcontent.net/ondrej/php/ubuntu/",
        &e.codename,
        "main",
        &e.arch,
    ))
}

// ---- Monitoring, security and operations

/// Grafana (OSS and Enterprise builds, Loki, Alloy) from Grafana's repository; one suite for
/// every release. gpg.key holds the current key alone.
pub fn grafana(e: &Env) -> Option<Setup> {
    if e.family == Family::Debian {
        apt_dist(e, &[], &[], &["amd64", "arm64", "armhf"])?;
        return Some(apt("Grafana", "/etc/apt/sources.list.d/grafana.sources", "/etc/apt/keyrings/grafana.asc", "https://apt.grafana.com/gpg.key".into(), "https://apt.grafana.com", "stable", "main", &e.arch));
    }
    if !(fedora(e, &[]) || el(e, &["8", "9", "10"])) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/grafana.asc";
    let repo = format!("[grafana]\nname=grafana (set up by ctrlpanel)\nbaseurl=https://rpm.grafana.com\nrepo_gpgcheck=1\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\nsslverify=1\n");
    Some(Setup { keys: vec![("https://rpm.grafana.com/gpg.key".into(), key)], files: vec![("/etc/yum.repos.d/grafana.repo", repo)], ..Default::default() })
}

/// Plex Media Server from Plex's repository at repo.plex.tv (since Plex Media Server 1.43.0; the
/// old downloads.plex.tv/repo address no longer serves a Release file), signed by Plex's v2
/// key (support.plex.tv article 235974187). One suite, "public", for every release; the RPM
/// repository is signed too (repomd.xml.asc). Not on the 8 releases: the key is Ed25519, which their rpm
/// (4.14) can't import, so no package would install ("GPG check FAILED").
pub fn plex(e: &Env) -> Option<Setup> {
    let url = "https://downloads.plex.tv/plex-keys/PlexSign.v2.key";
    if e.family == Family::Debian {
        apt_dist(e, &[], &[], &["amd64", "arm64", "armhf", "i386"])?;
        return Some(apt("Plex Media Server", "/etc/apt/sources.list.d/plexmediaserver.sources", "/etc/apt/keyrings/plexmediaserver.v2.asc", url.into(), "https://repo.plex.tv/deb", "public", "main", &e.arch));
    }
    if !(fedora(e, &[]) || el(e, &["9", "10"])) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/PlexSign.v2.key";
    let repo = format!("[plexmediaserver]\nname=Plex Media Server (set up by ctrlpanel)\nbaseurl=https://repo.plex.tv/rpm/\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/plexmediaserver.repo", repo)], ..Default::default() })
}

/// Elasticsearch, Kibana, Logstash and the Beats from Elastic's repository (9.x unless another
/// series is chosen).
pub fn elastic(e: &Env) -> Option<Setup> {
    let url = "https://artifacts.elastic.co/GPG-KEY-elasticsearch";
    let v = series(e, "9.x");
    if e.family == Family::Debian {
        apt_dist(e, &[], &[], &["amd64", "arm64"])?;
        // the file is named after the series, as Elastic's instructions name theirs (elastic-9.x.list)
        let file = if v == "8.x" { "/etc/apt/sources.list.d/elastic-8.x.sources" } else { "/etc/apt/sources.list.d/elastic-9.x.sources" };
        return Some(apt(&format!("Elastic {v}"), file, "/etc/apt/keyrings/elasticsearch.asc", url.into(), &format!("https://artifacts.elastic.co/packages/{v}/apt"), "stable", "main", &e.arch));
    }
    if !(fedora(e, &[]) || el(e, &["8", "9", "10"])) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/GPG-KEY-elasticsearch";
    let repo = format!("[elastic-{v}]\nname=Elastic repository for {v} packages (set up by ctrlpanel)\nbaseurl=https://artifacts.elastic.co/packages/{v}/yum\ngpgcheck=1\ngpgkey=file://{key}\nenabled=1\ntype=rpm-md\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/elastic.repo", repo)], ..Default::default() })
}

/// Zabbix 7.0 (LTS) from Zabbix's repository, as its zabbix-release package writes it (the
/// binary packages only; the 2024 key).
pub fn zabbix(e: &Env) -> Option<Setup> {
    let url = "https://repo.zabbix.com/zabbix-official-repo-apr2024.gpg";
    if e.family == Family::Debian {
        let dist = apt_dist(e, DEBIAN, &["jammy", "noble", "resolute"], &["amd64", "arm64"])?;
        return Some(apt("Zabbix 7.0", "/etc/apt/sources.list.d/zabbix.sources", "/etc/apt/keyrings/zabbix.asc", url.into(), &format!("https://repo.zabbix.com/zabbix/7.0/{dist}"), &e.codename, "main", &e.arch));
    }
    let os = match e.id.as_str() {
        "almalinux" => "alma",
        "rocky" => "rocky",
        "rhel" | "centos" => "rhel",
        _ => return None,
    };
    if !el(e, &["8", "9", "10"]) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/RPM-GPG-KEY-ZABBIX-B5333005";
    let repo = format!("[zabbix]\nname=Zabbix Official Repository - $basearch (set up by ctrlpanel)\nbaseurl=https://repo.zabbix.com/zabbix/7.0/{os}/{}/$basearch/\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\n", e.major);
    Some(Setup { keys: vec![("https://repo.zabbix.com/RPM-GPG-KEY-ZABBIX-B5333005".into(), key)], files: vec![("/etc/yum.repos.d/zabbix.repo", repo)], ..Default::default() })
}

/// The Netdata agent from Netdata's repository (its native packages page): a flat apt
/// repository per release (no components); on RHEL's family it needs EPEL.
pub fn netdata(e: &Env) -> Option<Setup> {
    let url = "https://repository.netdata.cloud/netdatabot.gpg.key";
    if e.family == Family::Debian {
        let dist = apt_dist(e, DEBIAN, &["jammy", "noble"], &["amd64", "arm64", "armhf", "i386"])?;
        let key = "/etc/apt/keyrings/netdata.asc";
        let repo = deb822("Netdata", &format!("https://repository.netdata.cloud/repos/stable/{dist}/"), &format!("{}/", e.codename), "", "", key).replace("Signed-By:", "By-Hash: Yes\nSigned-By:");
        return Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/apt/sources.list.d/netdata.sources", repo)], ..Default::default() });
    }
    if !el(e, &["8", "9", "10"]) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/netdatabot.asc";
    let repo = format!("[netdata]\nname=Netdata (set up by ctrlpanel)\nbaseurl=https://repository.netdata.cloud/repos/stable/el/{}/$basearch/\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://{key}\n", e.major);
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/netdata.repo", repo)], ..Default::default() })
}

/// The Wazuh 4.x agent and server from Wazuh's repository; one suite for every release.
pub fn wazuh(e: &Env) -> Option<Setup> {
    let url = "https://packages.wazuh.com/key/GPG-KEY-WAZUH";
    if e.family == Family::Debian {
        apt_dist(e, &[], &[], &["amd64", "arm64", "i386", "armhf"])?;
        return Some(apt("Wazuh 4.x", "/etc/apt/sources.list.d/wazuh.sources", "/etc/apt/keyrings/wazuh.asc", url.into(), "https://packages.wazuh.com/4.x/apt/", "stable", "main", &e.arch));
    }
    if !el(e, &["8", "9", "10"]) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/GPG-KEY-WAZUH";
    let repo = format!("[wazuh]\nname=EL-$releasever - Wazuh (set up by ctrlpanel)\nbaseurl=https://packages.wazuh.com/4.x/yum/\ngpgcheck=1\ngpgkey=file://{key}\nenabled=1\npriority=1\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/wazuh.repo", repo)], ..Default::default() })
}

/// Falco from the Falco project's repository; one suite for every release.
pub fn falco(e: &Env) -> Option<Setup> {
    let url = "https://falco.org/repo/falcosecurity-packages.asc";
    if e.family == Family::Debian {
        apt_dist(e, &[], &[], &["amd64", "arm64"])?;
        return Some(apt("Falco", "/etc/apt/sources.list.d/falcosecurity.sources", "/etc/apt/keyrings/falco.asc", url.into(), "https://download.falco.org/packages/deb", "stable", "main", &e.arch));
    }
    if !(fedora(e, &[]) || el(e, &["8", "9", "10"])) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/falcosecurity-packages.asc";
    let repo = format!("[falcosecurity-rpm]\nname=falcosecurity-rpm (set up by ctrlpanel)\nbaseurl=https://download.falco.org/packages/rpm\ngpgcheck=1\ngpgkey=file://{key}\nrepo_gpgcheck=0\nenabled=1\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/falcosecurity.repo", repo)], ..Default::default() })
}

/// Trivy, Aqua Security's scanner, from its repository; one suite (generic) for every release.
pub fn trivy(e: &Env) -> Option<Setup> {
    if e.family == Family::Debian {
        apt_dist(e, &[], &[], &["amd64", "arm64"])?;
        return Some(apt("Trivy", "/etc/apt/sources.list.d/trivy.sources", "/etc/apt/keyrings/trivy.asc", "https://aquasecurity.github.io/trivy-repo/deb/public.key".into(), "https://aquasecurity.github.io/trivy-repo/deb", "generic", "main", &e.arch));
    }
    if !el(e, &["8", "9", "10"]) || !rpm_arch(e) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/trivy.asc";
    let repo = format!("[trivy]\nname=Trivy repository (set up by ctrlpanel)\nbaseurl=https://aquasecurity.github.io/trivy-repo/rpm/releases/$basearch/\ngpgcheck=1\nrepo_gpgcheck=0\nenabled=1\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![("https://aquasecurity.github.io/trivy-repo/rpm/public.key".into(), key)], files: vec![("/etc/yum.repos.d/trivy.repo", repo)], ..Default::default() })
}

/// Tailscale from its stable repository, as its per-release install pages write it (the apt
/// key is served unarmored; it is stored armored like the others).
pub fn tailscale(e: &Env) -> Option<Setup> {
    if e.family == Family::Debian {
        let dist = apt_dist(e, DEBIAN, &["jammy", "noble", "questing", "resolute", "stonking"], &["amd64", "arm64", "armhf", "i386"])?;
        return Some(apt("Tailscale", "/etc/apt/sources.list.d/tailscale.sources", "/etc/apt/keyrings/tailscale.asc", format!("https://pkgs.tailscale.com/stable/{dist}/{}.noarmor.gpg", e.codename), &format!("https://pkgs.tailscale.com/stable/{dist}"), &e.codename, "main", &e.arch));
    }
    let dir = if fedora(e, &[]) {
        "fedora".to_string()
    } else if el(e, &["8", "9", "10"]) {
        format!("rhel/{}", e.major)
    } else {
        return None;
    };
    let key = "/etc/pki/rpm-gpg/tailscale.asc";
    let repo = format!("[tailscale-stable]\nname=Tailscale stable (set up by ctrlpanel)\nbaseurl=https://pkgs.tailscale.com/stable/{dir}/$basearch\nenabled=1\ntype=rpm\nrepo_gpgcheck=1\ngpgcheck=1\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![(format!("https://pkgs.tailscale.com/stable/{dir}/repo.gpg"), key)], files: vec![("/etc/yum.repos.d/tailscale.repo", repo)], ..Default::default() })
}

// ---- Build, CI and containers

/// Kubernetes (kubeadm, kubelet, kubectl; v1.37 unless another minor version is chosen) from the
/// community's pkgs.k8s.io, as kubeadm's
/// install page writes it: one repository per minor version, flat on apt; on dnf the packages
/// are excluded unless asked for (`--disableexcludes=kubernetes`), so updates don't move a
/// cluster's version.
pub fn kubernetes(e: &Env) -> Option<Setup> {
    let v = series(e, "1.37");
    let base = format!("https://pkgs.k8s.io/core:/stable:/v{v}");
    if e.family == Family::Debian {
        apt_dist(e, &[], &[], &["amd64", "arm64", "ppc64el", "s390x"])?;
        return Some(apt(&format!("Kubernetes v{v}"), "/etc/apt/sources.list.d/kubernetes.sources", "/etc/apt/keyrings/kubernetes.asc", format!("{base}/deb/Release.key"), &format!("{base}/deb/"), "/", "", ""));
    }
    if !(fedora(e, &[]) || el(e, &["8", "9", "10"])) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/kubernetes.asc";
    let repo = format!("[kubernetes]\nname=Kubernetes v{v} (set up by ctrlpanel)\nbaseurl={base}/rpm/\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\nexclude=kubelet kubeadm kubectl cri-tools kubernetes-cni\n");
    Some(Setup { keys: vec![(format!("{base}/rpm/repodata/repomd.xml.key"), key)], files: vec![("/etc/yum.repos.d/kubernetes.repo", repo)], ..Default::default() })
}

/// GitLab Runner from GitLab's repository (its Linux repository install page): the metadata
/// key, and on dnf also the key the packages are signed with.
pub fn gitlab_runner(e: &Env) -> Option<Setup> {
    let meta = "https://packages.gitlab.com/gpgkey/gpg.key";
    if e.family == Family::Debian {
        let dist = apt_dist(e, DEBIAN, &["jammy", "noble", "resolute"], &["amd64", "arm64", "armhf", "i386"])?;
        return Some(apt("GitLab Runner", "/etc/apt/sources.list.d/gitlab-runner.sources", "/etc/apt/keyrings/gitlab-runner.asc", meta.into(), &format!("https://packages.gitlab.com/runner/gitlab-runner/{dist}"), &e.codename, "main", &e.arch));
    }
    if !el(e, &["8", "9", "10"]) || !rpm_arch(e) {
        return None;
    }
    let (k1, k2) = ("/etc/pki/rpm-gpg/gitlab.asc", "/etc/pki/rpm-gpg/gitlab-runner.asc");
    let repo = format!("[runner_gitlab-runner]\nname=GitLab Runner (set up by ctrlpanel)\nbaseurl=https://packages.gitlab.com/runner/gitlab-runner/el/{}/$basearch\nrepo_gpgcheck=1\ngpgcheck=1\nenabled=1\ngpgkey=file://{k1} file://{k2}\nsslverify=1\nmetadata_expire=300\n", e.major);
    Some(Setup { keys: vec![(meta.into(), k1), ("https://packages.gitlab.com/gpgkey/runner/49F16C5CC3A0F81F.pub.gpg".into(), k2)], files: vec![("/etc/yum.repos.d/gitlab-runner.repo", repo)], ..Default::default() })
}

/// Jenkins LTS from the Jenkins project's repository (a flat apt repository; its 2026 key).
pub fn jenkins(e: &Env) -> Option<Setup> {
    if e.family == Family::Debian {
        apt_dist(e, &[], &[], &["amd64", "arm64", "armhf", "i386", "ppc64el", "s390x"])?;
        return Some(apt("Jenkins LTS", "/etc/apt/sources.list.d/jenkins.sources", "/etc/apt/keyrings/jenkins.asc", "https://pkg.jenkins.io/debian-stable/jenkins.io-2026.key".into(), "https://pkg.jenkins.io/debian-stable", "binary/", "", ""));
    }
    if !(fedora(e, &[]) || el(e, &["8", "9", "10"])) {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/jenkins.asc";
    let repo = format!("[jenkins]\nname=Jenkins-stable (set up by ctrlpanel)\nenabled=1\ntype=rpm-md\nbaseurl=https://pkg.jenkins.io/rpm-stable\ngpgkey=file://{key}\ngpgcheck=1\nrepo_gpgcheck=1\n");
    Some(Setup { keys: vec![("https://pkg.jenkins.io/rpm-stable/repodata/repomd.xml.key".into(), key)], files: vec![("/etc/yum.repos.d/jenkins.repo", repo)], ..Default::default() })
}
