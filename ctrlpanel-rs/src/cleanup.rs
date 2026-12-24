// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Clean-ups that reclaim disk space with the distribution's own tools: the package cache,
//! unused packages, old kernels, the journal, aged temporary files, container leftovers and
//! old snap revisions. Every task first estimates what it would free and lists the
//! candidates; the plan then runs the distro tool. The only direct deletions are crash dumps
//! and old rotated logs, and those are listed file by file in the preview.

mod purge;

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::distro::Family;
use crate::engine::{owned, Plan, Step};
use crate::fsys::Root;
use crate::util::{fmt_bytes, run, run_timeout, sanitize, which};

/// One clean-up task.
#[derive(Clone, Copy, Debug)]
pub struct Task {
    /// Stable id: the plan's source (`cleanup:ID`) and the command line's name for it.
    pub id: &'static str,
    /// The task's name in the list.
    pub title: &'static str,
    /// What it removes and why that's safe to remove.
    pub why: &'static str,
    /// What it can cost; empty when nothing.
    pub risk: &'static str,
}

/// What a task would do here, measured before anything runs.
#[derive(Clone, Debug, Default)]
pub struct Estimate {
    /// Bytes the task would free, when it can be known in advance.
    pub bytes: Option<u64>,
    /// What was found, in a line.
    pub detail: String,
    /// The candidates, when they can be listed (packages, files, revisions).
    pub items: Vec<String>,
    /// False when the task doesn't apply here (tool missing, other family).
    pub available: bool,
    /// True when there is something to do.
    pub ready: bool,
}

impl Estimate {
    /// The task doesn't apply here, and why.
    fn unavailable(detail: impl Into<String>) -> Estimate {
        Estimate { detail: detail.into(), ..Default::default() }
    }

    /// The task applies, but there's nothing to free.
    fn nothing(detail: impl Into<String>) -> Estimate {
        Estimate { detail: detail.into(), available: true, bytes: Some(0), ..Default::default() }
    }

    /// Something to free: how much if known, what, and the candidates.
    fn some(bytes: Option<u64>, detail: impl Into<String>, items: Vec<String>) -> Estimate {
        Estimate { bytes, detail: detail.into(), items, available: true, ready: true }
    }

    /// The FREES column: - when unavailable, nothing, a size, or ? when the size can't be known
    /// in advance.
    pub fn size_label(&self) -> String {
        match (self.available, self.bytes) {
            (false, _) => "-".into(),
            (true, Some(0)) if !self.ready => "nothing".into(),
            (true, Some(b)) => fmt_bytes(b),
            (true, None) => "?".into(),
        }
    }
}

/// Every task, in the order the section lists them.
pub const TASKS: [Task; 15] = [
    Task { id: "pkg-cache", title: "Package cache", why: "Downloaded package files kept after installation. The package manager downloads them again if it ever needs them.", risk: "" },
    Task { id: "orphans", title: "Unused packages", why: "Dependencies nothing needs any more (apt autoremove, dnf autoremove, pacman orphans). On Debian/Ubuntu this includes old kernels; apt keeps the running and the previous one.", risk: "review the list: a package you use directly but installed as a dependency would be removed" },
    Task { id: "old-kernels", title: "Old kernels", why: "Kernel versions beyond the newest and the running one.", risk: "keep at least one known-good kernel to fall back to" },
    Task { id: "journal", title: "Journal older than 4 weeks", why: "Archived systemd journal files older than four weeks.", risk: "logs are evidence: export them first if you are investigating an incident" },
    Task { id: "tmp", title: "Aged temporary files", why: "Runs systemd-tmpfiles --clean, which removes files in /tmp, /var/tmp and other directories older than the ages set in tmpfiles.d.", risk: "" },
    Task { id: "crash-dumps", title: "Crash dumps", why: "Core dumps kept by systemd-coredump and crash reports from apport. They can hold the crashed program's memory, including secrets.", risk: "developers lose the dumps for debugging" },
    Task { id: "rotated-logs", title: "Rotated logs older than 30 days", why: "Old compressed or numbered log files left by logrotate under /var/log.", risk: "logs are evidence: keep them if you are investigating an incident or must retain them" },
    Task { id: "containers", title: "Container leftovers", why: "Stopped containers, unused networks, dangling images and build cache (docker/podman system prune). Volumes and tagged images are kept.", risk: "stopped containers are deleted, including any data written inside them" },
    Task { id: "snap-revisions", title: "Old snap revisions", why: "Snap keeps disabled older revisions of each snap for rollback. A snap that is turned off (snap disable) is left alone: its current revision is marked disabled too.", risk: "you can't roll those snaps back to the removed revisions" },
    Task { id: "journal-size", title: "Journal over 500 MB", why: "Archived journal files beyond the newest 500 MB (journalctl --vacuum-size); the active files are kept.", risk: "logs are evidence: export them first if you are investigating an incident" },
    Task { id: "dpkg-configs", title: "Settings of removed packages", why: "Packages removed without --purge leave their configuration files behind (dpkg state rc); purging removes those files and the package record. The files are saved first, so a rollback puts them back. A package whose own purge script could remove more (PostgreSQL's deletes its databases) is left alone and named.", risk: "reinstalling such a package starts from its default settings" },
    Task { id: "flatpak-unused", title: "Unused Flatpak runtimes", why: "Runtimes and extensions no installed Flatpak app uses any more (flatpak uninstall --unused); Flatpak installs them again when an app needs them.", risk: "" },
    Task { id: "thumbnails", title: "Thumbnail caches", why: "Image previews file managers keep in each user's ~/.cache/thumbnails (freedesktop thumbnail spec); they are made again when needed. Removed as each user, so only their own files go.", risk: "" },
    Task { id: "dev-caches", title: "Developer caches", why: "What pip, npm, yarn, Go and cargo keep in each user's home (~/.cache/pip, ~/.npm/_cacache, ~/.cache/yarn, ~/.cache/go-build, ~/.cargo/registry/cache); downloaded or built again when needed. Removed as each user.", risk: "the next install or build downloads again (slower, needs the network)" },
    Task { id: "trash", title: "Trash bins", why: "Files users moved to the trash in a file manager (~/.local/share/Trash, freedesktop trash spec). Emptied as each user.", risk: "this is user data: deleted for good, with no rollback; ask the users first" },
];

/// A task by id.
pub fn task(id: &str) -> Option<Task> {
    TASKS.iter().copied().find(|t| t.id == id)
}

// ------------------------------------------------------------------------------- helpers

/// Sizes such as "1.2GB" (docker, decimal), "1.5G" (journalctl, binary), "512.0 MiB", "0B".
pub fn parse_size(s: &str) -> Option<u64> {
    // "512.0 MiB" -> "512.0MiB" and "1.2GB (40%)" -> "1.2GB(40%)", then cut at the bracket
    let s = s.split_whitespace().take(2).collect::<String>();
    let s = s.split('(').next()?.trim();
    let idx = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    let (num, unit) = s.split_at(idx);
    let n: f64 = num.parse().ok()?;
    let mult: f64 = match unit.trim() {
        "" | "B" => 1.0,
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "K" | "KiB" => 1024.0,
        "M" | "MiB" => 1024.0 * 1024.0,
        "G" | "GiB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TiB" => 1024f64.powi(4),
        _ => return None,
    };
    Some((n * mult) as u64)
}

/// Space a file takes on disk: allocated 512-byte blocks (stat(2)), so a sparse file counts
/// what it really uses.
fn size_on_disk(p: &Path) -> u64 {
    std::fs::symlink_metadata(p).map(|m| m.blocks() * 512).unwrap_or(0)
}

/// Neither modified nor read within `age`. systemd-tmpfiles also looks at the change time
/// (tmpfiles.d(5)), so the estimate can count a few more files than it removes.
fn older_than(p: &Path, age: Duration) -> bool {
    let Ok(m) = std::fs::symlink_metadata(p) else { return false };
    let newest = [m.modified().ok(), m.accessed().ok()].into_iter().flatten().max();
    newest.and_then(|t| SystemTime::now().duration_since(t).ok()).is_some_and(|d| d > age)
}

/// Regular files under `dir`, `depth` levels down, links not followed; `budget` caps the
/// entries looked at.
fn files_in(dir: &str, depth: usize, out: &mut Vec<std::path::PathBuf>, budget: &mut usize) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() && depth > 0 {
            files_in(&e.path().to_string_lossy(), depth - 1, out, budget);
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
}

/// The size of a directory tree, with a budget of 300 000 entries.
fn dir_size(dir: &str) -> u64 {
    let mut budget = 300_000;
    crate::util::du(Path::new(dir), &mut budget)
}

// ------------------------------------------------------------------------------- estimate

/// Measure one task: what it would free, what it found, and the candidates.
pub fn estimate(t: &Task, f: Family) -> Estimate {
    match t.id {
        "pkg-cache" => est_pkg_cache(f),
        "orphans" => est_orphans(f),
        "old-kernels" => est_old_kernels(f),
        "journal" => est_journal(),
        "tmp" => est_tmp(),
        "crash-dumps" => list_estimate(crash_dumps(), "crash dump"),
        "rotated-logs" => list_estimate(rotated_logs(), "rotated log file"),
        "containers" => est_containers(),
        "snap-revisions" => est_snaps(),
        "journal-size" => est_journal_size(),
        "dpkg-configs" => est_dpkg_configs(f),
        "flatpak-unused" => est_flatpak(),
        "thumbnails" | "dev-caches" | "trash" => est_user_dirs(t.id),
        _ => Estimate::unavailable("unknown task"),
    }
}

/// The package cache: apt's .deb files, dnf's .rpm files, or what paccache would remove (its dry
/// run prints the space it would save).
fn est_pkg_cache(f: Family) -> Estimate {
    match f {
        Family::Debian => {
            let mut files = Vec::new();
            let mut budget = 100_000;
            files_in("/var/cache/apt/archives", 1, &mut files, &mut budget);
            let debs: Vec<_> = files.iter().filter(|p| p.extension().is_some_and(|e| e == "deb")).collect();
            let bytes: u64 = debs.iter().map(|p| size_on_disk(p)).sum();
            if debs.is_empty() { Estimate::nothing("no cached .deb files") } else { Estimate::some(Some(bytes), format!("{} cached .deb files (apt-get clean)", debs.len()), vec![]) }
        }
        Family::Rhel => {
            let (n, bytes) = cached_rpms(&Root::default());
            if n == 0 { Estimate::nothing("no cached package files") } else { Estimate::some(Some(bytes), format!("{n} cached package files (dnf clean packages)"), vec![]) }
        }
        Family::Arch => {
            let bytes = dir_size("/var/cache/pacman/pkg");
            if which("paccache") {
                let saved: u64 = [vec!["paccache", "-d", "-k2"], vec!["paccache", "-d", "-u", "-k0"]]
                    .iter()
                    .filter_map(|a| {
                        let o = run(a);
                        o.out.lines().chain(o.err.lines()).find_map(|l| l.split("disk space saved:").nth(1).map(|s| s.trim().trim_end_matches(')').to_string())).and_then(|s| parse_size(&s))
                    })
                    .sum();
                if saved == 0 { Estimate::nothing(format!("cache uses {}; nothing beyond the newest 2 versions", fmt_bytes(bytes))) } else { Estimate::some(Some(saved), format!("paccache keeps the newest 2 versions of installed packages (cache: {})", fmt_bytes(bytes)), vec![]) }
            } else {
                Estimate::some(None, format!("cache uses {}; install pacman-contrib for paccache, otherwise pacman -Sc removes packages that aren't installed", fmt_bytes(bytes)), vec![])
            }
        }
        Family::Other => Estimate::unavailable("unsupported family"),
    }
}

/// The package files dnf keeps, how many and their size: dnf 4 in /var/cache/dnf, dnf5 in
/// /var/cache/libdnf5 (dnf5.conf(5), system_cachedir), each repository's in its packages folder. The
/// metadata beside them stays: `dnf clean packages` doesn't remove it.
fn cached_rpms(root: &Root) -> (usize, u64) {
    let mut files = Vec::new();
    let mut budget = 200_000;
    for d in ["/var/cache/dnf", "/var/cache/libdnf5"] {
        files_in(&root.p(d).to_string_lossy(), 2, &mut files, &mut budget);
    }
    files.retain(|p| p.extension().is_some_and(|e| e == "rpm"));
    (files.len(), files.iter().map(|p| size_on_disk(p)).sum())
}

/// What `apt-get autoremove` would remove, from its simulation's `Remv PACKAGE` lines.
fn apt_autoremove_list() -> Vec<String> {
    run(&["apt-get", "-s", "autoremove"]).out.lines().filter_map(|l| l.strip_prefix("Remv ")).filter_map(|l| l.split_whitespace().next()).map(sanitize).collect()
}

/// Packages nothing needs any more: apt's autoremove list, `dnf repoquery --unneeded` (slow:
/// it can refresh metadata, so 3 minutes), or pacman's unrequired dependencies (-Qdtq).
fn orphan_list(f: Family) -> Result<Vec<String>, String> {
    match f {
        Family::Debian => Ok(apt_autoremove_list()),
        Family::Rhel => {
            let o = run_timeout(&["dnf", "-q", "repoquery", "--unneeded"], Duration::from_secs(180));
            if o.ok() { Ok(o.out.lines().filter(|l| !l.trim().is_empty()).map(sanitize).collect()) } else { Err(o.reason()) }
        }
        Family::Arch => {
            let o = run(&["pacman", "-Qdtq"]);
            // exit 1 with no output means no orphans
            Ok(o.out.lines().filter(|l| !l.trim().is_empty()).map(sanitize).collect())
        }
        Family::Other => Err("unsupported family".into()),
    }
}

/// Unused packages, with their size on Debian (Installed-Size is in KiB).
fn est_orphans(f: Family) -> Estimate {
    match orphan_list(f) {
        Err(e) => Estimate::unavailable(e),
        Ok(v) if v.is_empty() => Estimate::nothing("no unused packages"),
        Ok(v) => {
            let bytes = if f == Family::Debian {
                let mut argv = vec!["dpkg-query", "-W", "-f", "${Installed-Size}\n"];
                argv.extend(v.iter().map(String::as_str));
                Some(run(&argv).out.lines().filter_map(|l| l.trim().parse::<u64>().ok()).sum::<u64>() * 1024)
            } else {
                None
            };
            Estimate::some(bytes, format!("{} package(s)", v.len()), v)
        }
    }
}

/// RHEL: every installed version of the install-only packages (kernels) but the newest.
fn est_old_kernels(f: Family) -> Estimate {
    match f {
        Family::Rhel => {
            let o = run_timeout(&["dnf", "-q", "repoquery", "--installonly", "--latest-limit=-1"], Duration::from_secs(180));
            if !o.ok() {
                return Estimate::unavailable(o.reason());
            }
            let v: Vec<String> = o.out.lines().filter(|l| !l.trim().is_empty()).map(sanitize).collect();
            if v.is_empty() { Estimate::nothing("only the newest kernel is installed") } else { Estimate::some(None, format!("{} old kernel package(s) (the running kernel is kept)", v.len()), v) }
        }
        Family::Debian => Estimate::unavailable("part of 'Unused packages' (apt keeps the running and the previous kernel)"),
        _ => Estimate::unavailable("one kernel per package on this family"),
    }
}

/// The files in /var/log/journal and its machine-id directory.
fn journal_files() -> Vec<std::path::PathBuf> {
    let mut v = Vec::new();
    let mut budget = 50_000;
    files_in("/var/log/journal", 1, &mut v, &mut budget);
    v
}

/// Archived journal files (named NAME@...) not touched for 4 weeks, which is what
/// `journalctl --vacuum-time=4weeks` removes.
fn est_journal() -> Estimate {
    if !which("journalctl") {
        return Estimate::unavailable("no systemd journal");
    }
    let usage = run(&["journalctl", "--disk-usage"]);
    let total = usage.out.split("take up ").nth(1).and_then(|s| s.split(" in ").next()).unwrap_or("?").to_string();
    let old: Vec<_> = journal_files().into_iter().filter(|p| p.to_string_lossy().contains('@') && older_than(p, Duration::from_secs(28 * 86400))).collect();
    let bytes: u64 = old.iter().map(|p| size_on_disk(p)).sum();
    if old.is_empty() {
        Estimate::nothing(format!("journal uses {total}; nothing older than 4 weeks"))
    } else {
        Estimate::some(Some(bytes), format!("{} archived file(s) older than 4 weeks (journal total {total})", old.len()), vec![])
    }
}

/// The journal beyond 500 MB: what `journalctl --disk-usage` reports, less 500 MB.
fn est_journal_size() -> Estimate {
    if !which("journalctl") {
        return Estimate::unavailable("no systemd journal");
    }
    let usage = run(&["journalctl", "--disk-usage"]);
    // the line reads "Archived and active journals take up 1.2G in the file system.": the size
    // sits between "take up " and " in "
    let total_s = usage.out.split("take up ").nth(1).and_then(|s| s.split(" in ").next()).unwrap_or("").to_string();
    match parse_size(&total_s) {
        Some(total) if total > JOURNAL_CAP => Estimate::some(Some(total - JOURNAL_CAP), format!("journal uses {total_s}; vacuum to 500 MB"), vec![]),
        Some(_) => Estimate::nothing(format!("journal uses {total_s}, under 500 MB")),
        None => Estimate::unavailable("journalctl --disk-usage gave no size"),
    }
}

/// 500 MB: the cap journal-size vacuums to.
const JOURNAL_CAP: u64 = 500 * 1024 * 1024;

/// A removed Debian package that left its settings behind (dpkg state rc).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Removed {
    /// Its name as dpkg takes it, with :ARCH where it has one.
    pub name: String,
    /// The files purging it removes, those that are there.
    pub files: Vec<String>,
    /// Why it is left alone: its purge could remove more than settings, or something that can't be
    /// saved. None: purging removes `files` and the package's record.
    pub keep: Option<String>,
}

/// Each package with its state, then its configuration files, one a line after a space
/// (dpkg-query(1)).
const DPKG_QUERY: [&str; 4] = ["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${binary:Package}\n${Conffiles}\n"];

/// Packages in dpkg state rc (removed, configuration files left), and those files.
fn dpkg_rc() -> Vec<Removed> {
    removed_packages(&Root::default(), &run(&DPKG_QUERY).out)
}

/// What a purge of each removed package in `DPKG_QUERY`'s output would remove: its configuration
/// files as dpkg's database lists them (dpkg deletes the package's own .conffiles list when it is
/// removed), the copies dpkg takes with them, and what its postrm script removes.
fn removed_packages(root: &Root, out: &str) -> Vec<Removed> {
    let mut all: Vec<(bool, &str, Vec<&str>)> = Vec::new();
    for l in out.lines() {
        if let Some((state, name)) = l.split_once('\t') {
            all.push((state.starts_with("rc"), name.trim(), Vec::new()));
        } else if let (Some(p), Some(f)) = (all.last_mut(), l.strip_prefix(' ').and_then(|r| r.split(' ').next()).filter(|f| f.starts_with('/'))) {
            p.2.push(f);
        }
    }
    // a file an installed package has taken over is that package's now
    let taken: HashMap<&str, &str> = all.iter().filter(|p| !p.0).flat_map(|p| p.2.iter().map(|f| (*f, p.1))).collect();
    all.iter()
        .filter(|p| p.0)
        .map(|(_, name, conffiles)| {
            let (files, keep) = match purge_files(root, name, conffiles, &taken) {
                Ok(f) => (f, None),
                Err(why) => (Vec::new(), Some(why)),
            };
            Removed { name: sanitize(name), files, keep }
        })
        .collect()
}

/// The files that purging `name` removes, or why it is left alone.
fn purge_files(root: &Root, name: &str, conffiles: &[&str], taken: &HashMap<&str, &str>) -> Result<Vec<String>, String> {
    if name.is_empty() || name.starts_with('-') || !name.chars().all(|c| c.is_ascii_alphanumeric() || "+-.:".contains(c)) {
        return Err("an unexpected package name".into());
    }
    let mut files = std::collections::BTreeSet::new();
    let script = format!("/var/lib/dpkg/info/{name}.postrm");
    if root.exists(&script) {
        let text = root.read(&script).map_err(|e| format!("its purge script can't be read ({e})"))?;
        files.extend(purge::removes(&String::from_utf8_lossy(&text)).map_err(|why| format!("its purge script {why}"))?);
    }
    for f in conffiles {
        if let Some(other) = taken.get(f) {
            return Err(format!("{f} belongs to {other} now"));
        }
        let (dir, base) = f.rsplit_once('/').unwrap_or(("", f));
        files.insert(f.to_string());
        files.extend(root.list(dir).into_iter().filter(|n| dpkg_copy(n, base)).map(|n| format!("{dir}/{n}")));
    }
    files.retain(|f| root.exists(f));
    // a link would be saved as what it leads to, and a purge follows it as well
    if let Some(f) = files.iter().find(|f| !std::fs::symlink_metadata(root.p(f)).is_ok_and(|m| m.is_file())) {
        return Err(format!("{f} isn't a plain file, so it can't be saved for a rollback"));
    }
    Ok(files.into_iter().collect())
}

/// Whether `name` is a copy of configuration file `base` that dpkg removes with it
/// (removal_bulk_remove_configfiles in dpkg's src/main/remove.c, REMOVECONFFEXTS).
fn dpkg_copy(name: &str, base: &str) -> bool {
    if name.strip_prefix('#').and_then(|r| r.strip_suffix('#')) == Some(base) {
        return true;
    }
    let Some(ext) = name.strip_prefix(base) else { return false };
    matches!(ext, "~" | ".bak" | "%" | ".dpkg-tmp" | ".dpkg-new" | ".dpkg-old" | ".dpkg-dist") || ext.len() > 1 && ext.strip_prefix('~').and_then(|r| r.strip_suffix('~')).is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))
}

/// The packages a purge leaves alone, each with why: "postgresql-17 (its purge script asks ...)".
fn left_alone(v: &[Removed]) -> String {
    v.iter().filter_map(|r| r.keep.as_ref().map(|k| format!("{} ({k})", r.name))).collect::<Vec<_>>().join("; ")
}

/// Settings files that removed Debian packages left behind (dpkg state rc), and their size.
fn est_dpkg_configs(f: Family) -> Estimate {
    match f {
        // rpm and pacman keep a removed package's changed settings under another name instead:
        // rpm(8) as FILE.rpmsave, pacman(8) as FILE.pacsave (and FILE.rpmnew/.pacnew on upgrade)
        Family::Rhel => return Estimate::unavailable("Debian and Ubuntu only: rpm keeps a removed package's changed settings as FILE.rpmsave"),
        Family::Arch => return Estimate::unavailable("Debian and Ubuntu only: pacman keeps a removed package's changed settings as FILE.pacsave"),
        _ if f != Family::Debian || !which("dpkg-query") => return Estimate::unavailable("Debian and Ubuntu only (dpkg)"),
        _ => {}
    }
    let v = dpkg_rc();
    if v.is_empty() {
        return Estimate::nothing("no removed package left settings behind");
    }
    let go = v.iter().filter(|p| p.keep.is_none()).count();
    if go == 0 {
        return Estimate::nothing(format!("{} removed package(s) left alone: {}", v.len(), left_alone(&v)));
    }
    let bytes: u64 = v.iter().flat_map(|p| p.files.iter()).map(|f| size_on_disk(Path::new(f))).sum();
    let items = v.iter().map(|p| p.keep.as_ref().map_or_else(|| format!("{} ({} file(s))", p.name, p.files.len()), |k| format!("{}: left alone, {k}", p.name))).collect();
    let left = if go < v.len() { format!(", {} more left alone", v.len() - go) } else { String::new() };
    Estimate::some(Some(bytes), format!("{go} removed package(s) with settings left{left}"), items)
}

/// Runtimes and extensions no installed Flatpak app uses; no size, as flatpak has no dry run
/// for --unused.
fn est_flatpak() -> Estimate {
    if !which("flatpak") {
        return Estimate::unavailable("flatpak not installed");
    }
    // flatpak has no dry run for --unused: its own prompt lists what goes
    Estimate::some(None, "flatpak uninstall --unused removes runtimes no app uses (it lists them first)", vec![])
}

/// The users' homes to look in: root's, and each account with a uid of 1000 or more whose home
/// exists (from /etc/passwd).
pub fn homes() -> Vec<(String, String)> {
    let mut v = vec![("root".to_string(), "/root".to_string())];
    for l in std::fs::read_to_string("/etc/passwd").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 7
            && f[2].parse::<u32>().is_ok_and(|u| (1000..65534).contains(&u))
            && f[5].starts_with('/')
            && Path::new(f[5]).is_dir()
        {
            v.push((f[0].to_string(), f[5].to_string()));
        }
    }
    v
}

/// The directories a per-user task empties, under a home.
fn user_dirs(id: &str) -> &'static [&'static str] {
    match id {
        "thumbnails" => &[".cache/thumbnails"],
        "dev-caches" => &[".cache/pip", ".npm/_cacache", ".cache/yarn", ".cache/go-build", ".cargo/registry/cache", ".cargo/registry/src"],
        "trash" => &[".local/share/Trash/files", ".local/share/Trash/info"],
        _ => &[],
    }
}

/// Each user's directories for a per-user task that exist and hold something: (user, path, bytes).
fn user_targets(id: &str) -> Vec<(String, String, u64)> {
    let mut v = Vec::new();
    for (user, home) in homes() {
        for d in user_dirs(id) {
            let p = format!("{home}/{d}");
            // a link in its place is never followed: the user could point it anywhere
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                let b = dir_size(&p);
                if b > 0 {
                    v.push((user.clone(), p, b));
                }
            }
        }
    }
    v
}

/// What per-user task `id` would empty, summed over every user's home.
fn est_user_dirs(id: &str) -> Estimate {
    let v = user_targets(id);
    if v.is_empty() {
        return Estimate::nothing("nothing in the users' homes");
    }
    let bytes = v.iter().map(|(_, _, b)| b).sum();
    Estimate::some(Some(bytes), format!("{} folder(s) in {} home(s)", v.len(), v.iter().map(|(u, _, _)| u).collect::<std::collections::BTreeSet<_>>().len()), v.iter().map(|(_, p, b)| format!("{p} ({})", fmt_bytes(*b))).collect())
}

/// Ages set in tmpfiles.d for /tmp and /var/tmp, from `systemd-tmpfiles --cat-config`.
pub fn tmp_ages(cat: &str) -> BTreeMap<String, Duration> {
    let mut m = BTreeMap::new();
    // TYPE PATH MODE USER GROUP AGE ARGUMENT (tmpfiles.d(5)); type modifiers such as ! or - are
    // dropped, and a leading ~ on the age (children only) too. Ages use systemd's units;
    // parse_num reads the common ones (s, m, h, d, w).
    for l in cat.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 6 && matches!(f[0].trim_end_matches(['!', '-', '=', '~', '^', '+']), "d" | "D" | "q" | "Q" | "v" | "e") && matches!(f[1], "/tmp" | "/var/tmp")
            && let Some(secs) = crate::security::parse_num(f[5].trim_start_matches('~'))
                && secs > 0
            {
                m.insert(f[1].to_string(), Duration::from_secs(secs as u64));
            }
    }
    m
}

/// What `systemd-tmpfiles --clean` would remove from /tmp and /var/tmp, by their ages.
fn est_tmp() -> Estimate {
    if !which("systemd-tmpfiles") {
        return Estimate::unavailable("systemd-tmpfiles not found");
    }
    let ages = tmp_ages(&run(&["systemd-tmpfiles", "--cat-config"]).out);
    if ages.is_empty() {
        return Estimate::nothing("tmpfiles.d sets no age limit for /tmp or /var/tmp (they're cleared at boot instead)");
    }
    let (mut bytes, mut count) = (0u64, 0usize);
    for (dir, age) in &ages {
        let mut files = Vec::new();
        let mut budget = 200_000;
        files_in(dir, 8, &mut files, &mut budget);
        for p in files.iter().filter(|p| older_than(p, *age)) {
            bytes += size_on_disk(p);
            count += 1;
        }
    }
    let rules = ages.iter().map(|(d, a)| format!("{d} after {}", crate::util::fmt_duration(a.as_secs()))).collect::<Vec<_>>().join(", ");
    if count == 0 { Estimate::nothing(format!("nothing past its age ({rules})")) } else { Estimate::some(Some(bytes), format!("about {count} file(s) past their age ({rules})"), vec![]) }
}

/// systemd-coredump's dumps and apport's crash reports (.crash, .upload, .uploaded), at most
/// 500.
pub fn crash_dumps() -> (Vec<(String, u64)>, usize) {
    let mut files = Vec::new();
    let mut budget = 20_000;
    files_in("/var/lib/systemd/coredump", 0, &mut files, &mut budget);
    let mut crash = Vec::new();
    files_in("/var/crash", 0, &mut crash, &mut budget);
    files.extend(crash.into_iter().filter(|p| p.extension().is_some_and(|e| e == "crash" || e == "upload" || e == "uploaded")));
    named(files)
}

/// The first 500 of these files by name, with their sizes, and how many there are whose names
/// aren't UTF-8: a plan names files as text, so those can't be deleted by it.
fn named(files: Vec<std::path::PathBuf>) -> (Vec<(String, u64)>, usize) {
    let all = files.len();
    let text: Vec<(String, &Path)> = files.iter().filter_map(|p| p.to_str().map(|t| (t.to_string(), p.as_path()))).collect();
    let odd = all - text.len();
    (text.into_iter().take(500).map(|(t, p)| (t, size_on_disk(p))).collect(), odd)
}

/// What is said of the files left out for their names; empty when there are none.
fn odd_names(n: usize) -> String {
    if n == 0 { String::new() } else { format!("{n} file(s) left alone: their names aren't UTF-8 text (delete them by hand)") }
}

/// logrotate leftovers: compressed (.gz .xz .bz2 .zst), numbered (.1) or dated (-20251110).
#[cfg(test)]
pub fn is_rotated(name: &str) -> bool {
    rotated_from(name).is_some()
}

/// The name of the log a rotated file was made from: logrotate adds .1 and so on, or with dateext
/// -20251110, then the compression's extension (logrotate.conf(5)).
fn rotated_from(name: &str) -> Option<&str> {
    let base = [".gz", ".xz", ".bz2", ".zst"].iter().find_map(|e| name.strip_suffix(e)).unwrap_or(name);
    let count = |s: &str, sep: char, len: std::ops::RangeInclusive<usize>| s.rsplit_once(sep).filter(|(log, n)| !log.is_empty() && len.contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit())).map(|(log, _)| log.len());
    match count(base, '.', 1..=3).or_else(|| count(base, '-', 8..=8)) {
        Some(n) => Some(&base[..n]),
        None => (base.len() != name.len()).then_some(base),
    }
}

/// Whether logrotate made this file: the log it is named after is there, or was a .log. A number at
/// the end says nothing by itself: Samba writes a log per client, log.192.168.1.10.
fn from_logrotate(p: &Path) -> bool {
    let log = p.file_name().and_then(|n| rotated_from(n.to_str()?));
    log.is_some_and(|l| l.ends_with(".log") || p.with_file_name(l).symlink_metadata().is_ok_and(|m| m.is_file()))
}

/// Rotated logs under /var/log (three levels) older than 30 days, at most 500; the journal
/// has its own task.
pub fn rotated_logs() -> (Vec<(String, u64)>, usize) {
    let mut files = Vec::new();
    let mut budget = 50_000;
    files_in("/var/log", 3, &mut files, &mut budget);
    named(files
        .into_iter()
        .filter(|p| !p.starts_with("/var/log/journal"))
        .filter(|p| from_logrotate(p))
        .filter(|p| older_than(p, Duration::from_secs(30 * 86400)))
        .collect())
}

/// An estimate from a list of files and their sizes, and how many were left out for their names.
fn list_estimate((v, odd): (Vec<(String, u64)>, usize), what: &str) -> Estimate {
    let left = if odd > 0 { format!("; {}", odd_names(odd)) } else { String::new() };
    if v.is_empty() {
        return Estimate::nothing(format!("no {what}s{left}"));
    }
    let bytes = v.iter().map(|(_, b)| b).sum();
    Estimate::some(Some(bytes), format!("{} {what}(s){left}", v.len()), v.into_iter().map(|(p, b)| format!("{}  ({})", sanitize(&p), fmt_bytes(b))).collect())
}

/// docker or podman, whichever is installed and has its daemon (or service) answering.
fn container_tool() -> Option<&'static str> {
    ["docker", "podman"].into_iter().find(|t| which(t) && run(&[t, "info"]).ok())
}

/// What `system prune` would reclaim; volumes don't count, prune keeps them.
fn est_containers() -> Estimate {
    let Some(tool) = container_tool() else { return Estimate::unavailable("no running docker or podman") };
    let o = run(&[tool, "system", "df", "--format", "{{.Type}}\t{{.Reclaimable}}"]);
    if !o.ok() {
        return Estimate::unavailable(o.reason());
    }
    // Docker's -v says what each image holds alone; Podman takes no --format with -v, and gives the
    // images' whole sizes, layers they share with others included
    let alone = run(&[tool, "system", "df", "-v", "--format", "{{json .Images}}"]);
    let dangling = dangling_bytes(&alone.out).unwrap_or_else(|| run(&[tool, "images", "-f", "dangling=true", "--format", "{{.Size}}"]).out.lines().filter_map(parse_size).sum());
    containers_estimate(tool, &o.out, dangling, &stopped_containers(tool))
}

/// The containers a prune deletes: every one that isn't running, paused or restarting.
fn stopped_containers(tool: &str) -> Vec<String> {
    stopped(&run(&[tool, "ps", "-a", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"]).out)
}

/// The stopped ones of `ps -a`'s rows (name, image, status), as "name (image, status)".
fn stopped(ps: &str) -> Vec<String> {
    ps.lines()
        .filter_map(|l| {
            let mut f = l.splitn(3, '\t');
            let (name, image, status) = (f.next()?, f.next()?, f.next()?);
            ["Exited", "Created", "Dead", "Stopped"].iter().any(|s| status.starts_with(s)).then(|| sanitize(&format!("{name} ({image}, {status})")))
        })
        .collect()
}

/// `system prune`, naming the containers it deletes: what was written in one is gone with it.
fn prune_plan(mut p: Plan, tool: &str, stopped: &[String]) -> Plan {
    p.notes.push(match stopped {
        [] => "no container is stopped now; one that stops before this runs is deleted too".into(),
        v => format!("deletes {} stopped container(s): {}", v.len(), v.join(", ")),
    });
    p.steps.push(Step::run(&[tool, "system", "prune", "-f"]));
    p
}

/// What the dangling images (no name, no container) hold that no other image does, from the images
/// of `docker system df -v` as JSON; None when it isn't that.
fn dangling_bytes(json: &str) -> Option<u64> {
    let v: Vec<serde_json::Value> = serde_json::from_str(json.trim()).ok()?;
    let is = |i: &serde_json::Value, k: &str, x: &str| i.get(k).and_then(|s| s.as_str()) == Some(x);
    Some(v.iter().filter(|i| is(i, "Repository", "<none>") && is(i, "Containers", "0")).filter_map(|i| parse_size(i.get("UniqueSize")?.as_str()?)).sum())
}

/// The estimate from `system df`'s rows (type, reclaimable), the size of the dangling images and the
/// stopped containers: df calls every image without a container reclaimable, but prune keeps the ones
/// with a name.
fn containers_estimate(tool: &str, df: &str, dangling: u64, stopped: &[String]) -> Estimate {
    let mut items = Vec::new();
    let mut total = 0u64;
    for l in df.lines() {
        if let Some((ty, rec)) = l.split_once('\t') {
            if ty.eq_ignore_ascii_case("images") {
                total += dangling;
                items.push(format!("Images: {} in dangling ones (of {} in images no container uses; those with a name are kept)", fmt_bytes(dangling), sanitize(rec)));
                continue;
            }
            let b = parse_size(rec).unwrap_or(0);
            // volumes aren't pruned without --volumes
            if !ty.eq_ignore_ascii_case("local volumes") && !ty.eq_ignore_ascii_case("volumes") {
                total += b;
            }
            items.push(format!("{}: {} reclaimable", sanitize(ty), sanitize(rec)));
        }
    }
    // counted apart from the bytes: a container nothing was written in takes none, and is deleted
    if !stopped.is_empty() {
        items.extend(stopped.iter().map(|c| format!("Deletes {c}")));
        return Estimate::some(Some(total), format!("{tool} system prune, with {} stopped container(s) (images and volumes in use are kept)", stopped.len()), items);
    }
    if total == 0 { Estimate::nothing(format!("{tool}: nothing to prune")) } else { Estimate::some(Some(total), format!("{tool} system prune (images and volumes in use are kept)"), items) }
}

/// Old snap revisions (name, revision): snap keeps them for rollback.
fn snap_disabled() -> Vec<(String, String)> {
    old_revisions(&run(&["snap", "list", "--all"]).out)
}

/// The revisions `snap list --all` marks disabled, of the snaps that have another one in use. A
/// snap that was turned off has no active revision: which of its revisions is the current one isn't
/// shown, and removing the only one removes the snap and its data, so none of them is offered.
fn old_revisions(out: &str) -> Vec<(String, String)> {
    // columns: Name Version Rev Tracking Publisher Notes; Notes is a comma list ("disabled",
    // "base,disabled")
    let rows: Vec<(&str, &str, bool)> = out
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some((*f.first()?, *f.get(2)?, f.last()?.split(',').any(|x| x == "disabled")))
        })
        .collect();
    rows.iter().filter(|(n, _, off)| *off && rows.iter().any(|(m, _, off)| m == n && !off)).map(|(n, r, _)| (sanitize(n), sanitize(r))).collect()
}

/// Disabled snap revisions, with the size of their .snap files.
fn est_snaps() -> Estimate {
    if !which("snap") {
        return Estimate::unavailable("snap not installed");
    }
    let v = snap_disabled();
    if v.is_empty() {
        return Estimate::nothing("no disabled snap revisions");
    }
    let bytes = v.iter().map(|(n, r)| size_on_disk(Path::new(&format!("/var/lib/snapd/snaps/{n}_{r}.snap")))).sum();
    Estimate::some(Some(bytes), format!("{} disabled revision(s)", v.len()), v.iter().map(|(n, r)| format!("{n} revision {r}")).collect())
}

// ------------------------------------------------------------------------------- plans

/// The plan for a task: the distribution's own tool, or for crash dumps and rotated logs a
/// delete step per file, so the preview lists every file. None of it can be rolled back.
pub fn plan(t: &Task, f: Family) -> Result<Plan, String> {
    let mut p = Plan::new(format!("Clean up: {}", t.title), format!("cleanup:{}", t.id));
    match t.id {
        "pkg-cache" => match f {
            Family::Debian => p.steps.push(Step::run(&["apt-get", "clean"])),
            Family::Rhel => p.steps.push(Step::run(&["dnf", "clean", "packages"])),
            Family::Arch if which("paccache") => {
                p.steps.push(Step::run(&["paccache", "-r", "-k2"]));
                p.steps.push(Step::run(&["paccache", "-r", "-u", "-k0"]));
            }
            Family::Arch => p.steps.push(Step::run(&["pacman", "-Sc", "--noconfirm"])),
            Family::Other => return Err("unsupported family".into()),
        },
        "orphans" => {
            let list = orphan_list(f)?;
            if list.is_empty() {
                return Err("no unused packages".into());
            }
            match f {
                Family::Debian => p.steps.push(Step::run(&["apt-get", "-y", "autoremove"])),
                Family::Rhel => p.steps.push(Step::run(&["dnf", "-y", "autoremove"])),
                _ => {
                    let mut a = owned(&["pacman", "-Rns", "--noconfirm"]);
                    a.extend(list.iter().cloned());
                    p.steps.push(Step::Run { argv: a, undo: None });
                }
            }
            p.notes.push(format!("removes: {}", list.join(", ")));
        }
        "old-kernels" if f == Family::Rhel => p.steps.push(Step::run(&["dnf", "-y", "remove", "--oldinstallonly"])),
        // --vacuum-time removes archived files only, never the active ones (journalctl(1))
        "journal" => p.steps.push(Step::run(&["journalctl", "--vacuum-time=4weeks"])),
        "tmp" => p.steps.push(Step::run(&["systemd-tmpfiles", "--clean"])),
        "crash-dumps" | "rotated-logs" => {
            let (files, odd) = if t.id == "crash-dumps" { crash_dumps() } else { rotated_logs() };
            if files.is_empty() {
                return Err("nothing to remove".into());
            }
            p.steps.extend(files.into_iter().map(|(path, _)| Step::Delete { path }));
            if odd > 0 {
                p.notes.push(odd_names(odd));
            }
        }
        "containers" => {
            let tool = container_tool().ok_or("no running docker or podman")?;
            p = prune_plan(p, tool, &stopped_containers(tool));
        }
        "snap-revisions" => {
            let v = snap_disabled();
            if v.is_empty() {
                return Err("no disabled snap revisions".into());
            }
            for (n, r) in v {
                p.steps.push(Step::run(&["snap", "remove", &n, &format!("--revision={r}")]));
            }
        }
        "journal-size" => p.steps.push(Step::run(&["journalctl", "--vacuum-size=500M"])),
        "dpkg-configs" => {
            purge_plan(&mut p, &dpkg_rc())?;
        }
        "flatpak-unused" => {
            if !which("flatpak") {
                return Err("flatpak not installed".into());
            }
            p.steps.push(Step::run(&["flatpak", "uninstall", "--unused", "-y"]));
        }
        "thumbnails" | "dev-caches" | "trash" => {
            let v = user_targets(t.id);
            if v.is_empty() {
                return Err("nothing in the users' homes".into());
            }
            // Removed as the user who owns the home (runuser), so a link a user put in place can't
            // make root delete anything else; --one-file-system stops at mount points.
            for (user, path, _) in v {
                let argv: Vec<String> = if user == "root" { owned(&["rm", "-rf", "--one-file-system", "--", &path]) } else { owned(&["runuser", "-u", &user, "--", "rm", "-rf", "--one-file-system", "--", &path]) };
                p.steps.push(Step::Run { argv, undo: None });
            }
        }
        _ => return Err("this clean-up doesn't apply here".into()),
    }
    if !t.risk.is_empty() {
        p.notes.insert(0, t.risk.to_string());
    }
    Ok(p)
}

/// The steps that purge removed packages: their settings are saved first, so that a rollback puts
/// them back (dpkg won't list the packages again, but the settings are there for a reinstall to
/// keep).
fn purge_plan(p: &mut Plan, v: &[Removed]) -> Result<(), String> {
    if v.is_empty() {
        return Err("no removed package left settings behind".into());
    }
    let go: Vec<&Removed> = v.iter().filter(|r| r.keep.is_none()).collect();
    if go.is_empty() {
        return Err(format!("every removed package is left alone: {}", left_alone(v)));
    }
    p.steps.extend(go.iter().flat_map(|r| r.files.iter()).map(|f| Step::Snapshot { path: f.clone() }));
    let mut a = owned(&["dpkg", "--purge"]);
    a.extend(go.iter().map(|r| r.name.clone()));
    p.steps.push(Step::Run { argv: a, undo: None });
    p.notes.push(format!("purges: {}", go.iter().map(|r| r.name.as_str()).collect::<Vec<_>>().join(", ")));
    if go.len() < v.len() {
        p.notes.push(format!("left alone: {}. To purge one all the same: dpkg --purge NAME, which can delete its data for good", left_alone(v)));
    }
    Ok(())
}

/// Size parsing, rotated log names and tmpfiles ages.
#[cfg(test)]
mod tests {
    use super::*;

    /// Sizes in the forms docker, journalctl and paccache print.
    #[test]
    fn sizes() {
        assert_eq!(parse_size("1.5G"), Some(1_610_612_736));
        assert_eq!(parse_size("1.2GB (40%)"), Some(1_200_000_000));
        assert_eq!(parse_size("0B"), Some(0));
        assert_eq!(parse_size("512.0 MiB"), Some(536_870_912));
        assert_eq!(parse_size("12.5kB"), Some(12_500));
        assert_eq!(parse_size("lots"), None);
    }

    /// Rotated log names, and current logs whose names merely contain dots or digits.
    #[test]
    fn rotated_names() {
        for n in ["syslog.1", "syslog.2.gz", "messages-20251110", "secure-20251110.gz", "dpkg.log.12.gz", "kern.log.1"] {
            assert!(is_rotated(n), "{n}");
        }
        for n in ["syslog", "auth.log", "boot.log", "lastlog", "Xorg.0.log", "cloud-init.log", "php8.3-fpm.log"] {
            assert!(!is_rotated(n), "{n}");
        }
    }

    /// logrotate names its files after a log, which is still there or was a .log: Samba's logs, one
    /// per client address or name, and the installer's package list aren't rotated logs.
    #[test]
    fn only_files_named_after_a_log_are_rotated_logs() {
        let old = ["/var/log/syslog.1", "/var/log/syslog.2.gz", "/var/log/messages-20251110", "/var/log/gone/app.log.12.gz", "/var/log/gone/error.log-20251110.xz", "/var/log/cups/access_log.120", "/var/log/samba/log.smbd.1", "/var/log/kern.log.gz"];
        let kept = ["/var/log/syslog", "/var/log/messages", "/var/log/cups/access_log", "/var/log/samba/log.smbd", "/var/log/samba/log.192.168.1.10", "/var/log/samba/log.10.0.0.5", "/var/log/samba/log.fileserver", "/var/log/samba/log.fileserver-01", "/var/log/installer/initial-status.gz", "/var/log/app/state-7", "/var/log/app/state", "/var/log/gone/report.3"];
        let files: Vec<(&str, &str)> = old.iter().chain(&kept).map(|f| (*f, "x")).collect();
        let root = tree("rotated", &files);
        let picked = |l: &[&str]| l.iter().filter(|f| from_logrotate(&root.p(f))).map(|f| f.to_string()).collect::<Vec<_>>();
        assert_eq!(picked(&old), old);
        assert_eq!(picked(&kept), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// The new tasks are listed, and each per-user task names its folders.
    #[test]
    fn new_tasks() {
        for id in ["journal-size", "dpkg-configs", "flatpak-unused", "thumbnails", "dev-caches", "trash"] {
            assert!(task(id).is_some(), "{id}");
        }
        assert!(user_dirs("trash").iter().all(|d| d.starts_with(".local/share/Trash/")));
        // what docs/OPTIONS.md says it empties: pip, npm, yarn, Go build, Cargo registry
        for d in [".cache/pip", ".npm/_cacache", ".cache/yarn", ".cache/go-build", ".cargo/registry/cache"] {
            assert!(user_dirs("dev-caches").contains(&d), "{d}");
            assert!(task("dev-caches").unwrap().why.contains(&format!("~/{d}")), "{d}");
        }
        assert!(task("trash").unwrap().risk.contains("user data"));
        assert!(homes().iter().any(|(u, h)| u == "root" && h == "/root"));
    }

    /// A throwaway root holding these files.
    fn tree(tag: &str, files: &[(&str, &str)]) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-cleanup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    /// Removed packages as dpkg 1.22 leaves them: no .conffiles file, the list is in the status
    /// database. What a purge removes is saved, the copies dpkg takes with a file included
    /// (removal_bulk_remove_configfiles); a package whose purge can do more, and one with something
    /// that can't be saved, are left alone and named; nothing is purged unsaved.
    #[test]
    fn removed_packages_are_purged_only_with_everything_saved() {
        let sh = "#!/bin/sh\nset -e\n";
        let pg = format!("{sh}. /usr/share/debconf/confmodule\ndb_input high postgresql-17/postrm_purge_data\n");
        let (tidy, exim) = (format!("{sh}if [ \"$1\" = purge ]; then rm -f /etc/tidy/made.conf /etc/tidy/gone; fi\n"), format!("{sh}rm -rf /var/spool/exim4\n"));
        let root = tree("purge", &[
            ("/etc/tidy/a.conf", "x=1\n"),
            ("/etc/tidy/a.conf~", "old\n"),
            ("/etc/tidy/a.conf.dpkg-old", "old\n"),
            ("/etc/tidy/a.conf.~12~", "old\n"),
            ("/etc/tidy/a.conf~12~", "old\n"),
            ("/etc/tidy/#a.conf#", "old\n"),
            ("/etc/tidy/a.conf.d", "not dpkg's\n"),
            ("/etc/tidy/made.conf", "made\n"),
            ("/etc/postgresql-common/x", "x\n"),
            ("/etc/shared.conf", "x\n"),
            ("/etc/target.conf", "x\n"),
            ("/var/lib/dpkg/info/tidy:amd64.postrm", &tidy),
            ("/var/lib/dpkg/info/postgresql-17.postrm", &pg),
            ("/var/lib/dpkg/info/exim4-base.postrm", &exim),
        ]);
        std::os::unix::fs::symlink("target.conf", root.p("/etc/linked.conf")).unwrap();
        let out = "ii \tbash\n\n /etc/bash.bashrc 11111111111111111111111111111111\n /etc/shared.conf 1\n\nrc \ttidy:amd64\n\n /etc/tidy/a.conf 22222222222222222222222222222222\n /etc/tidy/gone.conf 2 obsolete\n\nrc \tpostgresql-17\n\n /etc/postgresql-common/x 3\n\nrc \texim4-base\n\nrc \tplain\n\nrc \tsplit\n\n /etc/shared.conf 1 obsolete\n\nrc \tlinks\n\n /etc/linked.conf 1\n\n";
        let v = removed_packages(&root, out);
        let get = |n: &str| v.iter().find(|r| r.name == n).unwrap();
        assert_eq!(get("tidy:amd64").files, ["/etc/tidy/#a.conf#", "/etc/tidy/a.conf", "/etc/tidy/a.conf.dpkg-old", "/etc/tidy/a.conf~", "/etc/tidy/a.conf~12~", "/etc/tidy/made.conf"]);
        assert_eq!((get("tidy:amd64").keep.as_ref(), get("plain").keep.as_ref()), (None, None));
        for (n, why) in [("postgresql-17", "debconf"), ("exim4-base", "rm -r"), ("split", "bash"), ("links", "/etc/linked.conf")] {
            assert!(get(n).keep.as_ref().is_some_and(|k| k.contains(why)), "{n}: {:?}", get(n).keep);
        }
        let mut p = Plan::new("t", "t");
        purge_plan(&mut p, &v).unwrap();
        let saved: Vec<&str> = p.steps.iter().filter_map(|s| if let Step::Snapshot { path } = s { Some(path.as_str()) } else { None }).collect();
        assert_eq!(saved.len(), 6, "{saved:?}");
        assert_eq!(p.steps.last(), Some(&Step::run(&["dpkg", "--purge", "tidy:amd64", "plain"])));
        assert!(p.notes.iter().any(|n| n.starts_with("left alone") && ["postgresql-17", "exim4-base", "split", "links"].iter().all(|x| n.contains(x))), "{:?}", p.notes);
        // nothing that may be purged: no plan, and why
        let only: Vec<Removed> = v.iter().filter(|r| r.keep.is_some()).cloned().collect();
        assert!(purge_plan(&mut Plan::new("t", "t"), &only).unwrap_err().contains("postgresql-17"));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Old revisions of a snap that is in use only: one that was turned off (snap disable) has its
    /// current revision marked disabled too, and removing a snap's last revision removes the snap
    /// with its data (snapd's overlord/snapstate, removeAll).
    #[test]
    fn a_disabled_snap_is_not_an_old_revision() {
        let out = "Name    Version   Rev    Tracking       Publisher   Notes\n\
                   core22  20260101  1900   latest/stable  canonical   base,disabled\n\
                   core22  20260601  2000   latest/stable  canonical   base\n\
                   lxd     5.21.3    31333  5.21/stable    canonical   disabled\n\
                   vlc     3.0.20    3777   latest/stable  videolan    disabled\n\
                   vlc     3.0.21    3800   latest/stable  videolan    disabled\n\
                   lxd_two 5.21.4    31400  5.21/stable    canonical   -\n";
        assert_eq!(old_revisions(out), [("core22".to_string(), "1900".to_string())]);
        assert!(old_revisions("").is_empty());
    }

    /// Anybody can leave a file in /var/crash (mode 1777 with apport), whatever its name: one that
    /// isn't UTF-8 can't be named in a plan, and must not stop the others from being deleted.
    #[test]
    fn a_name_that_is_not_text_is_left_out_and_counted() {
        use std::os::unix::ffi::OsStrExt;
        let root = tree("names", &[("/var/crash/_usr_bin_app.0.crash", "x")]);
        let odd = root.p("/var/crash").join(std::ffi::OsStr::from_bytes(b"\xff.crash"));
        std::fs::write(&odd, "x").unwrap();
        let (v, left) = named(vec![odd, root.p("/var/crash/_usr_bin_app.0.crash")]);
        assert_eq!((v.len(), left), (1, 1));
        assert!(v[0].0.ends_with("/_usr_bin_app.0.crash") && v[0].1 > 0);
        let e = list_estimate((v, left), "crash dump");
        assert!(e.ready && e.detail.contains("1 crash dump(s)") && e.detail.contains("left alone"), "{}", e.detail);
        let e = list_estimate((Vec::new(), 2), "crash dump");
        assert!(!e.ready && e.detail.contains("left alone"), "{}", e.detail);
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// The package files of dnf 4 and dnf5 (/var/cache/libdnf5, dnf5.conf(5) cachedir), not the
    /// metadata beside them, which `dnf clean packages` leaves.
    #[test]
    fn dnf_package_caches() {
        let root = tree("dnf", &[("/var/cache/dnf/baseos-1f2e/packages/a.rpm", "x"), ("/var/cache/dnf/baseos-1f2e/repodata/repomd.xml", "x"), ("/var/cache/libdnf5/fedora-9c1a/packages/b.rpm", "x"), ("/var/cache/libdnf5/updates-77aa/packages/c.rpm", "x"), ("/var/cache/libdnf5/fedora-9c1a/solv/fedora.solv", "x")]);
        let (n, bytes) = cached_rpms(&root);
        assert_eq!(n, 3);
        assert!(bytes >= 3 * 512, "{bytes}");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// `system df` counts every image without a container as reclaimable, `system prune` removes the
    /// dangling ones only: what those hold alone is what is freed (Docker 29's -v output, shortened).
    #[test]
    fn prune_frees_dangling_images_only() {
        let json = r#"[{"Containers":"0","ID":"sha256:981f","Repository":"nginx","SharedSize":"275.9MB","Size":"731MB","Tag":"latest","UniqueSize":"454.7MB"},{"Containers":"0","ID":"sha256:7190","Repository":"<none>","SharedSize":"283.1MB","Size":"287MB","Tag":"<none>","UniqueSize":"4.024MB"},{"Containers":"1","ID":"sha256:fddf","Repository":"<none>","SharedSize":"0B","Size":"182MB","Tag":"<none>","UniqueSize":"182MB"}]"#;
        assert_eq!(dangling_bytes(json), Some(4_024_000));
        assert_eq!(dangling_bytes("Images space usage:\n"), None);
        let df = "Images\t3.126GB (34%)\nContainers\t1.5kB (0%)\nLocal Volumes\t2GB\nBuild Cache\t0B\n";
        let e = containers_estimate("docker", df, 4_024_000, &[]);
        assert_eq!(e.bytes, Some(4_025_500));
        assert!(e.items.iter().any(|i| i.starts_with("Images: ") && i.contains("dangling")), "{:?}", e.items);
        assert!(!containers_estimate("docker", "Images\t3.126GB (34%)\nContainers\t0B\nBuild Cache\t0B\n", 0, &[]).ready, "tagged images are kept: nothing to free");
    }

    /// The stopped containers a prune deletes are named, before it and in its preview, whatever they
    /// take up: with nothing written in them they are 0 bytes, and the estimate said "nothing to
    /// prune" of what it then deleted.
    #[test]
    fn a_prune_names_the_containers_it_deletes() {
        // docker 29, then podman 5
        let ps = "web\tnginx:1.27\tUp 3 hours\nold\tnginx:1.25\tExited (0) 2 weeks ago\nnew\talpine\tCreated\nheld\talpine\tUp 2 days (Paused)\nlooping\talpine\tRestarting (1) 5 seconds ago\nstuck\talpine\tDead\n";
        assert_eq!(stopped(ps), ["old (nginx:1.25, Exited (0) 2 weeks ago)", "new (alpine, Created)", "stuck (alpine, Dead)"]);
        assert_eq!(stopped("a\tlocalhost/x:latest\tExited (137) 3 minutes ago\nb\ty\tUp 3 minutes ago\nc\ty\tInitialized\n"), ["a (localhost/x:latest, Exited (137) 3 minutes ago)"]);
        let df = "Images\t0B\nContainers\t0B\nBuild Cache\t0B\n";
        let e = containers_estimate("docker", df, 0, &stopped(ps));
        assert!(e.ready && e.detail.contains("3 stopped container(s)"), "{} {}", e.ready, e.detail);
        assert!(e.items.iter().any(|i| i.contains("old (nginx:1.25")), "{:?}", e.items);
        assert!(!containers_estimate("docker", df, 0, &[]).ready);
        let p = prune_plan(Plan::new("t", "t"), "docker", &stopped(ps));
        assert!(p.notes.iter().any(|n| n.contains("old (nginx:1.25") && n.contains("stuck (alpine")), "{:?}", p.notes);
        let p = prune_plan(Plan::new("t", "t"), "podman", &[]);
        assert!(p.notes.iter().any(|n| n.contains("no container is stopped")), "{:?}", p.notes);
    }

    /// Ages from tmpfiles.d lines; the last rule for a path wins, and - means no age.
    #[test]
    fn tmpfiles_ages() {
        let cat = "# /usr/lib/tmpfiles.d/tmp.conf\nD /tmp 1777 root root -\nq /var/tmp 1777 root root 30d\n# fedora\nq /tmp 1777 root root 10d\n";
        let a = tmp_ages(cat);
        assert_eq!(a.get("/var/tmp"), Some(&Duration::from_secs(30 * 86400)));
        assert_eq!(a.get("/tmp"), Some(&Duration::from_secs(10 * 86400)));
        assert!(tmp_ages("D /tmp 1777 root root -\n").is_empty());
    }
}
