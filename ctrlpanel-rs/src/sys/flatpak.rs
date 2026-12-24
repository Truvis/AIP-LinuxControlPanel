// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Flatpak: remotes (the repositories apps come from) and installed apps and runtimes, read with
//! `flatpak remotes` and `flatpak list` (tab-separated `--columns` output when not on a
//! terminal), and changed with `flatpak remote-add`, `remote-delete`, `install`, `uninstall` and
//! `update` (flatpak-command-reference: https://docs.flatpak.org/en/latest/flatpak-command-reference.html).
//!
//! Changes go to the system-wide installation unless the remote or app is in another one (the
//! running user's own, or one named in /etc/flatpak/installations.d).

use serde::Serialize;

use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;

/// Flathub's own instructions (https://docs.flathub.org/docs/for-users/installation).
pub const FLATHUB: (&str, &str) = ("flathub", "https://flathub.org/repo/flathub.flatpakrepo");

/// Where the system-wide installation keeps its remotes and their keys.
const SYSTEM_REPO: &str = "/var/lib/flatpak/repo";

/// One configured remote.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Remote {
    /// Its name (flathub).
    pub name: String,
    /// Its title (Flathub).
    pub title: String,
    /// The repository's URL.
    pub url: String,
    /// The priority: higher is preferred (default 1).
    pub priority: String,
    /// system, user, or an installation's name.
    pub installation: String,
    /// Signatures aren't checked (no-gpg-verify).
    pub unsigned: bool,
    /// Turned off (disabled).
    pub disabled: bool,
}

/// One installed app or runtime, or one a remote offers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Ref {
    /// The ID (org.gnome.TextEditor).
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its version, when it gives one.
    pub version: String,
    /// The branch (stable, 47...).
    pub branch: String,
    /// The remote it came from.
    pub origin: String,
    /// system, user, or an installation's name (empty for what a remote offers).
    pub installation: String,
    /// The installed (or download) size, as flatpak prints it.
    pub size: String,
    /// A runtime rather than an app.
    pub runtime: bool,
    /// For an app: the runtime it runs on (ID/arch/branch).
    pub uses: String,
}

/// What is set up: remotes and installed refs.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// Every remote, disabled ones included.
    pub remotes: Vec<Remote>,
    /// Installed apps, then runtimes.
    pub refs: Vec<Ref>,
    /// The system-wide installation's configuration, which has the remotes' own.
    #[serde(skip)]
    pub config: String,
}

/// The fields of a tab-separated line (flatpak puts a no-break space in sizes: kept as a space).
fn fields(l: &str) -> Vec<String> {
    l.split('\t').map(|f| f.replace(['\u{a0}', '\u{202f}'], " ").trim().to_string()).collect()
}

/// Read the remotes and installed refs; None when flatpak isn't installed.
pub fn read(ctx: &Ctx) -> Option<State> {
    if !ctx.have("flatpak") {
        return None;
    }
    let remotes = ctx
        .cmd(&["flatpak", "remotes", "--show-disabled", "--columns=name,title,url,priority,options"])
        .out
        .lines()
        .map(fields)
        .filter(|f| f.len() >= 5 && !f[0].is_empty())
        .map(|f| {
            let opts: Vec<&str> = f[4].split(',').map(str::trim).collect();
            // the installation is the option that isn't a flag
            let installation = opts.iter().find(|o| !matches!(**o, "no-gpg-verify" | "disabled" | "no-enumerate" | "no-use-for-deps" | "")).map(|o| o.to_string()).unwrap_or_else(|| "system".into());
            Remote { name: f[0].clone(), title: f[1].clone(), url: f[2].clone(), priority: f[3].clone(), installation, unsigned: opts.contains(&"no-gpg-verify"), disabled: opts.contains(&"disabled") }
        })
        .collect();
    let mut refs = Vec::new();
    for (kind, runtime) in [("--app", false), ("--runtime", true)] {
        let o = ctx.cmd(&["flatpak", "list", kind, "--columns=application,name,version,branch,origin,installation,size,runtime"]);
        refs.extend(o.out.lines().map(fields).filter(|f| f.len() >= 7 && !f[0].is_empty()).map(|f| Ref {
            uses: if runtime { String::new() } else { f.get(7).cloned().unwrap_or_default() },
            id: f[0].clone(),
            name: f[1].clone(),
            version: f[2].clone(),
            branch: f[3].clone(),
            origin: f[4].clone(),
            installation: f[5].clone(),
            size: f[6].clone(),
            runtime,
        }));
    }
    Some(State { remotes, refs, config: ctx.file(&format!("{SYSTEM_REPO}/config")).unwrap_or_default() })
}

/// The apps a remote offers (`flatpak remote-ls --app`), from its summary.
pub fn available(ctx: &Ctx, remote: &Remote) -> Result<Vec<Ref>, String> {
    let inst = inst_flag(&remote.installation);
    let o = ctx.cmd(&["flatpak", "remote-ls", &inst, "--app", "--columns=application,name,version,branch,download-size", &remote.name]);
    if !o.ok() {
        // a system remote's summary is refreshed through flatpak's system helper, which a normal
        // user may not start ("Authorization error: The name is not activatable", "Permission
        // denied"): root lists it
        if !ctx.is_root && inst == "--system" {
            return Err(format!("what {} offers needs root to list here (flatpak: {})", remote.name, o.reason()));
        }
        return Err(format!("flatpak remote-ls {}: {}", remote.name, o.reason()));
    }
    Ok(o.out
        .lines()
        .map(fields)
        .filter(|f| f.len() >= 5 && !f[0].is_empty())
        .map(|f| Ref { id: f[0].clone(), name: f[1].clone(), version: f[2].clone(), branch: f[3].clone(), origin: remote.name.clone(), size: f[4].clone(), ..Default::default() })
        .collect())
}

/// The option that selects an installation: --system, --user or --installation=NAME.
fn inst_flag(installation: &str) -> String {
    match installation {
        "" | "system" | "default" => "--system".into(),
        "user" => "--user".into(),
        n => format!("--installation={n}"),
    }
}

/// A remote name flatpak takes: letters, digits, - _ and ., not starting with - or .
pub fn valid_remote(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.starts_with(['-', '.']) && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// An app ID: two or more dot-separated parts of letters, digits, _ and -, none empty or
/// starting with a digit or - (the D-Bus name rules flatpak follows).
pub fn valid_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('.').collect();
    id.len() <= 255 && parts.len() >= 2 && parts.iter().all(|p| !p.is_empty() && !p.starts_with(|c: char| c.is_ascii_digit() || c == '-') && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
}

/// A branch name: letters, digits, - _ and . (empty: the remote's default).
pub fn valid_branch(b: &str) -> bool {
    b.len() <= 64 && !b.starts_with(['-', '.']) && b.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Add a remote to the system-wide installation from a `.flatpakrepo` file or a repository URL
/// (https), or a local repository (a path or file://). Unsigned remotes are refused over the
/// network: anyone on the path could then hand out apps. The undo deletes it again.
pub fn remote_add_plan(st: &State, name: &str, location: &str, unsigned: bool) -> Result<Plan, String> {
    let (name, location) = (name.trim(), location.trim());
    if !valid_remote(name) {
        return Err(format!("{name:?} isn't a remote name: letters, digits, - _ and ., like flathub"));
    }
    if st.remotes.iter().any(|r| r.name == name) {
        return Err(format!("there is already a remote called {name}"));
    }
    let local = location.starts_with('/') || location.starts_with("file:///");
    if !(local || location.starts_with("https://") || location.starts_with("http://")) || location.chars().any(char::is_whitespace) {
        return Err("the location is an https:// URL (a .flatpakrepo file or the repository), or a local repository's path".into());
    }
    if unsigned && !local {
        return Err("only a local repository can be added without signature checks: over the network anyone on the path could hand out apps".into());
    }
    let mut argv = owned(&["flatpak", "remote-add", "--system", "--if-not-exists"]);
    if unsigned {
        argv.push("--no-gpg-verify".into());
    }
    argv.extend([name.to_string(), location.to_string()]);
    let mut plan = Plan::new(format!("Add the Flatpak remote {name}"), "packages").step(Step::Run { argv, undo: Some(owned(&["flatpak", "remote-delete", "--system", name])) });
    if location.starts_with("http://") {
        plan.notes.push("http:// isn't encrypted: the repository's GPG signatures are what protect the apps (a .flatpakrepo over http can carry a forged key)".into());
    }
    if unsigned {
        plan.notes.push("signatures aren't checked for this remote: use it for local test repositories only".into());
    }
    Ok(plan)
}

/// One remote's section of the installation's configuration (a key file, as ostree.repo-config(5)
/// describes), from its header to the next one, without the blank lines after it.
fn section(config: &str, name: &str) -> Option<String> {
    let head = format!("[remote \"{name}\"]");
    let mut lines = config.lines().skip_while(|l| l.trim() != head);
    let first = lines.next()?;
    let body: Vec<&str> = std::iter::once(first).chain(lines.take_while(|l| !l.trim_start().starts_with('['))).collect();
    Some(body.join("\n").trim_end().to_string())
}

/// Adds a section ($2) at the end of a key file ($1), unless it has one of that name already.
const ADD_SECTION: &str = "h=$(printf '%s\\n' \"$2\" | head -n 1); grep -qxF -- \"$h\" \"$1\" || printf '\\n%s\\n' \"$2\" >> \"$1\"";

/// Delete a remote nothing is installed from (flatpak would orphan those apps' updates). Its own
/// section of the configuration and its key are saved first, and a rollback puts those two back:
/// the rest of the configuration is what it is by then, remotes added since included. With nothing
/// changed since, the file is as it was, the order of its remotes too.
pub fn remote_remove_plan(st: &State, name: &str) -> Result<Plan, String> {
    let r = st.remotes.iter().find(|r| r.name == name).ok_or_else(|| format!("there is no remote called {name}"))?;
    let used: Vec<String> = st.refs.iter().filter(|x| x.origin == r.name && x.installation == r.installation).map(|x| x.id.clone()).collect();
    if !used.is_empty() {
        return Err(format!("installed from {name}: {}; remove those first, or they get no updates", used.join(", ")));
    }
    if r.installation != "system" {
        return Err(format!("{name} is in the {} installation: remove it with flatpak {} remote-delete {name}", r.installation, inst_flag(&r.installation)));
    }
    let config = format!("{SYSTEM_REPO}/config");
    let undo = section(&st.config, name).map(|s| owned(&["sh", "-c", ADD_SECTION, "sh", &config, &s]));
    let note = if undo.is_some() { "a rollback puts the remote's configuration and signing key back" } else { "its configuration can't be read here, so a rollback can't bring it back" };
    Ok(Plan::new(format!("Delete the Flatpak remote {name}"), "packages")
        .step(Step::Snapshot { path: format!("{SYSTEM_REPO}/{name}.trustedkeys.gpg") })
        .step(Step::SnapshotExact { path: config })
        .step(Step::Run { argv: owned(&["flatpak", "remote-delete", "--system", name]), undo })
        .note(note))
}

/// Install an app (and the runtime it needs) from a remote. The undo uninstalls the app; a
/// runtime pulled in for it stays until "remove unused runtimes".
pub fn install_plan(st: &State, remote: &str, id: &str, branch: &str) -> Result<Plan, String> {
    let (id, branch) = (id.trim(), branch.trim());
    let r = st.remotes.iter().find(|r| r.name == remote).ok_or_else(|| format!("there is no remote called {remote}: add it first"))?;
    if !valid_id(id) {
        return Err(format!("{id:?} isn't an app ID, like org.gnome.TextEditor"));
    }
    if !valid_branch(branch) {
        return Err(format!("{branch:?} isn't a branch name"));
    }
    if r.disabled {
        return Err(format!("the remote {remote} is disabled"));
    }
    if st.refs.iter().any(|x| x.id == id && !x.runtime && x.installation == r.installation && (branch.is_empty() || x.branch == branch)) {
        return Err(format!("{id} is already installed"));
    }
    let inst = inst_flag(&r.installation);
    let full = if branch.is_empty() { id.to_string() } else { format!("app/{id}//{branch}") };
    let undo_ref = if branch.is_empty() { format!("app/{id}") } else { format!("app/{id}//{branch}") };
    Ok(Plan::new(format!("Install {id} from {remote}"), "packages")
        .step(Step::Run { argv: owned(&["flatpak", "install", &inst, "-y", "--noninteractive", remote, &full]), undo: Some(owned(&["flatpak", "uninstall", &inst, "-y", "--noninteractive", &undo_ref])) })
        .note("the runtime it needs is installed with it, and stays after a rollback (remove unused runtimes with c)"))
}

/// Uninstall an installed app or runtime; the undo installs it again from where it came from
/// (which needs the remote, and the network for a remote one). Its data in users' ~/.var/app
/// stays.
pub fn uninstall_plan(st: &State, r: &Ref) -> Result<Plan, String> {
    if r.runtime {
        // flatpak refuses a runtime an app needs: say which before anything runs
        let needed: Vec<&str> = st.refs.iter().filter(|x| !x.runtime && x.installation == r.installation && x.uses.starts_with(&format!("{}/", r.id)) && x.uses.ends_with(&format!("/{}", r.branch))).map(|x| x.id.as_str()).collect();
        if !needed.is_empty() {
            return Err(format!("{} is needed by {}: remove those first", r.id, needed.join(", ")));
        }
    }
    let inst = inst_flag(&r.installation);
    let kind = if r.runtime { "runtime" } else { "app" };
    let full = format!("{kind}/{}//{}", r.id, r.branch);
    let undo = if r.origin.is_empty() || !st.remotes.iter().any(|x| x.name == r.origin) {
        None
    } else {
        Some(owned(&["flatpak", "install", &inst, "-y", "--noninteractive", &r.origin, &full]))
    };
    let one_way = undo.is_none();
    let mut plan = Plan::new(format!("Remove {} {}", if r.runtime { "the runtime" } else { "the app" }, r.id), "packages").step(Step::Run { argv: owned(&["flatpak", "uninstall", &inst, "-y", "--noninteractive", &full]), undo });
    plan.notes.push(if one_way { format!("its remote {} is gone: a rollback can't install it again", r.origin) } else { format!("a rollback installs it again from {}", r.origin) });
    if !r.runtime {
        plan.notes.push("users' data for it (~/.var/app) stays".into());
    }
    Ok(plan)
}

/// Update every installed app and runtime (system-wide). Not rolled back: flatpak keeps no
/// previous version to go back to.
pub fn update_plan() -> Plan {
    Plan::new("Update Flatpak apps and runtimes", "packages").step(Step::run(&["flatpak", "update", "--system", "-y", "--noninteractive"])).note("updates aren't rolled back automatically (flatpak update --commit=... can go back to a given commit)")
}

/// Remove runtimes no installed app uses any more.
pub fn unused_plan() -> Plan {
    Plan::new("Remove unused Flatpak runtimes", "packages").step(Step::run(&["flatpak", "uninstall", "--system", "--unused", "-y", "--noninteractive"])).note("removed runtimes are downloaded again when an app needs them")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::fsys::Root;

    /// `flatpak remotes` and `flatpak list` as Flatpak 1.16 prints them through a pipe.
    fn ctx() -> Ctx {
        Ctx::fake(
            Root::default(),
            Family::Rhel,
            &[
                ("flatpak remotes --show-disabled --columns=name,title,url,priority,options", 0, "ctest\tctrlpanel test\tfile:///srv/fp/repo\t1\tsystem,no-gpg-verify\nflathub\tFlathub\thttps://dl.flathub.org/repo/\t1\tsystem\nold\tOld\thttps://example.org/repo/\t1\tsystem,disabled\n"),
                ("flatpak list --app --columns=application,name,version,branch,origin,installation,size,runtime", 0, "org.ctrlpanel.Test.Hello\tHello\t\tstable\tctest\tsystem\t1.0\u{a0}kB\torg.ctrlpanel.Test.Platform/x86_64/1\n"),
                ("flatpak list --runtime --columns=application,name,version,branch,origin,installation,size,runtime", 0, "org.ctrlpanel.Test.Platform\tTest platform\t\t1\tctest\tsystem\t1.0\u{a0}kB\n"),
                ("flatpak remote-ls --system --app --columns=application,name,version,branch,download-size flathub", 0, "org.gnome.TextEditor\tText Editor\t47.2\tstable\t2.1\u{a0}MB\n"),
            ],
        )
    }

    /// The remotes with their installation and flags, apps then runtimes, and a remote's apps.
    #[test]
    fn reads_remotes_and_refs() {
        let c = ctx();
        let st = read(&c).unwrap();
        assert_eq!(st.remotes.len(), 3);
        assert_eq!((st.remotes[0].installation.as_str(), st.remotes[0].unsigned, st.remotes[2].disabled), ("system", true, true));
        assert_eq!(st.refs.iter().map(|r| (r.id.as_str(), r.runtime, r.size.as_str())).collect::<Vec<_>>(), [("org.ctrlpanel.Test.Hello", false, "1.0 kB"), ("org.ctrlpanel.Test.Platform", true, "1.0 kB")]);
        let av = available(&c, &st.remotes[1]).unwrap();
        assert_eq!((av[0].id.as_str(), av[0].origin.as_str(), av[0].version.as_str()), ("org.gnome.TextEditor", "flathub", "47.2"));
        assert!(read(&Ctx::fake(Root::default(), Family::Rhel, &[])).is_none(), "no flatpak: nothing to read");
    }

    /// Names, IDs and branches flatpak would take, and those it wouldn't (or that would be read
    /// as an option).
    #[test]
    fn names_are_checked() {
        assert!(valid_remote("flathub") && valid_remote("my-repo_2.x"));
        assert!(!valid_remote("") && !valid_remote("-x") && !valid_remote("a b") && !valid_remote("a/b"));
        assert!(valid_id("org.gnome.TextEditor") && valid_id("com.example.App_2-x"));
        assert!(!valid_id("gedit") && !valid_id("org..x") && !valid_id("org.2x") && !valid_id("-o.x") && !valid_id("org.x;rm"));
        assert!(valid_branch("") && valid_branch("stable") && valid_branch("47") && !valid_branch("--user"));
    }

    /// Adding: the undo deletes; unsigned only for a local repository; duplicates refused.
    #[test]
    fn remote_add() {
        let st = read(&ctx()).unwrap();
        let p = remote_add_plan(&st, "fh", FLATHUB.1, false).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "flatpak remote-add --system --if-not-exists fh https://flathub.org/repo/flathub.flatpakrepo" && u.join(" ") == "flatpak remote-delete --system fh"));
        assert!(remote_add_plan(&st, "flathub", FLATHUB.1, false).unwrap_err().contains("already"));
        assert!(remote_add_plan(&st, "evil", "https://example.org/repo", true).unwrap_err().contains("local"), "no unsigned remote over the network");
        assert!(remote_add_plan(&st, "local", "/srv/repo", true).is_ok());
        assert!(remote_add_plan(&st, "x", "ftp://example.org", false).is_err() && remote_add_plan(&st, "x", "--gpg-import=/etc/shadow", false).is_err());
        assert!(remote_add_plan(&st, "-x", FLATHUB.1, false).is_err());
    }

    /// Deleting: refused while something is installed from it; else its key is saved first, and the
    /// undo has its part of the configuration.
    #[test]
    fn remote_remove() {
        let st = read(&ctx()).unwrap();
        assert!(remote_remove_plan(&st, "ctest").unwrap_err().contains("org.ctrlpanel.Test.Hello"));
        let p = remote_remove_plan(&st, "flathub").unwrap();
        assert!(matches!(&p.steps[0], Step::Snapshot { path } if path == "/var/lib/flatpak/repo/flathub.trustedkeys.gpg"));
        assert!(matches!(&p.steps[1], Step::SnapshotExact { path } if path == "/var/lib/flatpak/repo/config"));
        assert!(matches!(&p.steps[2], Step::Run { argv, undo: None } if argv.join(" ") == "flatpak remote-delete --system flathub"), "no configuration to read here");
        let st = State { config: "[remote \"flathub\"]\nurl=https://dl.flathub.org/repo/\n".into(), ..st };
        let p = remote_remove_plan(&st, "flathub").unwrap();
        assert!(matches!(&p.steps[2], Step::Run { undo: Some(u), .. } if u[4] == "/var/lib/flatpak/repo/config" && u[5] == "[remote \"flathub\"]\nurl=https://dl.flathub.org/repo/"));
        assert!(remote_remove_plan(&st, "nope").is_err());
    }

    /// Bringing a deleted remote back put the whole configuration back as it was then, so the remotes
    /// added since were gone: only its own section goes back, and only while it isn't there.
    #[test]
    fn a_remote_comes_back_alone() {
        let conf = "[core]\nrepo_version=1\nmode=bare-user-only\n\n[remote \"flathub\"]\nurl=https://dl.flathub.org/repo/\nxa.title=Flathub's 100% ${x}\ngpg-verify=true\n\n[remote \"ctest\"]\nurl=file:///srv/fp/repo\n";
        let mut st = read(&ctx()).unwrap();
        st.config = conf.into();
        let p = remote_remove_plan(&st, "flathub").unwrap();
        assert!(!p.steps.iter().any(|s| matches!(s, Step::Snapshot { path } if path.ends_with("/config"))), "{:?}", p.steps);
        let Some(Step::Run { argv, undo: Some(undo) }) = p.steps.last() else { panic!("{:?}", p.steps) };
        assert_eq!(argv.join(" "), "flatpak remote-delete --system flathub");
        // the undo, run on a copy where another remote was added since
        let dir = std::env::temp_dir().join(format!("ctrlpanel-flatpak-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config");
        let since = "[core]\nrepo_version=1\nmode=bare-user-only\n\n[remote \"ctest\"]\nurl=file:///srv/fp/repo\n\n[remote \"new\"]\nurl=https://new.example/\n";
        std::fs::write(&file, since).unwrap();
        let run = || {
            let a: Vec<String> = undo.iter().map(|a| a.replace("/var/lib/flatpak/repo/config", file.to_str().unwrap())).collect();
            assert!(crate::util::run_owned(&a).ok(), "{a:?}");
            std::fs::read_to_string(&file).unwrap()
        };
        let back = format!("{since}\n[remote \"flathub\"]\nurl=https://dl.flathub.org/repo/\nxa.title=Flathub's 100% ${{x}}\ngpg-verify=true\n");
        assert_eq!(run(), back);
        assert_eq!(run(), back, "there already: left as it is");
        let _ = std::fs::remove_dir_all(&dir);
        // its section couldn't be read: one-way, and said so
        st.config.clear();
        let p = remote_remove_plan(&st, "flathub").unwrap();
        assert!(!p.reversible() && p.notes.iter().any(|n| n.contains("can't")), "{:?}", p.notes);
    }

    /// Installing and removing, with the undo of each; the branch when given.
    #[test]
    fn install_and_uninstall() {
        let st = read(&ctx()).unwrap();
        let p = install_plan(&st, "flathub", "org.gnome.TextEditor", "").unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "flatpak install --system -y --noninteractive flathub org.gnome.TextEditor" && u.join(" ") == "flatpak uninstall --system -y --noninteractive app/org.gnome.TextEditor"));
        let b = install_plan(&st, "flathub", "org.gnome.TextEditor", "beta").unwrap();
        assert!(matches!(&b.steps[0], Step::Run { argv, .. } if argv.last().unwrap() == "app/org.gnome.TextEditor//beta"));
        assert!(install_plan(&st, "ctest", "org.ctrlpanel.Test.Hello", "").unwrap_err().contains("already"));
        assert!(install_plan(&st, "old", "org.x.Y", "").unwrap_err().contains("disabled"));
        assert!(install_plan(&st, "nope", "org.x.Y", "").is_err() && install_plan(&st, "flathub", "gedit", "").is_err());
        let u = uninstall_plan(&st, &st.refs[0]).unwrap();
        assert!(matches!(&u.steps[0], Step::Run { argv, undo: Some(un) } if argv.join(" ") == "flatpak uninstall --system -y --noninteractive app/org.ctrlpanel.Test.Hello//stable" && un.join(" ") == "flatpak install --system -y --noninteractive ctest app/org.ctrlpanel.Test.Hello//stable"));
        assert!(uninstall_plan(&st, &st.refs[1]).unwrap_err().contains("needed by org.ctrlpanel.Test.Hello"), "flatpak would refuse: an app runs on it");
        let alone = State { refs: vec![st.refs[1].clone()], ..st.clone() };
        let rt = uninstall_plan(&alone, &alone.refs[0]).unwrap();
        assert!(matches!(&rt.steps[0], Step::Run { argv, .. } if argv.last().unwrap() == "runtime/org.ctrlpanel.Test.Platform//1"));
        let gone = Ref { origin: "removed".into(), ..st.refs[0].clone() };
        assert!(matches!(&uninstall_plan(&st, &gone).unwrap().steps[0], Step::Run { undo: None, .. }), "no remote, no way back");
    }
}
