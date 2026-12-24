// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Shares: the directories this machine serves over NFS and SMB (Samba), and other machines'
//! shares mounted here.
//!
//! NFS (exports(5) and exportfs(8), nfs-utils):
//! - /etc/exports, then /etc/exports.d, where "Only files ending in .exports are considered".
//!   The panel keeps its exports in /etc/exports.d/ctrlpanel.exports and leaves the rest alone.
//! - A line is a path and clients, each followed with no space by its options in parentheses
//!   ("No whitespace is permitted between a client and its option list"). An option list with
//!   no client before it applies to every client, so `/srv host (rw)` gives host the defaults
//!   and everyone else rw: the classic mistake, pointed out.
//! - The defaults are ro, sync, root_squash, secure, no_subtree_check and sec=sys.
//! - exportfs(8) documents no exit status and no dry run. Tested (nfs-utils 2.6.2, Debian 12):
//!   `exportfs -ra` exits 1 on an unknown option ("unknown keyword") or a missing path ("Failed
//!   to stat"), and 0 with advice only (no subtree option given, "No options for ..."), so its
//!   exit status is the check. The panel writes no_subtree_check unless told otherwise: it is the
//!   default since nfs-utils 1.1.0, and exportfs advises naming one.
//!
//! Samba (smb.conf(5), testparm(1), smbpasswd(8), smbcontrol(1), Samba 4.19 to 4.25):
//! - `testparm -s` prints the configuration as loaded, includes followed and defaults left out;
//!   it exits 1 on an error ("Error loading services."). A missing included file is ignored
//!   silently, so the panel writes its shares into smb.conf itself, each between marker lines.
//! - Defaults: read only = yes, guest ok = no, browseable = yes; server min protocol = SMB2_02.
//! - `smbcontrol all reload-config` makes smbd read smb.conf again (connections already open keep
//!   their settings). `smbpasswd -a` sets a user's Samba password; the Unix account must exist.
//! - The service is smbd.service on Debian and Ubuntu (Debian 12 also has smb.service as an alias)
//!   and smb.service on the RHEL family and Arch; Arch ships no smb.conf.
//!
//! Mounts (mount.cifs(8), systemd.mount(5)): an SMB password goes in a root-only credentials file
//! ("preferred over having passwords in plaintext in a shared file, such as /etc/fstab"), and the
//! fstab line gets _netdev, nofail and x-systemd.automount so a missing server neither blocks the
//! boot nor hangs it.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;
use crate::sys::systemd;

/// The panel's NFS exports.
pub const NFS_FILE: &str = "/etc/exports.d/ctrlpanel.exports";
/// Samba's configuration.
pub const SMB_CONF: &str = "/etc/samba/smb.conf";
/// Where the panel keeps SMB mount credentials, root only.
pub const CRED_DIR: &str = "/etc/ctrlpanel/cifs";
/// Samba's password database (PRIVATE_DIR of `smbd -b`).
pub const PASSDB: &str = "/var/lib/samba/private/passdb.tdb";
/// The NFS server's unit everywhere.
pub const NFS_UNIT: &str = "nfs-server.service";
/// The marker lines around a share the panel wrote.
const BEGIN: &str = "# >>> ctrlpanel share ";
const END: &str = "# <<< ctrlpanel share ";
/// The export options the panel accepts (exports(5)), with = for those that take a value.
const NFS_OPTS: [&str; 20] = ["rw", "ro", "sync", "async", "root_squash", "no_root_squash", "all_squash", "no_all_squash", "secure", "insecure", "subtree_check", "no_subtree_check", "wdelay", "no_wdelay", "crossmnt", "nohide", "sec=", "fsid=", "anonuid=", "anongid="];

/// How serious a warning is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Level {
    /// Someone can get in or change things they shouldn't.
    Risk,
    /// It won't work as meant.
    Broken,
    /// Worth knowing.
    Note,
}

/// Something wrong or worth knowing about a share.
#[derive(Clone, Debug, Serialize)]
pub struct Warning {
    pub level: Level,
    /// The share or mount it is about.
    pub about: String,
    pub text: String,
    /// It came from [`apply_health`]: the next check replaces it.
    #[serde(skip)]
    pub health: bool,
}

/// One client of one NFS export.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Export {
    pub path: String,
    /// A host, network, wildcard, @netgroup or * for everyone.
    pub client: String,
    /// As written ("rw,no_root_squash"), empty for the defaults.
    pub options: String,
    /// The file and line that set it.
    pub place: String,
    /// The panel wrote it.
    pub ours: bool,
    /// The kernel exports it now (exportfs -v).
    pub live: bool,
}

impl Export {
    /// The options in force: the defaults overridden by what is written.
    pub fn has(&self, opt: &str) -> bool {
        self.options.split(',').any(|o| o.trim() == opt)
    }

    /// Read-write.
    pub fn rw(&self) -> bool {
        self.has("rw")
    }

    /// Its access in words: "read-write, root squashed".
    pub fn access(&self) -> String {
        let mut v = vec![if self.rw() { "read-write" } else { "read-only" }];
        v.push(if self.has("no_root_squash") {
            "root is root"
        } else if self.has("all_squash") {
            "everyone mapped to nobody"
        } else {
            "root mapped to nobody"
        });
        if self.has("async") {
            v.push("async");
        }
        if self.has("insecure") {
            v.push("any port");
        }
        if let Some(s) = self.options.split(',').find_map(|o| o.trim().strip_prefix("sec=")) {
            v.push(if s.contains("krb5") { "Kerberos" } else { "sec=sys" });
        }
        v.join(", ")
    }
}

/// One Samba share.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Share {
    pub name: String,
    pub path: String,
    pub read_only: bool,
    pub guest_ok: bool,
    pub browseable: bool,
    /// Who may connect (valid users), empty for anyone with a Samba password.
    pub valid_users: String,
    pub comment: String,
    /// Every parameter testparm reports for it.
    pub params: Vec<(String, String)>,
    /// The panel wrote it.
    pub ours: bool,
}

impl Share {
    /// Its access in words.
    pub fn access(&self) -> String {
        let mut v = vec![if self.read_only { "read-only" } else { "read-write" }];
        if self.guest_ok {
            v.push("guests without a password");
        }
        if !self.browseable {
            v.push("hidden");
        }
        v.join(", ")
    }
}

/// Another machine's share mounted here, or set to be.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Mount {
    /// nfs or smb.
    pub kind: String,
    /// host:/path or //host/share.
    pub source: String,
    pub target: String,
    /// As JSON without the password they can hold.
    #[serde(serialize_with = "crate::sys::manage::shown_options")]
    pub options: String,
    /// Mounted now.
    pub mounted: bool,
    /// In /etc/fstab.
    pub fstab: bool,
    /// Its credentials file (SMB), when it has one.
    pub credentials: String,
    /// The panel added it (its credentials file is the panel's).
    pub ours: bool,
    /// Mounted: whether it answered when last checked ([`check_mounts`]); None until then.
    pub answer: Option<crate::sys::storage::Answer>,
    /// When it didn't answer: whether its server's port did (2049 for NFS, 445 for SMB).
    pub server_up: Option<bool>,
}

/// What [`check_mounts`] found for one mounted share: its mount point, whether it answered, and
/// whether its server's port did when it didn't.
pub type Health = (String, crate::sys::storage::Answer, Option<bool>);

/// The host and port a share's server answers on: host:/path or [v6]:/path for NFS (2049),
/// //host/share for SMB (445).
pub fn server_port(kind: &str, source: &str) -> Option<(String, u16)> {
    if kind == "smb" {
        let host = source.trim_start_matches('/').split('/').next()?;
        return (!host.is_empty()).then(|| (host.to_string(), 445));
    }
    let host = if let Some(rest) = source.strip_prefix('[') { rest.split(']').next()? } else { source.split(':').next()? };
    (!host.is_empty() && source.contains(':')).then(|| (host.to_string(), 2049))
}

/// Host:port pairs whose check is still waiting (on a name lookup or a connect): looked at again,
/// they count as not answering at once rather than leave another thread behind the first.
static PORT_WAITING: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Whether something accepts a TCP connection on host:port within `limit`; the name lookup is
/// inside the limit too (a resolver that doesn't answer is a down network as well).
pub fn port_answers(host: &str, port: u16, limit: std::time::Duration) -> bool {
    use std::net::ToSocketAddrs;
    let key = format!("{host}:{port}");
    let lock = || PORT_WAITING.lock().unwrap_or_else(|e| e.into_inner());
    {
        let mut w = lock();
        if w.contains(&key) {
            return false;
        }
        w.push(key.clone());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let (h, k) = (host.to_string(), key.clone());
    let started = std::thread::Builder::new().name("port".into()).spawn(move || {
        let ok = (h.as_str(), port).to_socket_addrs().ok().and_then(|mut a| a.next()).is_some_and(|a| std::net::TcpStream::connect_timeout(&a, limit).is_ok());
        PORT_WAITING.lock().unwrap_or_else(|e| e.into_inner()).retain(|x| *x != k);
        let _ = tx.send(ok);
    });
    if started.is_err() {
        lock().retain(|x| *x != key);
        return false;
    }
    rx.recv_timeout(limit + std::time::Duration::from_millis(500)).unwrap_or(false)
}

/// Each mounted share's health: whether it answers a statvfs within
/// [`crate::sys::storage::NET_LIMIT`] (a hard NFS mount whose server is gone never does), and
/// for one that doesn't, whether its server's port answers. Slow: run it off the screen's
/// thread.
pub fn check_mounts(mounts: &[Mount]) -> Vec<Health> {
    mounts
        .iter()
        .filter(|m| m.mounted)
        .map(|m| {
            let (a, _) = crate::sys::storage::probe(&m.target, crate::sys::storage::NET_LIMIT);
            let up = if a == crate::sys::storage::Answer::Yes { None } else { server_port(&m.kind, &m.source).map(|(h, p)| port_answers(&h, p, std::time::Duration::from_secs(2))) };
            (m.target.clone(), a, up)
        })
        .collect()
}

/// Whether each mounted share's server answers on its port, without touching the mount: for a
/// reconnect, whose umount -f a statfs still waiting on the mount (in this process) would find
/// busy.
pub fn check_servers(st: &mut State) {
    for m in st.mounts.iter_mut().filter(|m| m.mounted) {
        m.server_up = server_port(&m.kind, &m.source).map(|(h, p)| port_answers(&h, p, std::time::Duration::from_secs(2)));
    }
}

/// Put what [`check_mounts`] found into `st`: each mount's answer, and a warning for each one
/// that doesn't answer, with why as far as can be told and what to do.
pub fn apply_health(st: &mut State, health: &[Health]) {
    use crate::sys::storage::Answer;
    st.warnings.retain(|w| !w.health);
    for (target, a, up) in health {
        let Some(m) = st.mounts.iter_mut().find(|m| m.target == *target) else { continue };
        m.answer = Some(a.clone());
        m.server_up = *up;
        let port = server_port(&m.kind, &m.source).map(|(h, p)| format!("{h} port {p}")).unwrap_or_else(|| "its server".into());
        let text = match (a, up) {
            (Answer::Yes, _) => continue,
            (Answer::No, Some(false)) => format!("server down: M reconnects it once it is back. It doesn't answer, and {port} doesn't either; programs that touch it wait{}", if m.kind == "nfs" && !m.options.split(',').any(|o| o == "soft") { " for ever (a hard mount, nfs(5))" } else { "" }),
            (Answer::No, _) => format!("stuck: M reconnects it (umount -f, then mount). It doesn't answer, though {port} does"),
            (Answer::Stale, _) => "stale: M reconnects it. The server no longer knows these files (the export was changed or replaced)".to_string(),
            (Answer::Error(e), _) => format!("M reconnects it: {e}"),
        };
        st.warnings.push(Warning { level: Level::Broken, about: format!("{} mount {}", m.kind.to_uppercase(), m.target), text, health: true });
    }
}

/// Reconnect a share mounted from /etc/fstab: unmount it (forced: umount -f is for "an
/// unreachable NFS system", umount(8); not lazily, after which "remounts of the share will not
/// be possible"), mount it again, and check that it answers.
pub fn remount_plan(st: &State, target: &str) -> Result<Plan, String> {
    let target = target.trim().trim_end_matches('/');
    let Some(m) = st.mounts.iter().find(|m| m.target == target) else { return Err(format!("no share of another machine is set up at {}", crate::util::sanitize(target))) };
    if !m.fstab {
        return Err(format!("{target} was mounted by hand, not from /etc/fstab, so how to mount it again isn't written down: unmount it (x) and add it with m"));
    }
    let mut p = Plan::new(format!("Reconnect {} at {target}", m.source), "shares");
    if m.mounted {
        p.steps.push(Step::run(&["timeout", "60", "umount", "-f", target]));
    }
    p.steps.push(Step::run(&["mount", target]));
    // it answers now (stat -f asks the file system itself, as the panel's check does)
    p.steps.push(Step::check(&["timeout", "15", "stat", "-f", "--", target]));
    p.notes.push("nothing is changed to roll back: the same /etc/fstab entry is mounted again".into());
    if m.mounted {
        p.notes.push(format!("a program with files open there keeps it from unmounting (\"target is busy\"): fuser -vm {target} shows which"));
    }
    if m.server_up == Some(false) {
        p.notes.push("its server didn't answer when last checked: while it is down the mount fails (an NFS mount retries for a while first, nfs(5) retry=)".into());
    }
    Ok(p)
}

/// What is shared and mounted here.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// exportfs is installed (the NFS server).
    pub nfs: bool,
    /// nfs-server.service runs.
    pub nfs_active: bool,
    pub exports: Vec<Export>,
    /// samba (smbd) is installed.
    pub smb: bool,
    /// Its unit: smbd.service or smb.service.
    pub smb_unit: String,
    pub smb_active: bool,
    pub shares: Vec<Share>,
    /// [global] parameters testparm reports.
    pub smb_global: BTreeMap<String, String>,
    /// Users with a Samba password (pdbedit -L, root only); None when it couldn't be read.
    pub smb_users: Option<Vec<String>>,
    /// testparm's complaint, if smb.conf doesn't load.
    pub smb_error: String,
    pub mounts: Vec<Mount>,
    pub warnings: Vec<Warning>,
    /// systemd runs the machine.
    pub systemd: bool,
    /// SELinux is enforcing (shares then need their label).
    pub selinux: bool,
}

/// A path in exports(5) and fstab(5): \040 for a space, other octal escapes too.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push(u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 4]).unwrap_or("0"), 8).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A path for an exports line: spaces and other unusual characters as octal escapes.
fn escape(path: &str) -> String {
    path.chars().map(|c| if c.is_ascii_graphic() && c != '\\' && c != '"' && c != '#' { c.to_string() } else { c.to_string().bytes().map(|b| format!("\\{b:03o}")).collect() }).collect()
}

/// The exports in one file: (path, client, options, line number). A line continues after a
/// trailing backslash; `"..."` quotes a path; an option list with no client before it is for
/// everyone (*). `pitfalls` gets the lines where a client and its options are apart.
pub fn parse_exports(text: &str, pitfalls: &mut Vec<usize>) -> Vec<(String, String, String, usize)> {
    let mut out = Vec::new();
    let mut joined: Vec<(usize, String)> = Vec::new();
    let mut cur = String::new();
    let mut start = 0;
    for (n, l) in text.lines().enumerate() {
        if cur.is_empty() {
            start = n + 1;
        }
        let l = l.split('#').next().unwrap_or("");
        if let Some(c) = l.strip_suffix('\\') {
            cur.push_str(c);
            cur.push(' ');
            continue;
        }
        cur.push_str(l);
        joined.push((start, std::mem::take(&mut cur)));
    }
    for (n, l) in joined {
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        let (path, rest) = if let Some(q) = l.strip_prefix('"') {
            match q.split_once('"') {
                Some((p, r)) => (p.to_string(), r),
                None => continue,
            }
        } else {
            let (p, r) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            (unescape(p), r)
        };
        let mut prev_bare = false;
        let mut any = false;
        for tok in rest.split_whitespace() {
            any = true;
            if let Some(opts) = tok.strip_prefix('(') {
                if prev_bare {
                    pitfalls.push(n);
                }
                out.push((path.clone(), "*".into(), opts.trim_end_matches(')').to_string(), n));
                prev_bare = false;
            } else if let Some((client, opts)) = tok.split_once('(') {
                out.push((path.clone(), client.to_string(), opts.trim_end_matches(')').to_string(), n));
                prev_bare = false;
            } else {
                out.push((path.clone(), tok.to_string(), String::new(), n));
                prev_bare = true;
            }
        }
        // a path alone is exported to everyone with the defaults
        if !any {
            out.push((path, "*".into(), String::new(), n));
        }
    }
    out
}

/// `exportfs -v`: (path, client) pairs exported now. A long path is on a line of its own, its
/// clients on the next ones, indented.
pub fn parse_exportfs(out: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    let mut path = String::new();
    for l in out.lines() {
        if l.trim().is_empty() {
            continue;
        }
        let indented = l.starts_with(char::is_whitespace);
        let mut words = l.split_whitespace();
        if !indented {
            path = unescape(words.next().unwrap_or(""));
        }
        for w in words {
            let client = w.split('(').next().unwrap_or(w);
            v.push((path.clone(), if client == "<world>" { "*".into() } else { client.to_string() }));
        }
    }
    v
}

/// `testparm -s`: the [global] parameters and the shares (homes and printers included as they
/// come). Parameter names are as testparm prints them (lower case).
pub fn parse_testparm(out: &str) -> (BTreeMap<String, String>, Vec<Share>) {
    let mut global = BTreeMap::new();
    let mut shares: Vec<Share> = Vec::new();
    let mut section = String::new();
    for l in out.lines() {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some(name) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name.to_string();
            if !section.eq_ignore_ascii_case("global") {
                shares.push(Share { name: section.clone(), read_only: true, browseable: true, ..Default::default() });
            }
            continue;
        }
        let Some((k, v)) = t.split_once('=') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
        if section.eq_ignore_ascii_case("global") {
            global.insert(k, v);
            continue;
        }
        let Some(s) = shares.last_mut() else { continue };
        let yes = matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "on");
        match k.as_str() {
            "path" => s.path = v.clone(),
            "read only" => s.read_only = yes,
            "writeable" | "writable" | "write ok" => s.read_only = !yes,
            "guest ok" | "public" => s.guest_ok = yes,
            "browseable" | "browsable" => s.browseable = yes,
            "valid users" => s.valid_users = v.clone(),
            "comment" => s.comment = v.clone(),
            _ => {}
        }
        s.params.push((k, v));
    }
    (global, shares)
}

/// The names of the shares between the panel's markers in smb.conf.
fn our_shares(conf: &str) -> Vec<String> {
    conf.lines().filter_map(|l| l.trim().strip_prefix(BEGIN).map(|n| n.trim().to_string())).collect()
}

/// The service that runs Samba here, the first of smbd.service and smb.service that exists.
fn smb_unit_of(ctx: &Ctx) -> (String, bool) {
    let st = crate::security::unit_states(ctx, &["smbd.service", "smb.service"]);
    st.first().map_or((String::new(), false), |u| (u.name.clone(), u.active == "active"))
}

/// What is shared and mounted here.
pub fn read(ctx: &Ctx) -> State {
    let mut st = State { systemd: ctx.exists("/run/systemd/system"), selinux: ctx.file("/sys/fs/selinux/enforce").is_some_and(|s| s.trim() == "1"), ..Default::default() };
    // --- NFS
    st.nfs = ctx.have("exportfs");
    st.nfs_active = crate::security::unit_states(ctx, &[NFS_UNIT]).iter().any(|u| u.active == "active");
    let live = if st.nfs { parse_exportfs(&ctx.cmd(&["exportfs", "-v"]).out) } else { Vec::new() };
    let mut files = vec!["/etc/exports".to_string()];
    let mut more: Vec<String> = ctx.list("/etc/exports.d").into_iter().filter(|f| f.ends_with(".exports") && !f.starts_with('.')).map(|f| format!("/etc/exports.d/{f}")).collect();
    more.sort();
    files.extend(more);
    for f in &files {
        let Some(text) = ctx.file(f) else { continue };
        let mut pit = Vec::new();
        for (path, client, options, n) in parse_exports(&text, &mut pit) {
            let live_now = live.iter().any(|(p, c)| *p == path && *c == client);
            st.exports.push(Export { path, client, options, place: format!("{f}:{n}"), ours: f == NFS_FILE, live: live_now });
        }
        for n in pit {
            st.warnings.push(Warning { level: Level::Risk, about: format!("{f}:{n}"), text: "an option list stands apart from its client (a space before \"(\"): that client gets the defaults, and the options go to everyone".into(), health: false });
        }
    }
    // --- Samba
    st.smb = ctx.have("smbd");
    if st.smb {
        (st.smb_unit, st.smb_active) = smb_unit_of(ctx);
        let o = ctx.cmd(&["testparm", "-s"]);
        if o.code != 0 {
            st.smb_error = o.err.lines().filter(|l| !l.trim().is_empty() && !l.starts_with("Load smb config")).take(3).collect::<Vec<_>>().join("; ");
        }
        let (g, mut shares) = parse_testparm(&o.out);
        let ours = our_shares(&ctx.file(SMB_CONF).unwrap_or_default());
        for s in &mut shares {
            s.ours = ours.iter().any(|n| n.eq_ignore_ascii_case(&s.name));
        }
        st.smb_global = g;
        st.shares = shares;
        let p = ctx.cmd(&["pdbedit", "-L"]);
        st.smb_users = (p.code == 0).then(|| p.out.lines().filter_map(|l| l.split(':').next()).filter(|u| !u.is_empty()).map(String::from).collect());
    }
    // --- mounts of other machines' shares
    let fstab = ctx.file("/etc/fstab").unwrap_or_default();
    let mounts = ctx.file("/proc/mounts").unwrap_or_default();
    let net = |t: &str| match t {
        "nfs" | "nfs4" => Some("nfs"),
        "cifs" | "smb3" => Some("smb"),
        _ => None,
    };
    for l in fstab.lines().filter(|l| !l.trim_start().starts_with('#')) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 4
            && let Some(kind) = net(f[2])
        {
            let target = unescape(f[1]);
            let credentials = f[3].split(',').find_map(|o| o.strip_prefix("credentials=").or_else(|| o.strip_prefix("cred="))).unwrap_or("").to_string();
            let mounted = mounts.lines().any(|m| m.split_whitespace().nth(1).map(unescape).as_deref() == Some(target.as_str()) && m.split_whitespace().nth(2).and_then(net).is_some());
            st.mounts.push(Mount { kind: kind.into(), source: unescape(f[0]), target, options: f[3].into(), mounted, fstab: true, ours: credentials.starts_with(CRED_DIR) || f[3].contains("x-ctrlpanel"), credentials, ..Default::default() });
        }
    }
    for m in mounts.lines() {
        let f: Vec<&str> = m.split_whitespace().collect();
        if f.len() >= 4
            && let Some(kind) = net(f[2])
        {
            let target = unescape(f[1]);
            if !st.mounts.iter().any(|x| x.target == target) {
                st.mounts.push(Mount { kind: kind.into(), source: unescape(f[0]), target, options: f[3].into(), mounted: true, ..Default::default() });
            }
        }
    }
    warn(ctx, &mut st);
    st
}

/// What is risky or won't work.
fn warn(ctx: &Ctx, st: &mut State) {
    let mut w = Vec::new();
    let mut add = |level, about: &str, text: String| w.push(Warning { level, about: about.to_string(), text, health: false });
    // NFS
    for e in &st.exports {
        let about = format!("NFS {} to {}", e.path, e.client);
        if e.has("no_root_squash") {
            add(Level::Risk, &about, format!("no_root_squash: root on {} is root on these files (can plant setuid programs)", e.client));
        }
        if e.client == "*" && e.rw() {
            add(Level::Risk, &about, "read-write to every host that can reach port 2049".into());
        }
        if e.has("insecure") {
            add(Level::Risk, &about, "insecure: requests from unprivileged ports are accepted, so any user on a client can speak NFS directly".into());
        }
        if e.has("async") {
            add(Level::Note, &about, "async: the server answers before the data is on disk; a crash loses writes the client thinks are saved".into());
        }
        if !ctx.exists(&e.path) {
            add(Level::Broken, &about, format!("{} doesn't exist", e.path));
        }
    }
    if !st.exports.is_empty() && st.nfs && st.systemd && !st.nfs_active {
        add(Level::Broken, "NFS", format!("{NFS_UNIT} isn't running: nothing is exported"));
    }
    if !st.exports.is_empty() && !st.nfs {
        add(Level::Broken, "NFS", "exports are configured but the NFS server isn't installed".into());
    }
    // Samba
    if !st.smb_error.is_empty() {
        add(Level::Broken, "smb.conf", format!("testparm can't load it: {}", st.smb_error));
    }
    let min = st.smb_global.get("server min protocol").map(|s| s.to_ascii_uppercase()).unwrap_or_default();
    if ["NT1", "LANMAN1", "LANMAN2", "CORE", "COREPLUS"].contains(&min.as_str()) {
        add(Level::Risk, "smb.conf", format!("server min protocol = {min}: SMB1 is allowed (no encryption, the protocol of the EternalBlue attacks)"));
    }
    let bad_user = st.smb_global.get("map to guest").is_some_and(|v| v.eq_ignore_ascii_case("bad user"));
    for s in &st.shares {
        if matches!(s.name.to_ascii_lowercase().as_str(), "homes" | "printers" | "print$") {
            continue;
        }
        let about = format!("SMB [{}]", s.name);
        if s.guest_ok && !s.read_only {
            add(Level::Risk, &about, "guests can write here without a password".into());
        } else if s.guest_ok {
            add(Level::Note, &about, format!("anyone on the network can read it without a password{}", if bad_user { " (map to guest = Bad User: so can anyone who mistypes a user name)" } else { "" }));
        }
        if !s.path.is_empty() && !s.path.contains('%') && !ctx.exists(&s.path) {
            add(Level::Broken, &about, format!("{} doesn't exist", s.path));
        }
        if let Some(users) = &st.smb_users {
            for u in s.valid_users.split([',', ' ']).map(str::trim).filter(|u| !u.is_empty() && !u.starts_with('@') && !u.starts_with('+') && !u.starts_with('%')) {
                if !users.iter().any(|x| x == u) {
                    add(Level::Broken, &about, format!("{u} has no Samba password, so can't connect (p sets one)"));
                }
            }
        }
    }
    if st.shares.iter().any(|s| !matches!(s.name.to_ascii_lowercase().as_str(), "homes" | "printers" | "print$")) && st.smb && st.systemd && !st.smb_unit.is_empty() && !st.smb_active {
        add(Level::Broken, "Samba", format!("{} isn't running: nothing is shared", st.smb_unit));
    }
    // mounts
    for m in &st.mounts {
        let about = format!("{} mount {}", m.kind.to_uppercase(), m.target);
        if m.fstab && m.options.split(',').any(|o| o.starts_with("password=") || o.starts_with("pass=")) {
            add(Level::Risk, &about, "its password is in /etc/fstab, which every user can read: use a credentials file".into());
        }
        if !m.credentials.is_empty()
            && let Some(meta) = crate::fsys::Root::default().stat(&m.credentials).filter(|_| !ctx.is_fake())
            && meta.mode & 0o077 != 0
        {
            add(Level::Risk, &about, format!("{} can be read by others (mode {:04o}): it holds the password", m.credentials, meta.mode & 0o7777));
        }
        if m.fstab && !m.options.split(',').any(|o| o == "nofail") {
            add(Level::Note, &about, "without nofail, a server that's down at boot stops the machine in emergency mode".into());
        }
    }
    st.warnings.extend(w);
}

/// A host or client name: letters, digits, . - _ : / * ? [ ] @ (networks, wildcards, netgroups).
fn valid_client(c: &str) -> bool {
    !c.is_empty() && c.len() <= 255 && !c.starts_with('-') && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ".-_:/*?[]@".contains(ch))
}

/// A path the panel may write into a configuration: absolute, no quote, backslash, # or control
/// character, no "..".
fn valid_path(p: &str) -> bool {
    p.starts_with('/') && p.len() > 1 && !p.split('/').any(|s| s == "..") && !p.chars().any(|c| c == '"' || c == '\\' || c == '#' || c == '%' || c.is_control())
}

/// Export options, checked against those exports(5) lists.
fn valid_opts(opts: &str) -> Result<(), String> {
    for o in opts.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        let ok = NFS_OPTS.iter().any(|k| if k.ends_with('=') { o.strip_prefix(k).is_some_and(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || ":-".contains(c))) } else { o == *k });
        if !ok {
            return Err(format!("{o}: not an export option the panel knows (exports(5): {})", NFS_OPTS.join(" ")));
        }
    }
    Ok(())
}

/// The packages that bring a tool, by family.
fn package(family: Family, what: &str) -> &'static str {
    match (what, family) {
        ("nfs-server", Family::Debian) => "nfs-kernel-server",
        ("nfs-client", Family::Debian) => "nfs-common",
        ("nfs-server" | "nfs-client", _) => "nfs-utils",
        ("smb-client", _) => "cifs-utils",
        _ => "samba",
    }
}

/// A step that installs packages, undone by removing them.
fn install(family: Family, pkgs: &[&str]) -> Result<Step, String> {
    let inst = crate::sys::packages::install_argv(family, pkgs).ok_or("no supported package manager here")?;
    let rm = crate::sys::packages::remove_argv(family, pkgs).ok_or("no supported package manager here")?;
    Ok(Step::Run { argv: inst, undo: Some(rm) })
}

/// The panel's export lines, one per path, its clients after it.
fn nfs_text(exports: &[Export]) -> String {
    let mut by_path: Vec<(String, Vec<String>)> = Vec::new();
    for e in exports {
        let c = if e.options.is_empty() { e.client.clone() } else { format!("{}({})", e.client, e.options) };
        match by_path.iter_mut().find(|(p, _)| *p == e.path) {
            Some((_, v)) => v.push(c),
            None => by_path.push((e.path.clone(), vec![c])),
        }
    }
    let mut s = String::from("# written by ctrlpanel (Storage > Shares, or `ctrlpanel shares nfs`): exports(5)\n");
    for (p, cs) in by_path {
        s.push_str(&format!("{} {}\n", escape(&p), cs.join(" ")));
    }
    s
}

/// The steps that write the panel's exports and make the server use them.
fn nfs_apply(ctx: &Ctx, st: &State, plan: &mut Plan, ours: &[Export]) {
    if ours.is_empty() {
        plan.steps.push(Step::Remove { path: NFS_FILE.into() });
    } else {
        if !ctx.exists("/etc/exports.d") {
            plan.steps.push(Step::Mkdir { path: "/etc/exports.d".into(), mode: 0o755 });
        }
        plan.steps.push(Step::Write { path: NFS_FILE.into(), content: nfs_text(ours), mode: 0o644 });
    }
    if st.nfs_active {
        plan.steps.push(Step::check(&["exportfs", "-ra"]));
        plan.after.push(owned(&["exportfs", "-ra"]));
    } else if st.systemd && !ours.is_empty() {
        plan.steps.push(systemd::start_step(NFS_UNIT, systemd::unit_now(&|a| ctx.cmd(a), NFS_UNIT)));
        plan.steps.push(Step::check(&["exportfs", "-ra"]));
        plan.notes.push(format!("{NFS_UNIT} wasn't running: it is started, and at boot"));
    }
}

/// Export `path` to `clients` (space- or comma-separated), read-write or not, with extra
/// options.
pub fn nfs_add_plan(ctx: &Ctx, st: &State, path: &str, clients: &str, rw: bool, extra: &str) -> Result<Plan, String> {
    let path = path.trim().trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    if !valid_path(path) && path != "/" {
        return Err("Path: an absolute directory, without quotes, backslashes, # or %".into());
    }
    let clients: Vec<&str> = clients.split([' ', ',']).map(str::trim).filter(|c| !c.is_empty()).collect();
    if clients.is_empty() || !clients.iter().all(|c| valid_client(c)) {
        return Err("Clients: host names, addresses, networks (10.0.0.0/24), *.example.com, @netgroup or * for everyone".into());
    }
    let extra = extra.trim().trim_matches(['(', ')']);
    valid_opts(extra)?;
    if extra.split(',').any(|o| o.trim() == "rw" || o.trim() == "ro") {
        return Err("Options: choose read-write or read-only with its own field".into());
    }
    if let Some(e) = st.exports.iter().find(|e| e.path == path && clients.contains(&e.client.as_str())) {
        return Err(format!("{} exports {path} to {} already: remove it first", e.place, e.client));
    }
    let mut opts = vec![if rw { "rw" } else { "ro" }.to_string()];
    opts.extend(extra.split(',').map(str::trim).filter(|o| !o.is_empty()).map(String::from));
    if !opts.iter().any(|o| o == "subtree_check" || o == "no_subtree_check") {
        opts.push("no_subtree_check".into());
    }
    let mut ours: Vec<Export> = st.exports.iter().filter(|e| e.ours).cloned().collect();
    for c in &clients {
        ours.push(Export { path: path.into(), client: (*c).into(), options: opts.join(","), ours: true, ..Default::default() });
    }
    let mut plan = Plan::new(format!("Export {path} over NFS to {} ({})", clients.join(", "), if rw { "read-write" } else { "read-only" }), "shares");
    if !st.nfs {
        plan.steps.push(install(ctx.family, &[package(ctx.family, "nfs-server")])?);
        plan.notes.push(format!("installs {}", package(ctx.family, "nfs-server")));
    }
    if !ctx.exists(path) {
        plan.steps.push(Step::Mkdir { path: path.into(), mode: 0o755 });
        plan.notes.push(format!("creates {path}"));
    }
    let st2 = if st.nfs { st.clone() } else { State { nfs_active: false, ..st.clone() } };
    nfs_apply(ctx, &st2, &mut plan, &ours);
    plan.notes.push("as exports(5) has it by default: sync (written before answering), root on a client mapped to nobody (root_squash), requests from privileged ports only (secure)".into());
    if clients.contains(&"*") && rw {
        plan.notes.push("every host that can reach port 2049 can write here: name the clients if you can".into());
    }
    if extra.contains("no_root_squash") {
        plan.notes.push("no_root_squash: root on a client is root on these files".into());
    }
    plan.notes.push("the firewall must let 2049/tcp in (NFSv4); Network > Firewall has a File server preset".into());
    Ok(plan)
}

/// Stop exporting `path` (to `client`, or to every client) from the panel's file.
pub fn nfs_remove_plan(ctx: &Ctx, st: &State, path: &str, client: Option<&str>) -> Result<Plan, String> {
    let path = match path.trim().trim_end_matches('/') {
        "" if path.contains('/') => "/",
        p => p,
    };
    let hit = |e: &Export| e.path == path && client.is_none_or(|c| e.client == c);
    if !st.exports.iter().any(|e| e.ours && hit(e)) {
        return match st.exports.iter().find(|e| hit(e)) {
            Some(e) => Err(format!("{} sets that export, not the panel: edit it there", e.place)),
            None => Err(format!("{} isn't exported{}", crate::util::sanitize(path), client.map(|c| format!(" to {}", crate::util::sanitize(c))).unwrap_or_default())),
        };
    }
    let ours: Vec<Export> = st.exports.iter().filter(|e| e.ours && !hit(e)).cloned().collect();
    let mut plan = Plan::new(format!("Stop exporting {path}{} over NFS", client.map(|c| format!(" to {c}")).unwrap_or_default()), "shares");
    // a server that is stopped stays so: starting it would publish the exports that are left
    nfs_apply(ctx, &State { nfs_active: st.nfs_active, ..Default::default() }, &mut plan, &ours);
    plan.notes.push("clients with it mounted get \"stale file handle\" errors until they unmount it".into());
    Ok(plan)
}

/// A share name Samba takes: letters, digits, - _ . and $ at the end (hidden), not a reserved one.
fn valid_share_name(n: &str) -> bool {
    let core = n.strip_suffix('$').unwrap_or(n);
    !core.is_empty() && n.len() <= 80 && core.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && !matches!(n.to_ascii_lowercase().as_str(), "global" | "homes" | "printers" | "print$" | "ipc$")
}

/// A user or @group list for valid users.
fn valid_users(u: &str) -> bool {
    u.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).all(|x| {
        let n = x.trim_start_matches(['@', '+', '&']);
        !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.\\$".contains(c))
    })
}

/// The block for a share, between the panel's markers.
fn share_block(name: &str, path: &str, writable: bool, users: &str, guest: bool) -> String {
    let mut s = format!("{BEGIN}{name}\n[{name}]\n\tpath = {path}\n\tread only = {}\n", if writable { "no" } else { "yes" });
    if !users.is_empty() {
        s.push_str(&format!("\tvalid users = {}\n", users.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ")));
    }
    if guest {
        s.push_str("\tguest ok = yes\n");
    }
    s.push_str(&format!("{END}{name}\n"));
    s
}

/// smb.conf without the panel's block for `name`.
fn without_block(conf: &str, name: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for l in conf.lines() {
        let t = l.trim();
        if t.strip_prefix(BEGIN).is_some_and(|n| n.trim().eq_ignore_ascii_case(name)) {
            skip = true;
            continue;
        }
        if skip && t.strip_prefix(END).is_some_and(|n| n.trim().eq_ignore_ascii_case(name)) {
            skip = false;
            continue;
        }
        if !skip {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// The steps that write smb.conf, check it with testparm and make smbd read it.
fn smb_apply(ctx: &Ctx, st: &State, plan: &mut Plan, content: String, unit: &str) {
    plan.steps.push(Step::Write { path: SMB_CONF.into(), content, mode: 0o644 });
    plan.steps.push(Step::check(&["sh", "-c", "testparm -s >/dev/null"]));
    if st.smb_active {
        plan.after.push(owned(&["smbcontrol", "all", "reload-config"]));
    } else if st.systemd && !unit.is_empty() {
        plan.steps.push(systemd::start_step(unit, systemd::unit_now(&|a| ctx.cmd(a), unit)));
        plan.notes.push(format!("{unit} wasn't running: it is started, and at boot"));
    }
}

/// Share `path` as `name` with Samba: writable or not, for these users and groups (empty: anyone
/// with a Samba password), or guests without a password.
pub fn smb_add_plan(ctx: &Ctx, st: &State, name: &str, path: &str, writable: bool, users: &str, guest: bool) -> Result<Plan, String> {
    let (name, path, users) = (name.trim(), path.trim(), users.trim());
    if !valid_share_name(name) {
        return Err("Name: letters, digits, - _ . (a $ at the end hides it), not global, homes or printers".into());
    }
    if !valid_path(path) {
        return Err("Path: an absolute directory, without quotes, backslashes, # or %".into());
    }
    if !valid_users(users) {
        return Err("Users: user names and @groups, separated by spaces or commas".into());
    }
    crate::sys::manage::known_names(ctx, &users.split([',', ' ']).filter(|u| !u.is_empty()).collect::<Vec<_>>()).map_err(|e| format!("Users: {e}"))?;
    if let Some(s) = st.shares.iter().find(|s| s.name.eq_ignore_ascii_case(name)) {
        return Err(format!("[{}] is shared already ({})", s.name, s.path));
    }
    if !st.smb_error.is_empty() {
        return Err(format!("smb.conf doesn't load now ({}): fix it first (e edits it)", st.smb_error));
    }
    let mut plan = Plan::new(format!("Share {path} as [{name}] over SMB ({})", if writable { "read-write" } else { "read-only" }), "shares");
    let unit = if st.smb_unit.is_empty() { if ctx.family == Family::Debian { "smbd.service" } else { "smb.service" }.to_string() } else { st.smb_unit.clone() };
    if !st.smb {
        plan.steps.push(install(ctx.family, &["samba"])?);
        plan.notes.push("installs samba".into());
    }
    if !ctx.exists(path) {
        plan.steps.push(Step::Mkdir { path: path.into(), mode: 0o755 });
        plan.notes.push(format!("creates {path}"));
    }
    let mut conf = ctx.file(SMB_CONF).unwrap_or_default();
    if conf.trim().is_empty() {
        // Arch ships no smb.conf; Samba needs a [global] before shares mean anything
        conf = "# written by ctrlpanel: smb.conf(5)\n[global]\n\tworkgroup = WORKGROUP\n\tserver role = standalone server\n".into();
        plan.notes.push(format!("{SMB_CONF} didn't exist: it is created with a [global] for a standalone server"));
    }
    if !conf.ends_with('\n') {
        conf.push('\n');
    }
    conf.push('\n');
    conf.push_str(&share_block(name, path, writable, users, guest));
    let st2 = if st.smb { st.clone() } else { State { smb_active: false, ..st.clone() } };
    smb_apply(ctx, &st2, &mut plan, conf, &unit);
    if guest && writable {
        plan.notes.push("guests can write here without a password: anything on the network can fill or change it".into());
    }
    if !guest {
        let missing: Vec<&str> = users.split([',', ' ']).map(str::trim).filter(|u| !u.is_empty() && !u.starts_with(['@', '+', '&'])).filter(|u| st.smb_users.as_ref().is_none_or(|l| !l.iter().any(|x| x == u))).collect();
        if !missing.is_empty() {
            plan.notes.push(format!("no Samba password yet for {}: set one with p (or `ctrlpanel shares smb password USER`) before they can connect", missing.join(", ")));
        } else if users.is_empty() {
            plan.notes.push("anyone with a Samba password can connect: a user gets one with p".into());
        }
    }
    if writable {
        plan.notes.push(format!("writing needs the Unix permissions too: the users must be able to write to {path}"));
    }
    if st.selinux {
        // smbd may only use files labelled samba_share_t (or a few other types): label the
        // directory with a local rule, as Security > Controls > SELinux would
        let spec = format!("{path}(/.*)?");
        let plain = !path.chars().any(|c| ".()[]{}*+?^$|".contains(c));
        let local = if ctx.have("semanage") && !ctx.is_fake() { crate::sys::mac::fcontexts().unwrap_or_default() } else { Vec::new() };
        if !plain {
            plan.notes.push(format!("SELinux is enforcing: label the directory for Samba, or access is denied: semanage fcontext -a -t samba_share_t '{spec}' && restorecon -R {path} (not done here: the path has regex characters)"));
        } else if local.iter().any(|c| c.spec == spec) {
            plan.notes.push(format!("SELinux: {spec} has a local label rule already; it must be samba_share_t (or public_content_rw_t) for Samba to read it"));
        } else {
            if !ctx.have("semanage") {
                plan.steps.push(install(ctx.family, &["policycoreutils-python-utils"])?);
                plan.notes.push("installs policycoreutils-python-utils (semanage)".into());
            }
            let fc = crate::sys::mac::fcontext_plan(&local, &spec, "all files", "samba_share_t", crate::sys::mac::FcAction::Add, true)?;
            plan.steps.extend(fc.steps);
            plan.notes.push(format!("SELinux is enforcing: {path} is labelled samba_share_t (a local rule), or smbd couldn't read it"));
        }
    }
    plan.notes.push("the firewall must let 445/tcp in; Network > Firewall has a File server preset".into());
    Ok(plan)
}

/// Stop sharing `name` (only a share the panel wrote).
pub fn smb_remove_plan(ctx: &Ctx, st: &State, name: &str) -> Result<Plan, String> {
    let Some(s) = st.shares.iter().find(|s| s.name.eq_ignore_ascii_case(name.trim())) else {
        return Err(format!("no share [{}]", crate::util::sanitize(name)));
    };
    if !s.ours {
        return Err(format!("[{}] isn't the panel's: edit {SMB_CONF} (e)", s.name));
    }
    let conf = without_block(&ctx.file(SMB_CONF).unwrap_or_default(), &s.name);
    let mut plan = Plan::new(format!("Stop sharing [{}] over SMB", s.name), "shares");
    smb_apply(ctx, &State { smb_active: st.smb_active, ..Default::default() }, &mut plan, conf, "");
    plan.notes.push(format!("the files in {} stay; connections open now keep it until they close", s.path));
    Ok(plan)
}

/// Takes `user` ($1) out of Samba's password database, if it is in it.
const FORGET_SMB: &str = "pdbedit -L -u \"$1\" >/dev/null 2>&1 || exit 0; exec smbpasswd -x -- \"$1\"";

/// Set `user`'s Samba password: smbpasswd runs in the terminal. Its first one is undone by taking it out of
/// the password database again; for another, the database is saved first, and a rollback puts it back
/// while nothing else changed in it since (its records can't be told apart: every Samba password would
/// go back with this one).
pub fn smb_password_plan(ctx: &Ctx, st: &State, user: &str) -> Result<Plan, String> {
    let user = user.trim();
    if user.is_empty() || !user.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err("User: a user name".into());
    }
    if !st.smb {
        return Err("Samba isn't installed".into());
    }
    let known = ctx.file("/etc/passwd").is_some_and(|p| p.lines().any(|l| l.split(':').next() == Some(user))) || ctx.cmd(&["getent", "passwd", user]).code == 0;
    if !known {
        return Err(format!("{user} isn't a user here: Samba needs the Unix account first (smbpasswd(8))"));
    }
    let first = st.smb_users.as_ref().is_some_and(|l| !l.iter().any(|u| u == user));
    let step = if first { Step::run_undo(&["true"], &["sh", "-c", FORGET_SMB, "sh", user]) } else { Step::SnapshotLines { path: PASSDB.into(), name: user.into(), group: false } };
    let mut p = Plan::new(format!("Set the Samba password of {user}"), "shares").step(step);
    p.then_run = vec!["smbpasswd".into(), "-a".into(), "--".into(), user.into()];
    p.notes.push("smbpasswd runs in this terminal next: type the new password there (ctrlpanel never sees it)".into());
    p.notes.push(format!("it is separate from the login password; rolling this back {}", if first { "takes it away again" } else { "puts the old one back, while no other Samba password changed since" }));
    Ok(p)
}

/// The credentials file for the SMB mount at `target`: /etc/ctrlpanel/cifs/mnt-team for /mnt/team. By
/// the mount point, as one share can be mounted twice, for two people; `-` for each / and +XX for what
/// isn't a letter, digit, dot or _, so that no two mount points share a name.
pub fn cred_file(target: &str) -> String {
    let slug: String = target.trim_matches('/').bytes().map(|b| match b {
        b'/' => "-".to_string(),
        b if b.is_ascii_alphanumeric() || b == b'.' || b == b'_' => char::from(b).to_string(),
        b => format!("+{b:02x}"),
    }).collect();
    format!("{CRED_DIR}/{slug}")
}

/// Whether a line of fstab other than that of `target` reads its credentials from `file`.
fn cred_in_use(fstab: &str, file: &str, target: &str) -> bool {
    crate::sys::manage::fstab(fstab, &Default::default()).iter().any(|e| e.target != target && e.options.split(',').any(|o| o.split_once('=').is_some_and(|(k, v)| matches!(k, "credentials" | "cred") && v == file)))
}

/// The shell that asks for an SMB password in the terminal and writes the credentials file: the
/// user name, host and file come as arguments, never inside the script.
const ASK_PASSWORD: &str = "umask 077; printf 'Password for %s on %s: ' \"$1\" \"$2\"; stty -echo 2>/dev/null; IFS= read -r p; stty echo 2>/dev/null; echo; printf 'username=%s\\npassword=%s\\n' \"$1\" \"$p\" > \"$3\" && echo \"saved in $3 (root only); mounting $4\" && mount \"$4\" && echo mounted";

/// Unmounts $1 if anything is mounted there: the share, then the automount under it.
const UNMOUNT: &str = "for n in 1 2; do findmnt -n --mountpoint \"$1\" >/dev/null || exit 0; umount -- \"$1\" || exit 1; done";

/// Mount another machine's share at `target`: `kind` nfs (host:/path) or smb (//host/share), for
/// SMB as `user` (empty or "guest": no password), files owned locally by `owner` (SMB, optional).
pub fn mount_plan(ctx: &Ctx, st: &State, kind: &str, source: &str, target: &str, user: &str, owner: &str) -> Result<Plan, String> {
    let (source, target, user, owner) = (source.trim(), target.trim().trim_end_matches('/'), user.trim(), owner.trim());
    if !valid_path(target) {
        return Err("Mount point: an absolute path, without quotes, backslashes, # or %".into());
    }
    if st.mounts.iter().any(|m| m.target == target) || ctx.file("/etc/fstab").is_some_and(|f| f.lines().any(|l| l.split_whitespace().nth(1) == Some(target))) {
        return Err(format!("/etc/fstab has {target} already"));
    }
    let auto = "_netdev,nofail,x-systemd.automount,x-systemd.idle-timeout=600";
    let mut plan;
    match kind {
        "nfs" => {
            let Some((host, path)) = source.split_once(":/") else { return Err("Share: HOST:/path".into()) };
            if !valid_client(host) || host.contains(['*', '?', '@']) || !valid_path(&format!("/{path}")) {
                return Err("Share: HOST:/path".into());
            }
            plan = crate::sys::manage::fstab_add(ctx, source, target, "nfs", auto, false)?;
            plan.title = format!("Mount {source} at {target} (NFS)");
            if !ctx.have("mount.nfs") {
                plan.steps.insert(0, install(ctx.family, &[package(ctx.family, "nfs-client")])?);
                plan.notes.push(format!("installs {}", package(ctx.family, "nfs-client")));
            }
            plan.steps.push(Step::run_undo(&["mount", target], &["umount", target]));
        }
        "smb" => {
            let rest = source.strip_prefix("//").ok_or("Share: //HOST/share")?;
            let (host, share) = rest.split_once('/').ok_or("Share: //HOST/share")?;
            if !valid_client(host) || host.contains(['*', '?', '@']) || share.is_empty() || !share.chars().all(|c| c.is_ascii_alphanumeric() || "-_.$/".contains(c)) {
                return Err("Share: //HOST/share (letters, digits, - _ . $)".into());
            }
            let guest = user.is_empty() || user == "guest";
            if !guest && !user.chars().all(|c| c.is_ascii_alphanumeric() || "-_.\\@".contains(c)) {
                return Err("User: a user name on that server (DOMAIN\\user and user@domain work too)".into());
            }
            let mut opts = String::new();
            // (a mount an older ctrlpanel added has its file by the share's name, which may be this one)
            let name = cred_file(target);
            let fstab = ctx.file("/etc/fstab").unwrap_or_default();
            let cred = std::iter::once(name.clone()).chain((2..).map(|n| format!("{name}+{n}"))).find(|f| !cred_in_use(&fstab, f, target)).unwrap_or(name);
            if guest {
                opts.push_str("guest");
            } else {
                opts.push_str(&format!("credentials={cred}"));
            }
            if !owner.is_empty() {
                let pw = ctx.file("/etc/passwd").unwrap_or_default();
                let f: Vec<&str> = pw.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f.first() == Some(&owner)).ok_or(format!("Owner: {owner} isn't a user here"))?;
                opts.push_str(&format!(",uid={},gid={}", f.get(2).unwrap_or(&"0"), f.get(3).unwrap_or(&"0")));
            }
            opts.push(',');
            opts.push_str(auto);
            plan = crate::sys::manage::fstab_add(ctx, source, target, "cifs", &opts, false)?;
            plan.title = format!("Mount {source} at {target} (SMB{})", if guest { ", as guest".to_string() } else { format!(" as {user}") });
            if !ctx.have("mount.cifs") {
                plan.steps.insert(0, install(ctx.family, &[package(ctx.family, "smb-client")])?);
                plan.notes.push("installs cifs-utils".into());
            }
            if guest {
                plan.steps.push(Step::run_undo(&["mount", target], &["umount", target]));
            } else {
                if !ctx.exists(CRED_DIR) {
                    plan.steps.push(Step::Mkdir { path: CRED_DIR.into(), mode: 0o700 });
                }
                // the file exists, root only, before the password is typed into it
                plan.steps.push(Step::Write { path: cred.clone(), content: format!("username={user}\n"), mode: 0o600 });
                plan.then_run = vec!["sh".into(), "-c".into(), ASK_PASSWORD.into(), "sh".into(), user.into(), host.into(), cred.clone(), target.into()];
                // that mounts it once the change is recorded: a rollback unmounts it first
                plan.steps.push(Step::run_undo(&["true"], &["sh", "-c", UNMOUNT, "sh", target]));
                plan.notes.push(format!("the password is asked for in this terminal next and saved in {cred} (mode 0600, root only), not in /etc/fstab; then it is mounted"));
            }
            if owner.is_empty() {
                plan.notes.push("the files show as root's unless the server says otherwise: set Owner for a user to write there".into());
            }
        }
        _ => return Err("nfs or smb".into()),
    }
    plan.notes.push("mounted on first use and unmounted after 10 idle minutes (x-systemd.automount); a server that's down doesn't stop the boot (nofail)".into());
    Ok(plan)
}

/// Unmount a share mounted by the panel and forget it: its fstab line and credentials file.
pub fn unmount_plan(ctx: &Ctx, st: &State, target: &str) -> Result<Plan, String> {
    let target = target.trim().trim_end_matches('/');
    let Some(m) = st.mounts.iter().find(|m| m.target == target) else { return Err(format!("nothing is mounted at {} from another machine", crate::util::sanitize(target))) };
    if !m.fstab {
        // mounted again with the options it has (/proc/mounts), read-only and sec= among them, less the
        // addresses, which mount(8) looks up itself
        let options = m.options.split(',').filter(|o| !["addr=", "clientaddr=", "mountaddr="].iter().any(|k| o.starts_with(k))).collect::<Vec<_>>().join(",");
        let has = |k: &str| m.options.split(',').any(|o| o.starts_with(k));
        // the kernel keeps an SMB password to itself
        let known = m.kind != "smb" || has("sec=none") || !has("username=");
        let undo = known.then(|| owned(&["mount", "-t", if m.kind == "smb" { "cifs" } else { "nfs" }, "-o", &options, &m.source, target]));
        return Ok(Plan::new(format!("Unmount {target}"), "shares")
            .step(Step::Run { argv: owned(&["umount", target]), undo })
            .note("it isn't in /etc/fstab, so it won't come back at boot")
            .note(if known { "" } else { "a rollback can't mount it again: its password isn't known here" }));
    }
    let text = ctx.file("/etc/fstab").unwrap_or_default();
    let entries = crate::sys::manage::fstab(&text, &Default::default());
    let e = entries.iter().find(|e| e.target == target).ok_or("not in /etc/fstab")?;
    let mut plan = crate::sys::manage::fstab_remove(ctx, &crate::sys::manage::Entry { mounted: m.mounted, ..e.clone() })?;
    plan.title = format!("Unmount {} from {target} and forget it", m.source);
    if m.ours && !m.credentials.is_empty() && ctx.exists(&m.credentials) && !cred_in_use(&text, &m.credentials, target) {
        plan.steps.push(Step::Remove { path: m.credentials.clone() });
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsys::Root;

    /// Where a share's server answers; each mounted share's health as warnings; the reconnect.
    #[test]
    fn share_health_and_reconnect() {
        use crate::sys::storage::Answer;
        assert_eq!(server_port("nfs", "nas:/srv/data"), Some(("nas".into(), 2049)));
        assert_eq!(server_port("nfs", "[fd00::5]:/export"), Some(("fd00::5".into(), 2049)));
        assert_eq!(server_port("smb", "//files.example/team"), Some(("files.example".into(), 445)));
        assert_eq!(server_port("nfs", "nocolon"), None);
        let mounts = vec![
            Mount { kind: "nfs".into(), source: "nas:/srv/a".into(), target: "/mnt/a".into(), options: "rw,_netdev".into(), mounted: true, fstab: true, ..Default::default() },
            Mount { kind: "nfs".into(), source: "nas:/srv/b".into(), target: "/mnt/b".into(), options: "soft".into(), mounted: true, fstab: true, ..Default::default() },
            Mount { kind: "smb".into(), source: "//files/t".into(), target: "/mnt/t".into(), mounted: true, fstab: true, ..Default::default() },
            Mount { kind: "nfs".into(), source: "old:/x".into(), target: "/mnt/hand".into(), mounted: true, ..Default::default() },
            Mount { kind: "nfs".into(), source: "nas:/srv/c".into(), target: "/mnt/c".into(), mounted: false, fstab: true, ..Default::default() },
        ];
        let mut st = State { mounts, ..Default::default() };
        let h = vec![("/mnt/a".to_string(), Answer::No, Some(false)), ("/mnt/b".to_string(), Answer::No, Some(true)), ("/mnt/t".to_string(), Answer::Stale, None), ("/mnt/hand".to_string(), Answer::Yes, None)];
        apply_health(&mut st, &h);
        apply_health(&mut st, &h); // checked again: replaced, not added
        let w: Vec<&Warning> = st.warnings.iter().filter(|w| w.health).collect();
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w[0].about == "NFS mount /mnt/a" && w[0].text.starts_with("server down: M reconnects it") && w[0].text.contains("nas port 2049 doesn't either") && w[0].text.contains("hard mount"), "{}", w[0].text);
        assert!(w[1].text.starts_with("stuck: M reconnects it") && w[1].text.contains("though nas port 2049 does") && !w[1].text.contains("hard mount"), "{}", w[1].text);
        assert!(w[2].text.starts_with("stale"));
        assert_eq!(st.mounts[3].answer, Some(Answer::Yes));
        // the reconnect: forced unmount, mount from fstab, a check that it answers
        let p = remount_plan(&st, "/mnt/a/").unwrap();
        assert_eq!(p.steps, vec![Step::run(&["timeout", "60", "umount", "-f", "/mnt/a"]), Step::run(&["mount", "/mnt/a"]), Step::check(&["timeout", "15", "stat", "-f", "--", "/mnt/a"])]);
        assert!(p.notes.iter().any(|n| n.contains("server didn't answer")));
        // not mounted: just mounted; mounted by hand, or not a share: refused
        assert_eq!(remount_plan(&st, "/mnt/c").unwrap().steps[0], Step::run(&["mount", "/mnt/c"]));
        assert!(remount_plan(&st, "/mnt/hand").unwrap_err().contains("mounted by hand"));
        assert!(remount_plan(&st, "/srv").is_err());
        // what the CLI and JSON say
        let j = serde_json::to_value(&st.mounts[0]).unwrap();
        assert_eq!((j["answer"].as_str(), j["server_up"].as_bool()), (Some("no"), Some(false)));
    }

    fn root(files: &[(&str, &str)]) -> Root {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-sh-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst))));
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    /// exports(5): quoting, \040, continuation, comments, several clients, the space pitfall, a
    /// path alone.
    #[test]
    fn exports_file() {
        let t = "# comment\n/srv/a  10.0.0.0/24(rw,sync) host.example(ro)\n\"/srv/with space\" *(ro)\n/srv/b\\040c @staff(rw)\n/srv/d client \\\n   (rw)\n/srv/alone\n";
        let mut pit = Vec::new();
        let e = parse_exports(t, &mut pit);
        assert_eq!(e[0], ("/srv/a".into(), "10.0.0.0/24".into(), "rw,sync".into(), 2));
        assert_eq!(e[1], ("/srv/a".into(), "host.example".into(), "ro".into(), 2));
        assert_eq!(e[2], ("/srv/with space".into(), "*".into(), "ro".into(), 3));
        assert_eq!(e[3], ("/srv/b c".into(), "@staff".into(), "rw".into(), 4));
        // "client (rw)": client with the defaults, rw for everyone
        assert_eq!((e[4].1.as_str(), e[4].2.as_str()), ("client", ""));
        assert_eq!((e[5].1.as_str(), e[5].2.as_str()), ("*", "rw"));
        assert_eq!(pit, [5]);
        assert_eq!((e[6].0.as_str(), e[6].1.as_str()), ("/srv/alone", "*"));
        // what the panel writes reads back the same
        let ours = vec![Export { path: "/srv/my files".into(), client: "10.0.0.0/24".into(), options: "rw".into(), ..Default::default() }, Export { path: "/srv/my files".into(), client: "nas".into(), options: "ro".into(), ..Default::default() }];
        let text = nfs_text(&ours);
        assert!(text.contains("/srv/my\\040files 10.0.0.0/24(rw) nas(ro)\n"), "{text}");
        let back = parse_exports(&text, &mut Vec::new());
        assert_eq!(back.iter().map(|x| (x.0.as_str(), x.1.as_str(), x.2.as_str())).collect::<Vec<_>>(), [("/srv/my files", "10.0.0.0/24", "rw"), ("/srv/my files", "nas", "ro")]);
    }

    /// exportfs -v, a long path on its own line, <world>.
    #[test]
    fn exportfs_live() {
        let out = "/srv/a        \t10.0.0.0/24(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash)\n/srv/a-very-long-path-name-here\n\t\t<world>(sync,wdelay,hide,no_subtree_check,sec=sys,ro,secure,root_squash,no_all_squash)\n";
        assert_eq!(parse_exportfs(out), [("/srv/a".to_string(), "10.0.0.0/24".to_string()), ("/srv/a-very-long-path-name-here".into(), "*".into())]);
    }

    /// testparm -s: global parameters, shares with their defaults filled in, synonyms.
    #[test]
    fn testparm_out() {
        let out = "# Global parameters\n[global]\n\tmap to guest = Bad User\n\tserver min protocol = NT1\n\n\n[homes]\n\tbrowseable = No\n\n\n[pub]\n\tguest ok = Yes\n\tpath = /srv/pub\n\tread only = No\n\n\n[team]\n\tcomment = Team files\n\tpath = /srv/team\n\tvalid users = alice @staff\n";
        let (g, s) = parse_testparm(out);
        assert_eq!(g.get("map to guest").map(String::as_str), Some("Bad User"));
        assert_eq!(s.len(), 3);
        assert!(!s[0].browseable);
        assert!(s[1].guest_ok && !s[1].read_only && s[1].path == "/srv/pub");
        assert!(s[2].read_only && !s[2].guest_ok && s[2].browseable && s[2].valid_users == "alice @staff" && s[2].comment == "Team files");
        assert_eq!(s[1].access(), "read-write, guests without a password");
    }

    fn st() -> State {
        State { nfs: true, nfs_active: true, smb: true, smb_unit: "smbd.service".into(), smb_active: true, systemd: true, smb_users: Some(vec!["alice".into()]), ..Default::default() }
    }

    /// Warnings: no_root_squash, rw to everyone, insecure, guest-writable, SMB1, users without a
    /// Samba password, a password in fstab.
    #[test]
    fn warnings() {
        let r = root(&[("/srv/a/.keep", ""), ("/srv/pub/.keep", ""), ("/etc/fstab", "//nas/x /mnt/x cifs username=u,password=secret 0 0\n")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let mut s = st();
        s.exports = vec![Export { path: "/srv/a".into(), client: "*".into(), options: "rw,no_root_squash,insecure".into(), ..Default::default() }];
        let (g, shares) = parse_testparm("[global]\n\tserver min protocol = NT1\n[pub]\n\tpath = /srv/pub\n\tguest ok = yes\n\tread only = no\n[team]\n\tpath = /srv/gone\n\tvalid users = alice bob\n");
        (s.smb_global, s.shares) = (g, shares);
        s.mounts = vec![Mount { kind: "smb".into(), source: "//nas/x".into(), target: "/mnt/x".into(), options: "username=u,password=secret".into(), fstab: true, ..Default::default() }];
        warn(&ctx, &mut s);
        let t: Vec<String> = s.warnings.iter().map(|w| w.text.clone()).collect();
        for want in ["no_root_squash", "read-write to every host", "insecure", "guests can write", "SMB1", "bob has no Samba password", "/srv/gone doesn't exist", "password is in /etc/fstab", "without nofail"] {
            assert!(t.iter().any(|x| x.contains(want)), "{want}: {t:?}");
        }
        assert!(!t.iter().any(|x| x.contains("alice has no")));
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// NFS: the panel's file, the check, refusals; removing only the panel's.
    #[test]
    fn nfs_plans() {
        let r = root(&[("/srv/a/.keep", ""), ("/etc/exports.d/.keep", "")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let mut s = st();
        let p = nfs_add_plan(&ctx, &s, "/srv/a/", "10.0.0.0/24 nas", true, "no_subtree_check").unwrap();
        let w = p.steps.iter().find_map(|x| match x { Step::Write { path, content, .. } if path == NFS_FILE => Some(content.clone()), _ => None }).unwrap();
        assert!(w.ends_with("/srv/a 10.0.0.0/24(rw,no_subtree_check) nas(rw,no_subtree_check)\n"), "{w}");
        assert!(p.steps.iter().any(|x| matches!(x, Step::Check { argv } if argv.join(" ") == "exportfs -ra")));
        // no_subtree_check unless told otherwise
        let p2 = nfs_add_plan(&ctx, &s, "/srv/a", "host2", false, "").unwrap();
        assert!(p2.steps.iter().any(|x| matches!(x, Step::Write { content, .. } if content.contains("host2(ro,no_subtree_check)"))));
        let p3 = nfs_add_plan(&ctx, &s, "/srv/a", "host3", false, "subtree_check").unwrap();
        assert!(p3.steps.iter().any(|x| matches!(x, Step::Write { content, .. } if content.contains("host3(ro,subtree_check)"))));
        assert!(p.after.iter().any(|a| a.join(" ") == "exportfs -ra"));
        assert!(nfs_add_plan(&ctx, &s, "/srv/a", "x;rm", true, "").is_err());
        assert!(nfs_add_plan(&ctx, &s, "/srv/a", "nas", true, "rw").is_err());
        assert!(nfs_add_plan(&ctx, &s, "/srv/a", "nas", true, "no_root_squash,evil=1").unwrap_err().contains("evil=1"));
        assert!(nfs_add_plan(&ctx, &s, "relative", "nas", true, "").is_err());
        // server missing: installed, started
        let p = nfs_add_plan(&ctx, &State { nfs: false, nfs_active: false, ..st() }, "/srv/new", "*", false, "").unwrap();
        let runs: Vec<String> = p.steps.iter().filter_map(|x| match x { Step::Run { argv, .. } => Some(argv.join(" ")), _ => None }).collect();
        assert_eq!(runs, ["apt-get -y install nfs-kernel-server", "systemctl enable --now nfs-server.service"]);
        assert!(p.steps.iter().any(|x| matches!(x, Step::Mkdir { path, .. } if path == "/srv/new")));
        // remove: only the panel's; the last one takes the file away
        s.exports = vec![
            Export { path: "/srv/a".into(), client: "nas".into(), options: "rw".into(), ours: true, place: format!("{NFS_FILE}:2"), ..Default::default() },
            Export { path: "/srv/etc".into(), client: "*".into(), place: "/etc/exports:3".into(), ..Default::default() },
        ];
        assert!(nfs_add_plan(&ctx, &s, "/srv/a", "nas", true, "").unwrap_err().contains("already"));
        let p = nfs_remove_plan(&ctx, &s, "/srv/a", None).unwrap();
        assert!(matches!(&p.steps[0], Step::Remove { path } if path == NFS_FILE));
        assert!(nfs_remove_plan(&ctx, &s, "/srv/etc", None).unwrap_err().contains("/etc/exports:3"));
        assert!(nfs_remove_plan(&ctx, &s, "/nope", None).is_err());
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// Samba: the marked block, testparm, the reload; Arch with no smb.conf; removing the
    /// panel's block only; refusals.
    #[test]
    fn smb_plans() {
        let conf = "[global]\n\tworkgroup = HOME\n\n[printers]\n\tpath = /var/tmp\n";
        let r = root(&[(SMB_CONF, conf), ("/srv/team/.keep", ""), ("/etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n"), ("/etc/group", "staff:x:50:\n")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let s = st();
        assert!(smb_add_plan(&ctx, &s, "team", "/srv/team", true, "alcie", false).unwrap_err().contains("no account named alcie"), "nobody could open it");
        let p = smb_add_plan(&ctx, &s, "team", "/srv/team", true, "alice, @staff bob", false).unwrap();
        let w = p.steps.iter().find_map(|x| match x { Step::Write { path, content, .. } if path == SMB_CONF => Some(content.clone()), _ => None }).unwrap();
        assert!(w.starts_with(conf) && w.ends_with("# >>> ctrlpanel share team\n[team]\n\tpath = /srv/team\n\tread only = no\n\tvalid users = alice @staff bob\n# <<< ctrlpanel share team\n"), "{w}");
        assert!(p.steps.iter().any(|x| matches!(x, Step::Check { argv } if argv.join(" ").contains("testparm -s"))));
        assert!(p.after.iter().any(|a| a.join(" ") == "smbcontrol all reload-config"));
        assert!(p.notes.iter().any(|n| n.contains("no Samba password yet for bob")));
        for bad in [("global", "/srv/x"), ("a b", "/srv/x"), ("ok", "rel"), ("ok", "/srv/%U")] {
            assert!(smb_add_plan(&ctx, &s, bad.0, bad.1, false, "", false).is_err(), "{bad:?}");
        }
        assert!(smb_add_plan(&ctx, &s, "x", "/srv/x", false, "al;ice", false).is_err());
        // back out: only the panel's block goes
        let back = without_block(&w, "team");
        assert_eq!(back.trim_end(), conf.trim_end());
        let mut s2 = s.clone();
        s2.shares = vec![Share { name: "team".into(), path: "/srv/team".into(), ours: true, ..Default::default() }, Share { name: "printers".into(), ..Default::default() }];
        assert!(smb_remove_plan(&ctx, &s2, "printers").unwrap_err().contains("isn't the panel's"));
        assert!(smb_add_plan(&ctx, &s2, "TEAM", "/srv/team", true, "", false).unwrap_err().contains("already"));
        // Arch: no smb.conf, samba not installed
        let ra = root(&[("/srv/pub/.keep", "")]);
        let arch = Ctx::fake(ra.clone(), Family::Arch, &[]);
        let p = smb_add_plan(&arch, &State { smb: false, smb_active: false, smb_unit: String::new(), ..st() }, "pub", "/srv/pub", false, "", true).unwrap();
        let w = p.steps.iter().find_map(|x| match x { Step::Write { content, .. } => Some(content.clone()), _ => None }).unwrap();
        assert!(w.starts_with("# written by ctrlpanel: smb.conf(5)\n[global]\n") && w.contains("guest ok = yes"), "{w}");
        let runs: Vec<String> = p.steps.iter().filter_map(|x| match x { Step::Run { argv, .. } => Some(argv.join(" ")), _ => None }).collect();
        assert_eq!(runs, ["pacman -S --noconfirm --needed samba", "systemctl enable --now smb.service"]);
        // SELinux enforcing: semanage installed where missing, the directory labelled samba_share_t
        let p = smb_add_plan(&ctx, &State { selinux: true, ..s.clone() }, "lab", "/srv/team", false, "", false).unwrap();
        let runs: Vec<String> = p.steps.iter().filter_map(|x| match x { Step::Run { argv, .. } => Some(argv.join(" ")), _ => None }).collect();
        assert!(runs.iter().any(|r| r == "apt-get -y install policycoreutils-python-utils"), "{runs:?}");
        assert!(runs.iter().any(|r| r == "semanage fcontext -a -t samba_share_t /srv/team(/.*)?"), "{runs:?}");
        assert!(runs.iter().any(|r| r == "restorecon -RF -- /srv/team"), "{runs:?}");
        let p = smb_add_plan(&ctx, &State { selinux: true, ..s.clone() }, "dots", "/srv/my.files", false, "", false).unwrap();
        assert!(p.notes.iter().any(|n| n.contains("regex characters")) && !p.steps.iter().any(|x| matches!(x, Step::Run { argv, .. } if argv[0] == "semanage")));
        // a Samba password: the database saved, smbpasswd in the terminal; a first one is taken out again,
        // and nobody else's is touched
        let p = smb_password_plan(&ctx, &s, "alice").unwrap();
        assert!(matches!(&p.steps[0], Step::SnapshotLines { path, name, group: false } if path == PASSDB && name == "alice") && p.then_run == ["smbpasswd", "-a", "--", "alice"]);
        let first = smb_password_plan(&ctx, &State { smb_users: Some(vec!["bob".into()]), ..s.clone() }, "alice").unwrap();
        assert!(matches!(&first.steps[..], [Step::Run { argv, undo: Some(u) }] if argv == &["true"] && u.join(" ") == format!("sh -c {FORGET_SMB} sh alice")), "{:?}", first.steps);
        assert!(smb_password_plan(&ctx, &s, "nobody-here").is_err());
        let _ = std::fs::remove_dir_all(&r.0);
        let _ = std::fs::remove_dir_all(&ra.0);
    }

    /// Rolling back a changed Samba password: the database as it was, while only this change touched it;
    /// refused, touching nothing, once somebody else's password changed too.
    #[test]
    fn a_samba_password_goes_back_alone_or_not_at_all() {
        for later in [false, true] {
            let r = root(&[("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/sh\n"), (PASSDB, "alice=old bob=1")]);
            let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
            let p = smb_password_plan(&ctx, &State { smb: true, smb_users: Some(vec!["alice".into(), "bob".into()]), ..Default::default() }, "alice").unwrap();
            let e = crate::engine::Engine::new(r.clone(), false);
            let rec = e.apply(&p).unwrap();
            let put = |t: &str| r.write_atomic(PASSDB, t.as_bytes(), 0o600, None).unwrap();
            put("alice=new bob=1");
            e.terminal_done(&rec.id);
            if later {
                put("alice=new bob=2");
                let err = e.rollback(&rec.id).unwrap_err();
                assert!(err.contains("changed since") && err.contains("nothing was changed"), "{err}");
                assert_eq!(r.read_string(PASSDB).unwrap(), "alice=new bob=2");
            } else {
                e.rollback(&rec.id).unwrap();
                assert_eq!(r.read_string(PASSDB).unwrap(), "alice=old bob=1");
            }
            let _ = std::fs::remove_dir_all(&r.0);
        }
    }

    /// Each mount has a credentials file of its own: a share mounted twice, for two people, kept one between
    /// them, so the second password replaced the first and forgetting one mount broke the other. One that
    /// several lines of fstab name (written before) stays until the last of them goes.
    #[test]
    fn a_mount_has_its_own_credentials() {
        let line = |t: &str, c: &str| format!("//nas/data {t} cifs credentials={c},_netdev,nofail 0 0\n");
        let old = "/etc/ctrlpanel/cifs/nas-data";
        // an older line of another mount has the very name the new one would get
        let fstab = [line("/home/a", old), line("/srv/x", "/etc/ctrlpanel/cifs/home-b")].concat();
        let r = root(&[("/etc/fstab", &fstab), (old, "username=alice\npassword=alicepw\n"), ("/etc/ctrlpanel/cifs/home-b", "username=x\npassword=xpw\n")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let p = mount_plan(&ctx, &read(&ctx), "smb", "//nas/data", "/home/b", "bob", "").unwrap();
        let written: Vec<&String> = p.steps.iter().filter_map(|s| if let Step::Write { path, .. } = s { path.starts_with(CRED_DIR).then_some(path) } else { None }).collect();
        assert!(matches!(&written[..], [f] if ![old, "/etc/ctrlpanel/cifs/home-b"].contains(&f.as_str()) && p.then_run.contains(f)), "{written:?}");
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == "/etc/fstab" && content.contains(&format!("/home/b cifs credentials={},", written[0])))));
        assert_ne!(cred_file("/mnt/a-b"), cred_file("/mnt/a/b"));
        // two lines, one file: it goes with the second
        let r2 = root(&[("/etc/fstab", &[line("/home/a", old), line("/home/b", old)].concat()), (old, "username=alice\npassword=alicepw\n")]);
        let removes = |ctx: &Ctx, t: &str| unmount_plan(ctx, &read(ctx), t).unwrap().steps.iter().any(|s| matches!(s, Step::Remove { path } if path == old));
        assert!(!removes(&Ctx::fake(r2.clone(), Family::Debian, &[]), "/home/a"));
        r2.write_atomic("/etc/fstab", line("/home/b", old).as_bytes(), 0o644, None).unwrap();
        assert!(removes(&Ctx::fake(r2.clone(), Family::Debian, &[]), "/home/b"));
        for r in [r, r2] {
            let _ = std::fs::remove_dir_all(&r.0);
        }
    }

    /// No password in a preview, the history or the log: not the credentials file's, replaced or removed, nor
    /// one written into fstab by hand, next to the line that changes.
    #[test]
    fn passwords_are_never_shown() {
        let fstab = "//nas/pub /mnt/p cifs username=u,password=in-fstab,nofail 0 0\n//nas/data /home/a cifs credentials=/etc/ctrlpanel/cifs/home-a,nofail 0 0\n//nas/q /mnt/q cifs nofail,pass=in-fstab 0 0\n";
        let r = root(&[("/etc/fstab", fstab), ("/etc/ctrlpanel/cifs/home-a", "username=alice\npassword=alicepw\n"), ("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/sh\n")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let e = crate::engine::Engine::new(r.clone(), false);
        let over = Plan::new("t", "t").step(Step::Write { path: "/etc/ctrlpanel/cifs/home-a".into(), content: "username=bob\npassword=bobpw\n".into(), mode: 0o600 });
        let forget = unmount_plan(&ctx, &read(&ctx), "/home/a").unwrap();
        for p in [&over, &forget] {
            let shown = e.preview(p).into_iter().map(|l| l.text).collect::<Vec<_>>().join("\n");
            assert!(!["alicepw", "bobpw", "in-fstab"].iter().any(|w| shown.contains(w)), "{shown}");
        }
        assert!(e.preview(&forget).iter().any(|l| l.text.contains("username=u,password=(hidden),nofail")) && e.preview(&forget).iter().any(|l| l.text.ends_with("nofail,pass=(hidden) 0 0")), "the rest of the line is");
        let rec = e.apply(&forget).unwrap();
        assert!(!r.exists("/etc/ctrlpanel/cifs/home-a"));
        let told = format!("{}\n{}\n{}", serde_json::to_string(&e.history()).unwrap(), r.read_string("/var/lib/ctrlpanel/changes.log").unwrap(), crate::app::undo_lines(&e, &rec).join("\n"));
        assert!(!told.contains("alicepw") && !told.contains("in-fstab"), "{told}");
        e.rollback(&rec.id).unwrap();
        assert_eq!(r.read_string("/etc/ctrlpanel/cifs/home-a").unwrap(), "username=alice\npassword=alicepw\n");
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// Nor in what `fstab --json` and `shares --json` print, which is made to be passed on; the options are
    /// there all the same, and the panel itself still works with the real ones.
    #[test]
    fn a_password_in_fstab_is_not_listed() {
        let r = root(&[("/etc/fstab", "//nas/pub /mnt/p cifs username=u,password=in-fstab,nofail 0 0\n")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let (st, entries) = (read(&ctx), crate::sys::manage::fstab(&r.read_string("/etc/fstab").unwrap(), &Default::default()));
        assert!(st.mounts[0].options.contains("in-fstab") && entries[0].options.contains("in-fstab"));
        for json in [serde_json::to_string(&st).unwrap(), serde_json::to_string(&entries).unwrap()] {
            assert!(!json.contains("in-fstab") && json.contains("username=u,password=(hidden),nofail"), "{json}");
        }
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// Taking an export away never starts a server that is stopped: that published the ones left. The root
    /// directory's export, which the panel can add, it can take away too.
    #[test]
    fn stopping_an_export_starts_nothing() {
        let r = root(&[(NFS_FILE, "/srv/a 10.0.0.0/24(rw)\n/srv/b 10.0.0.0/24(rw)\n/ 10.0.0.5(ro)\n"), ("/run/systemd/system/x", "")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[("exportfs -v", 0, "")]);
        let s = read(&ctx);
        assert!(s.systemd && !s.nfs_active);
        for path in ["/srv/a", "/srv/a/", "/"] {
            let p = nfs_remove_plan(&ctx, &s, path, None).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert!(matches!(&p.steps[..], [Step::Write { content, .. }] if content.contains("/srv/b ") && content.contains("10.0.0.5") == (path != "/")), "{path}: {:?}", p.steps);
        }
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// Rolling back an unmount mounts the share as it was: read-only stays read-only and Kerberos stays; one
    /// whose password isn't known can't be mounted again, which is said instead of tried. And rolling
    /// back a mount whose password was typed unmounts it.
    #[test]
    fn unmounting_and_mounting_are_undone_as_they_were() {
        let mount = |kind: &str, options: &str| State { mounts: vec![Mount { kind: kind.into(), source: "srv:/x".into(), target: "/mnt/x".into(), options: options.into(), mounted: true, ..Default::default() }], ..Default::default() };
        let r = root(&[("/etc/fstab", ""), ("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/sh\n")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let undo = |s: &State| {
            let p = unmount_plan(&ctx, s, "/mnt/x").unwrap();
            let Step::Run { undo, .. } = &p.steps[0] else { panic!() };
            (undo.as_ref().map(|u| u.join(" ")), p.notes.join("\n"))
        };
        assert_eq!(undo(&mount("nfs", "ro,relatime,vers=4.2,soft,sec=krb5p,clientaddr=10.0.0.1,local_lock=none,addr=10.0.0.5")).0.as_deref(), Some("mount -t nfs -o ro,relatime,vers=4.2,soft,sec=krb5p,local_lock=none srv:/x /mnt/x"));
        assert_eq!(undo(&mount("smb", "ro,vers=3.1.1,sec=none,uid=0,addr=10.0.0.5")).0.as_deref(), Some("mount -t cifs -o ro,vers=3.1.1,sec=none,uid=0 srv:/x /mnt/x"));
        let (none, notes) = undo(&mount("smb", "rw,vers=3.1.1,username=alice,uid=0"));
        assert!(none.is_none() && notes.contains("password"), "{none:?} {notes}");
        let p = mount_plan(&ctx, &State::default(), "smb", "//nas/team", "/mnt/team", "alice", "").unwrap();
        let written = p.steps.iter().rposition(|s| matches!(s, Step::Write { .. })).unwrap();
        assert!(p.steps[written..].iter().any(|s| matches!(s, Step::Run { undo: Some(u), .. } if u.join(" ").contains("umount") && u.last().unwrap() == "/mnt/team")), "{:?}", p.steps);
        let _ = std::fs::remove_dir_all(&r.0);
    }

    /// Mounts: NFS with automount and nofail; SMB with a credentials file and the password asked
    /// in the terminal; guest; refusals.
    #[test]
    fn mounts() {
        let r = root(&[("/etc/fstab", "UUID=a / ext4 defaults 0 1\n"), ("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/sh\n")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let s = st();
        let p = mount_plan(&ctx, &s, "nfs", "nas:/srv/a", "/mnt/a", "", "").unwrap();
        let w = p.steps.iter().find_map(|x| match x { Step::Write { path, content, .. } if path == "/etc/fstab" => Some(content.clone()), _ => None }).unwrap();
        assert!(w.ends_with("nas:/srv/a /mnt/a nfs _netdev,nofail,x-systemd.automount,x-systemd.idle-timeout=600 0 0\n"), "{w}");
        assert!(p.steps.iter().any(|x| matches!(x, Step::Run { argv, .. } if argv.join(" ") == "mount /mnt/a")));
        let p = mount_plan(&ctx, &s, "smb", "//nas/team", "/mnt/team", "alice", "alice").unwrap();
        let w = p.steps.iter().find_map(|x| match x { Step::Write { path, content, .. } if path == "/etc/fstab" => Some(content.clone()), _ => None }).unwrap();
        assert!(w.contains("//nas/team /mnt/team cifs credentials=/etc/ctrlpanel/cifs/mnt-team,uid=1000,gid=1000,_netdev,nofail,x-systemd.automount"), "{w}");
        assert!(!w.contains("password"));
        assert!(p.steps.iter().any(|x| matches!(x, Step::Write { path, content, mode: 0o600 } if path == "/etc/ctrlpanel/cifs/mnt-team" && content == "username=alice\n")));
        assert_eq!(&p.then_run[..2], ["sh", "-c"]);
        assert_eq!(&p.then_run[4..], ["alice", "nas", "/etc/ctrlpanel/cifs/mnt-team", "/mnt/team"]);
        let p = mount_plan(&ctx, &s, "smb", "//nas/pub", "/mnt/pub", "guest", "").unwrap();
        assert!(p.then_run.is_empty() && p.steps.iter().any(|x| matches!(x, Step::Write { content, .. } if content.contains("cifs guest,_netdev"))));
        for (k, src, t) in [("nfs", "nas/srv", "/mnt/x"), ("smb", "nas/x", "/mnt/x"), ("nfs", "nas:/srv", "rel"), ("smb", "//n;as/x", "/mnt/x"), ("ftp", "x", "/mnt/x")] {
            assert!(mount_plan(&ctx, &s, k, src, t, "", "").is_err(), "{k} {src} {t}");
        }
        assert!(mount_plan(&ctx, &s, "smb", "//nas/x", "/mnt/x", "alice", "nobody").unwrap_err().contains("Owner"));
        assert_eq!(cred_file("/mnt/team share"), "/etc/ctrlpanel/cifs/mnt-team+20share");
        let _ = std::fs::remove_dir_all(&r.0);
    }

    #[test]
    fn escapes() {
        assert_eq!(unescape("/a\\040b\\011c"), "/a b\tc");
        assert_eq!(escape("/a b"), "/a\\040b");
        assert!(valid_opts("sync,no_subtree_check,sec=krb5p,fsid=0,anonuid=65534").is_ok());
        assert!(valid_opts("rw,foo").is_err() && valid_opts("sec=$(x)").is_err());
        assert!(valid_share_name("team") && valid_share_name("hidden$") && !valid_share_name("homes") && !valid_share_name("a]b"));
    }
}
