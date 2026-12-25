// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! systemd units that start at boot: list (with this boot's start times), start at boot or
//! not, start/stop now, mask, the default target.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use super::*;
use crate::engine::{Keep, Step};
use crate::sys::systemd;
use crate::util::{bin_path, now_epoch, run, sanitize};

/// A unit file that can start by itself (service, socket, timer or path), as the Startup view
/// and `ctrlpanel startup` list it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct UnitFile {
    /// The unit's name (ssh.service, getty@tty3.service).
    pub name: String,
    /// Its type, the part after the last dot: service, socket, timer or path.
    pub kind: String,
    /// Unit file state as `systemctl is-enabled` names it: enabled, disabled, static, masked…
    pub state: String,
    /// active, inactive, failed… (empty when the unit isn't loaded)
    pub active: String,
    /// Description= from systemd, or from the unit file when the unit isn't loaded.
    pub description: String,
    /// Seconds the unit took to start during this boot (`systemd-analyze blame`).
    pub boot_secs: Option<f64>,
    /// For a socket: the units it triggers that are running now. A service started through
    /// its socket keeps the listening descriptor, so stopping only the socket stops nothing,
    /// and starting the socket again fails while the service holds the port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers_active: Vec<String>,
    /// Units it conflicts with (Conflicts=, either way round) that are running now: systemd stops
    /// them when this one starts (Ubuntu 22.04's ssh.socket and ssh.service, chronyd and
    /// systemd-timesyncd).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts_running: Vec<String>,
    /// …and those that start at boot: with both enabled, boot pulls in two units systemd won't
    /// run together.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts_at_boot: Vec<String>,
    /// Links that pull it in at boot: `/etc/systemd/system/<target>.{wants,requires,upholds}/<unit>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    /// Some of those links aren't what its `[Install]` section creates (wired in by hand), so
    /// `systemctl enable` couldn't put them back: disabling removes the links themselves.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_hand: bool,
    /// Drop-in files in /etc or /run that change the unit (`<unit>.d/*.conf`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropins: Vec<String>,
    /// A System V init script turned into a unit by systemd-sysv-generator (systemd < 260).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sysv: bool,
    /// The units that need it, for the preview of taking it away. None: not looked up, or systemctl
    /// didn't say.
    #[serde(skip)]
    pub needed: Option<systemd::Needed>,
}

impl UnitFile {
    /// Starts at boot: `enabled` (enabled-runtime lasts only until the next boot, so it doesn't
    /// count).
    pub fn at_boot(&self) -> bool {
        self.state == "enabled"
    }
    /// Masked, permanently or until the next boot (masked-runtime).
    pub fn masked(&self) -> bool {
        self.state.starts_with("masked")
    }
    /// Up or on its way: active, activating, reloading or refreshing.
    pub fn running(&self) -> bool {
        matches!(self.active.as_str(), "active" | "activating" | "reloading" | "refreshing")
    }
    /// A template (getty@.service): it runs only as instances (getty@tty1.service).
    pub fn template(&self) -> bool {
        self.name.contains("@.")
    }
    /// The "at boot" column: yes/no/masked/…, with how it is wired when that matters.
    pub fn boot_label(&self) -> String {
        let base = match self.state.as_str() {
            "enabled" => "yes",
            "disabled" => "no",
            "enabled-runtime" => "this boot only",
            "masked" | "masked-runtime" => "masked",
            other => other,
        };
        if self.sysv {
            format!("{base} (SysV)")
        } else if self.by_hand && self.at_boot() {
            format!("{base} (by hand)")
        } else {
            base.to_string()
        }
    }
}

/// Unit directories in priority order (systemd.unit(5)); the first one with the file wins.
const UNIT_DIRS: [&str; 5] = ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];
/// The `TARGET.KIND/` directories that pull a unit in: WantedBy= makes `.wants` links,
/// RequiredBy= `.requires` and UpheldBy= `.upholds` (systemd.unit(5)).
pub(crate) const LINK_KINDS: [&str; 3] = ["wants", "requires", "upholds"];

/// Every link in `/etc/systemd/system/<target>.{wants,requires,upholds}/`: (unit, link path).
pub fn boot_links(root: &Root) -> Vec<(String, String)> {
    let base = "/etc/systemd/system";
    let mut out = Vec::new();
    for d in root.list(base) {
        if !LINK_KINDS.iter().any(|k| d.ends_with(&format!(".{k}"))) {
            continue;
        }
        for u in root.list(&format!("{base}/{d}")).into_iter().filter(|u| !u.starts_with('.') && valid_unit(u)) {
            out.push((u.clone(), format!("{base}/{d}/{u}")));
        }
    }
    out
}

/// The unit file systemd would load for `unit` (an instance uses its template), following an
/// /etc link to a file elsewhere; None if there is none or it is masked.
pub fn fragment(root: &Root, unit: &str) -> Option<String> {
    // getty@tty3.service -> getty@.service: an instance with no file of its own uses its
    // template's
    let template = unit.split_once('@').and_then(|(b, rest)| rest.rsplit_once('.').map(|(_, ext)| format!("{b}@.{ext}")));
    for name in std::iter::once(unit.to_string()).chain(template) {
        for d in UNIT_DIRS {
            let p = format!("{d}/{name}");
            if root.exists(&p) {
                let real = resolve(root, &p);
                // the first directory holding the name decides, even when it masks the unit (a link to
                // /dev/null) or holds a directory there
                return (real != "/dev/null" && root.stat(&real).is_some_and(|m| !m.is_dir)).then_some(real);
            }
        }
    }
    None
}

/// Keys of a unit file's `[Install]` section (WantedBy=, RequiredBy=, UpheldBy=, Alias=, Also=,
/// DefaultInstance=), with space-separated lists split.
pub fn install_keys(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut install = false;
    for l in text.lines().map(str::trim) {
        if l.starts_with('[') {
            install = l == "[Install]";
            continue;
        }
        // comments start with # or ; (systemd.syntax(7))
        if !install || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            // one pair per list item. Not modelled: an empty value (systemd resets the list) and lines
            // continued with a backslash.
            for item in v.split_whitespace() {
                out.push((k.trim().to_string(), item.to_string()));
            }
        }
    }
    out
}

/// The links `systemctl enable` creates for `unit` from its `[Install]` section.
pub fn expected_links(unit: &str, keys: &[(String, String)]) -> Vec<String> {
    keys.iter()
        .filter_map(|(k, t)| {
            let kind = match k.as_str() {
                "WantedBy" => "wants",
                "RequiredBy" => "requires",
                "UpheldBy" => "upholds",
                _ => return None,
            };
            Some(format!("/etc/systemd/system/{t}.{kind}/{unit}"))
        })
        .collect()
}

/// Every link `systemctl enable UNIT` makes, with the unit it is for: UNIT's own (WantedBy= and the
/// like, and Alias=), then those of the units its Also= names, and theirs. None when a name in it
/// holds a specifier (%i), which only systemd can fill in.
fn enable_links(root: &Root, unit: &str) -> Option<Vec<(String, String)>> {
    let mut units = vec![unit.to_string()];
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(u) = units.get(i).cloned() {
        i += 1;
        let keys = fragment(root, &u).and_then(|f| root.read_string(&f)).map(|t| install_keys(&t)).unwrap_or_default();
        if keys.iter().any(|(_, v)| v.contains('%')) {
            return None;
        }
        out.extend(expected_links(&u, &keys).into_iter().map(|l| (u.clone(), l)));
        out.extend(keys.iter().filter(|(k, v)| k == "Alias" && valid_unit(v)).map(|(_, v)| (u.clone(), format!("/etc/systemd/system/{v}"))));
        for (_, v) in keys.iter().filter(|(k, v)| k == "Also" && valid_unit(v)) {
            if !units.contains(v) {
                units.push(v.clone());
            }
        }
    }
    Some(out)
}

/// The file of a unit that is linked into /etc/systemd/system from outside systemd's directories
/// (`systemctl link`, or `systemctl enable /PATH`). None for any other unit: one with its file in
/// one of those directories is still there when the links to it are gone.
fn linked_from(root: &Root, unit: &str) -> Option<String> {
    let p = format!("/etc/systemd/system/{unit}");
    let real = resolve(root, &p);
    (is_symlink(root, &p) && real != "/dev/null" && !UNIT_DIRS.iter().any(|d| real.starts_with(&format!("{d}/")))).then_some(real)
}

/// Fill in links, by-hand wiring, drop-ins and SysV origin from the file system.
pub fn annotate(root: &Root, u: &mut UnitFile, links: &[(String, String)]) {
    // the boot links that name this unit
    u.links = links.iter().filter(|(n, _)| *n == u.name).map(|(_, p)| p.clone()).collect();
    if !u.links.is_empty() {
        // the links its own `[Install]` section (its template's, for an instance) explains are the
        // ones `systemctl enable` makes; any other link was made by hand
        let keys = fragment(root, &u.name).and_then(|f| root.read_string(&f)).map(|t| install_keys(&t)).unwrap_or_default();
        let expected = expected_links(&u.name, &keys);
        u.by_hand = u.links.iter().any(|l| !expected.contains(l));
    }
    // drop-ins from an administrator (/etc) or made at run time (/run); vendor drop-ins under
    // /usr come with the package
    for d in ["/etc/systemd/system", "/run/systemd/system"] {
        let dir = format!("{d}/{}.d", u.name);
        u.dropins.extend(root.list(&dir).into_iter().filter(|f| f.ends_with(".conf")).map(|f| format!("{dir}/{f}")));
    }
    // systemd-sysv-generator turns /etc/init.d/NAME into a `generated` unit; whether it starts
    // at boot is up to its S links in /etc/rc2.d to rc5.d (S, a two-digit order, the name)
    let base = u.name.strip_suffix(".service").unwrap_or("");
    if u.state == "generated" && !base.is_empty() && sysv_script(root, base).is_some() {
        u.sysv = true;
        u.state = if sysv_started(root, base) { "enabled".into() } else { "disabled".into() };
    }
}

/// Where SysV init scripts live: Debian's /etc/init.d, and /etc/rc.d/init.d on Fedora and RHEL,
/// whose systemd is built to read that (`-Dsysvinit-path=/etc/rc.d/init.d`; chkconfig links
/// /etc/init.d there).
pub(crate) const SYSV_DIRS: [&str; 2] = ["/etc/init.d", "/etc/rc.d/init.d"];

/// The init script NAME, in the first of [`SYSV_DIRS`] that has it.
pub(crate) fn sysv_script(root: &Root, name: &str) -> Option<String> {
    SYSV_DIRS.iter().map(|d| format!("{d}/{name}")).find(|p| root.exists(p))
}

/// An S link (S, a two-digit order, the name) for NAME in a runlevel 2 to 5 directory:
/// /etc/rcN.d (Debian; a link to rc.d/rcN.d on RHEL), or /etc/rc.d/rcN.d.
pub(crate) fn sysv_started(root: &Root, name: &str) -> bool {
    (2..=5).any(|lvl| [format!("/etc/rc{lvl}.d"), format!("/etc/rc.d/rc{lvl}.d")].iter().any(|d| root.list(d).iter().any(|f| f.starts_with('S') && f.get(3..) == Some(name))))
}

/// A unit's SourcePath= is an init script: in /etc/init.d, or /etc/rc.d/init.d on RHEL.
fn sysv_source(path: &str) -> bool {
    let p = path.trim();
    SYSV_DIRS.iter().any(|d| p.strip_prefix(d).is_some_and(|rest| rest.len() > 1 && rest.starts_with('/') && !rest[1..].contains('/')))
}

/// A unit's type: the part of its name after the last dot.
fn kind_of(unit: &str) -> String {
    unit.rsplit_once('.').map(|(_, k)| k.to_string()).unwrap_or_default()
}

/// `systemctl list-unit-files --no-legend --plain`: name, state (and a preset column).
pub fn parse_unit_files(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            Some((sanitize(f.next()?), sanitize(f.next()?)))
        })
        .collect()
}

/// Every service, socket, timer and path unit file with its enablement, current state, start
/// time in this boot, boot links, drop-ins and description. An error only when systemctl
/// listed nothing at all.
pub fn unit_files() -> Result<Vec<UnitFile>, String> {
    let o = run(&["systemctl", "list-unit-files", "--type=service,socket,timer,path", "--no-legend", "--plain", "--no-pager"]);
    // use whatever was listed, even with a non-zero exit; fail only when nothing was
    if !o.ok() && o.out.trim().is_empty() {
        return Err(o.reason());
    }
    let mut map: BTreeMap<String, UnitFile> =
        parse_unit_files(&o.out).into_iter().map(|(n, st)| (n.clone(), UnitFile { kind: kind_of(&n), name: n, state: st, ..Default::default() })).collect();
    let root = Root::default();
    let links = boot_links(&root);
    // Enabled template instances (getty@tty3.service) aren't in list-unit-files.
    for (n, _) in &links {
        if n.contains('@') && !n.contains("@.") && !map.contains_key(n) {
            map.insert(n.clone(), UnitFile { name: n.clone(), kind: kind_of(n), state: "enabled".into(), ..Default::default() });
        }
    }
    // the loaded units' current state and description (list-units knows no others)
    if let Ok(units) = crate::sys::systemd::units("service,socket,timer,path") {
        for u in units {
            if let Some(uf) = map.get_mut(&u.name) {
                uf.active = u.active;
                uf.description = u.description;
            }
        }
    }
    // how long each unit took to start during this boot
    let blame = blame();
    for uf in map.values_mut() {
        uf.boot_secs = blame.get(&uf.name).copied();
        annotate(&root, uf, &links);
        // Units that aren't loaded have no description from systemd; the file has one.
        if let Some(text) = fragment(&root, &uf.name).and_then(|p| root.read_string(&p)).filter(|_| uf.description.is_empty()) {
            uf.description = unit_description(&text);
        }
    }
    Ok(map.into_values().collect())
}

/// Description= of a unit file's `[Unit]` section (the last one wins, as in systemd).
pub fn unit_description(text: &str) -> String {
    let mut in_unit = false;
    let mut found = String::new();
    for t in text.lines().map(str::trim) {
        if t.starts_with('[') {
            in_unit = t == "[Unit]";
        // `Description = x` counts too: systemd allows whitespace around the =
        } else if let Some(v) = t.strip_prefix("Description").and_then(|r| r.trim_start().strip_prefix('=')).filter(|_| in_unit) {
            found = sanitize(v.trim());
        }
    }
    found
}

/// One unit's state, for the command line.
pub fn lookup_unit(name: &str) -> Result<UnitFile, String> {
    if !valid_unit(name) {
        return Err(format!("\"{name}\" isn't a unit name (for example ssh.service)"));
    }
    // is-enabled prints the state (enabled, static, masked, not-found, ...) even when its exit
    // status is non-zero, so the output decides
    let state = run(&["systemctl", "is-enabled", "--", name]);
    let st = sanitize(state.out.lines().next().unwrap_or("").trim());
    if st.is_empty() || st == "not-found" {
        return Err(format!("{name}: no such unit"));
    }
    let active = sanitize(run(&["systemctl", "is-active", "--", name]).out.trim());
    let description = sanitize(run(&["systemctl", "show", "-p", "Description", "--value", "--", name]).out.trim());
    // for a socket: the units it triggers (Triggers=) that are up now
    let mut triggers_active = Vec::new();
    if name.ends_with(".socket") {
        for t in run(&["systemctl", "show", "-p", "Triggers", "--value", "--", name]).out.split_whitespace().filter(|t| valid_unit(t)) {
            if matches!(run(&["systemctl", "is-active", "--", t]).out.trim(), "active" | "activating" | "reloading") {
                triggers_active.push(t.to_string());
            }
        }
    }
    let (conflicts_running, conflicts_at_boot) = conflicts(name);
    let mut u = UnitFile { name: name.to_string(), kind: kind_of(name), state: st, active, description, triggers_active, conflicts_running, conflicts_at_boot, needed: systemd::needed(&run, name), ..Default::default() };
    // is-enabled already answers for SysV scripts (through systemd-sysv-install); keep that.
    let sysv_state = u.state.clone();
    let root = Root::default();
    annotate(&root, &mut u, &boot_links(&root));
    // for a SysV unit is-enabled answers enabled or disabled rather than `generated`, so
    // annotate() can't spot it; a SourcePath= in an init script directory gives it away
    if !u.sysv && sysv_script(&root, name.strip_suffix(".service").unwrap_or("")).is_some() && sysv_source(&run(&["systemctl", "show", "-p", "SourcePath", "--value", "--", name]).out) {
        u.sysv = true;
    }
    if u.sysv {
        u.state = sysv_state;
    }
    Ok(u)
}

/// The services, sockets, timers and paths `name` conflicts with (Conflicts= and ConflictedBy=;
/// targets such as shutdown.target are left out), split into those running now and those that
/// start at boot. A service also checks its same-named socket: systemd unloads an inactive
/// socket, which then leaves the service's ConflictedBy= empty.
fn conflicts(name: &str) -> (Vec<String>, Vec<String>) {
    let mut peers: Vec<String> = Vec::new();
    let mut add = |text: &str| {
        for t in text.split_whitespace() {
            if valid_unit(t) && t != name && matches!(kind_of(t).as_str(), "service" | "socket" | "timer" | "path") && !peers.iter().any(|p| p == t) {
                peers.push(t.to_string());
            }
        }
    };
    add(&run(&["systemctl", "show", "-p", "Conflicts", "-p", "ConflictedBy", "--value", "--", name]).out);
    if let Some(stem) = name.strip_suffix(".service") {
        let sock = format!("{stem}.socket");
        if run(&["systemctl", "show", "-p", "Conflicts", "--value", "--", &sock]).out.split_whitespace().any(|t| t == name) {
            add(&sock);
        }
    }
    let mut running = Vec::new();
    let mut at_boot = Vec::new();
    for p in peers {
        if matches!(run(&["systemctl", "is-active", "--", &p]).out.trim(), "active" | "activating" | "reloading") {
            running.push(p.clone());
        }
        if run(&["systemctl", "is-enabled", "--", &p]).out.trim() == "enabled" {
            at_boot.push(p);
        }
    }
    (running, at_boot)
}

/// systemd time spans: "1min 2.345s", "123ms", "2.001s", "1h 2min 3.4s", "500us".
pub fn parse_duration(s: &str) -> Option<f64> {
    let mut total = 0.0;
    let mut any = false;
    for tok in s.split_whitespace() {
        // a number, then its unit; any unit not listed below fails the whole span
        let idx = tok.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
        let (num, unit) = tok.split_at(idx);
        let n: f64 = num.parse().ok()?;
        total += n * match unit {
            // systemd prints `us` (format_timespan); the micro sign is accepted as systemd's own
            // parser accepts it
            "us" | "µs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "min" => 60.0,
            "h" => 3600.0,
            "d" => 86400.0,
            _ => return None,
        };
        any = true;
    }
    any.then_some(total)
}

/// `systemd-analyze blame`: `<time span> <unit>` per line.
pub fn parse_blame(text: &str) -> Vec<(String, f64)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let at = l.rfind(char::is_whitespace)?;
            Some((sanitize(l[at..].trim()), parse_duration(l[..at].trim())?))
        })
        .collect()
}

/// Start-up time per unit in this boot, from `systemd-analyze blame`; empty when that can't run.
pub fn blame() -> HashMap<String, f64> {
    parse_blame(&run(&["systemd-analyze", "blame", "--no-pager"]).out).into_iter().collect()
}

/// `systemd-analyze critical-chain` without its two explanatory header lines.
pub fn parse_chain(text: &str) -> Vec<String> {
    text.lines().skip_while(|l| l.trim().is_empty() || l.starts_with("The time")).map(sanitize).collect()
}

/// A change to how a unit starts, as the Startup view and `ctrlpanel startup` ask for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitAction {
    /// Start at boot (`systemctl enable`).
    Enable,
    /// Don't start at boot (`systemctl disable`).
    Disable,
    /// Start now, and at boot.
    EnableNow,
    /// Stop now, and don't start at boot.
    DisableNow,
    /// Block every start, even when another unit needs it (`systemctl mask`: a link to /dev/null).
    Mask,
    /// Lift a mask (it doesn't enable or start the unit).
    Unmask,
}

/// Units whose absence breaks logging, logins or device handling.
pub const CORE_UNITS: [&str; 10] = [
    "systemd-journald.service",
    "systemd-journald.socket",
    "systemd-journald-dev-log.socket",
    "systemd-logind.service",
    "dbus.service",
    "dbus.socket",
    "dbus-broker.service",
    "systemd-udevd.service",
    "systemd-udevd-control.socket",
    "systemd-udevd-kernel.socket",
];

/// What can break when a unit stops or doesn't start, for the warning shown with the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    /// Stopping it can cut off remote access.
    Remote,
    /// Networking (and so this session) can go down.
    Network,
    /// The firewall isn't loaded: the machine runs unprotected.
    Firewall,
    /// Security events stop being recorded.
    Audit,
    /// cloud-init sets up networking, users and SSH keys at boot on cloud images.
    Cloud,
}

/// What breaks if this unit doesn't start.
pub fn boot_risk(unit: &str) -> Option<(Risk, &'static str)> {
    // the name without its suffix: a service and its socket count alike
    let base = unit.rsplit_once('.').map_or(unit, |(b, _)| b);
    match base {
        "ssh" | "sshd" => Some((Risk::Remote, "this is part of the SSH server: when neither ssh.service nor ssh.socket starts, remote logins fail")),
        "NetworkManager" | "systemd-networkd" | "networking" | "wpa_supplicant" | "systemd-resolved" | "network" => {
            Some((Risk::Network, "networking depends on this unit: the machine may come up without a network, and stopping it now can cut this session off"))
        }
        "ufw" | "firewalld" | "nftables" | "iptables" | "netfilter-persistent" => Some((Risk::Firewall, "this loads the firewall: without it the machine runs unprotected")),
        "auditd" => Some((Risk::Audit, "this is the audit daemon: security events stop being recorded")),
        _ if base.starts_with("cloud-init") || base.starts_with("cloud-config") || base.starts_with("cloud-final") => {
            Some((Risk::Cloud, "cloud-init sets up networking, users and SSH keys at boot on cloud images"))
        }
        _ => None,
    }
}

/// Why `systemctl enable` or `disable` can't change this unit, if it can't: states with no
/// `[Install]` links of their own (static, generated, transient, alias, indirect), and
/// templates, which only their instances can be.
fn refuse_state(u: &UnitFile, verb: &str) -> Result<(), String> {
    let n = &u.name;
    match u.state.as_str() {
        "static" => Err(format!("{n} is static: it has no [Install] section and starts only when another unit needs it (mask it to block it)")),
        "generated" => Err(format!("{n} is generated at boot by a systemd generator (for example from /etc/fstab): change its source, or mask it")),
        "transient" => Err(format!("{n} is transient: it was created at runtime and doesn't start at boot")),
        "alias" => Err(format!("{n} is an alias: {verb} the unit it points to")),
        "indirect" => Err(format!("{n} is started through other units (Also=, an alias or a template instance): {verb} those")),
        _ if u.template() => {
            let (base, ext) = n.split_once("@.").unwrap_or((n, "service"));
            Err(format!("{n} is a template: {verb} an instance such as {base}@NAME.{ext} with `ctrlpanel startup {verb} {base}@NAME.{ext}`"))
        }
        _ => Ok(()),
    }
}

/// A transient timer that reverts the change by itself after 180 s unless it is stopped.
/// Before it starts anything, the timer's service clears the start rate limit (`systemctl
/// reset-failed`) of the units it starts and of `also` (the services a socket triggers: one that
/// hits the limit fails its socket too), so a burst of earlier starts can't stop the safety net.
fn revert_guard(unit: &str, cmd: &[String], also: &[String]) -> Step {
    // the units the command names (after `systemctl VERB`; options such as --now are skipped)
    let mut units: Vec<&str> = cmd.iter().skip(2).map(String::as_str).filter(|a| !a.starts_with('-') && valid_unit(a)).collect();
    for a in also.iter().map(String::as_str) {
        if valid_unit(a) && !units.contains(&a) {
            units.push(a);
        }
    }
    // absolute program paths (bin_path), so the timer doesn't depend on this process's PATH
    let mut argv = vec![
        bin_path("systemd-run"),
        format!("--unit={unit}"),
        format!("--on-active={}", crate::sys::keep::TIMER_SECS),
        "--timer-property=AccuracySec=1s".into(),
        "--description=ctrlpanel: undo the startup change unless it is confirmed".into(),
    ];
    if !units.is_empty() {
        // the `-` prefix: a failing reset-failed doesn't stop the service (systemd.service(5))
        argv.push(format!("--property=ExecStartPre=-{} reset-failed {}", bin_path("systemctl"), units.join(" ")));
    }
    argv.extend(cmd.iter().cloned());
    Step::Guard { argv }
}

/// Whether the unit `by` needs `unit` by its own file, a drop-in, or a link that came with a package:
/// that stays when the links to `unit` in /etc/systemd/system are gone.
fn names_unit(root: &Root, by: &str, unit: &str) -> bool {
    let dropins = UNIT_DIRS.iter().flat_map(|d| root.list(&format!("{d}/{by}.d")).into_iter().filter(|f| f.ends_with(".conf")).map(move |f| format!("{d}/{by}.d/{f}")));
    // (a specifier, foo@%i.service, may stand for it)
    let named = |t: &str| t.lines().filter_map(|l| l.split_once('=')).any(|(k, v)| matches!(k.trim(), "Requires" | "Requisite" | "Wants" | "BindsTo" | "Upholds") && v.split_whitespace().any(|w| w == unit || w.contains('%')));
    fragment(root, by).into_iter().chain(dropins).filter_map(|f| root.read_string(&f)).any(|t| named(&t))
        || UNIT_DIRS[1..].iter().any(|d| LINK_KINDS.iter().any(|k| is_symlink(root, &format!("{d}/{by}.{k}/{unit}"))))
}

/// The plan for one action on a unit, or why it can't be done. Stopping, disabling or masking
/// a core unit is refused; stopping a remote-access or network unit now arms the 180-second
/// revert timer before anything else. The notes say what to expect.
pub fn unit_plan(root: &Root, u: &UnitFile, action: UnitAction) -> Result<Plan, String> {
    let n = u.name.as_str();
    if !valid_unit(n) {
        return Err(format!("\"{n}\" isn't a unit name"));
    }
    // the actions that keep the unit from running
    let blocks = matches!(action, UnitAction::Disable | UnitAction::DisableNow | UnitAction::Mask);
    if blocks && CORE_UNITS.contains(&n) {
        return Err(format!("refusing: {n} is a core system unit; without it logging, logins or devices stop working"));
    }
    let run2 = |a: &[&str], b: &[&str]| Step::run_undo(a, b);
    // `systemctl enable` and `disable` aren't each other's opposite where the unit's file is linked
    // in from elsewhere (disable takes that link away as well), or where they also change the units
    // its Also= names (they may have been on, or off, on their own): the links are undone then
    let linked = linked_from(root, n);
    let wiring = if u.sysv { Vec::new() } else { enable_links(root, n).unwrap_or_default() };
    let also = |there: bool| wiring.iter().any(|(x, l)| x != n && root.exists(l) == there);
    let mut exact = false;
    let mut plan = match action {
        UnitAction::Enable | UnitAction::EnableNow => {
            if u.masked() {
                return Err(format!("{n} is masked: unmask it first"));
            }
            refuse_state(u, "enable")?;
            let now = action == UnitAction::EnableNow;
            // nothing to do: it already starts at boot (and runs, for start-now)
            if u.at_boot() && (!now || u.running()) {
                return Err(format!("{n} already starts at boot{}", if now { " and is running" } else { "" }));
            }
            let mut p = Plan::new(format!("{}: {n}", if now { "Start now and at boot" } else { "Start at boot" }), "startup");
            // systemd refuses to start a socket while the service it triggers is running on its
            // own ("Socket service … already active, refusing"): stop the service, start the
            // socket, then start the service again so it takes over the socket.
            let handoff: Vec<&String> = if now && !u.running() { u.triggers_active.iter().filter(|t| valid_unit(t)).collect() } else { Vec::new() };
            // units systemd won't run alongside this one (Conflicts=): starting it would stop them
            // anyway, so they're stopped as a step of their own that rollback can undo
            let rivals: Vec<&String> = if now && !u.running() { u.conflicts_running.iter().filter(|t| valid_unit(t) && !handoff.contains(t)).collect() } else { Vec::new() };
            // the handoff or a conflict stops the SSH or network service for a moment: arm the
            // revert timer, which starts it again, before anything else
            let risky = |x: &str| matches!(boot_risk(x), Some((Risk::Remote | Risk::Network, _)));
            let stopped: Vec<&String> = handoff.iter().chain(rivals.iter()).copied().collect();
            if !stopped.is_empty() && (risky(n) || stopped.iter().any(|s| risky(s))) {
                let t = format!("ctrlpanel-startup-revert-{}", now_epoch());
                let mut back = vec![bin_path("systemctl"), "start".into()];
                back.extend(stopped.iter().map(|h| h.to_string()));
                let also: Vec<String> = rivals.iter().map(|r| r.to_string()).collect();
                p.steps.push(revert_guard(&t, &back, &also));
                p.keep = Some(Keep { secs: 180, unit: format!("{t}.timer") });
            }
            for h in &handoff {
                p.steps.push(run2(&["systemctl", "stop", h], &["systemctl", "start", h]));
            }
            for r in &rivals {
                p.steps.push(run2(&["systemctl", "stop", r], &["systemctl", "start", r]));
                p.notes.push(format!("{r} conflicts with {n} (Conflicts=), so systemd won't run both: {r} is stopped first, and rollback starts it again"));
            }
            // start the unit itself (in a handoff, the socket)
            if now && !u.running() {
                p.steps.push(run2(&["systemctl", "start", n], &["systemctl", "stop", n]));
            }
            for h in &handoff {
                p.steps.push(run2(&["systemctl", "start", h], &["systemctl", "stop", h]));
                p.notes.push(format!("{h} is running on its own, and systemd won't start {n} while it does: {h} is stopped, {n} started, and {h} started again through it"));
            }
            // a conflicting unit that also starts at boot would leave systemd two units it won't run
            // together; it stops starting at boot, before this one starts to
            if !u.at_boot() {
                for r in u.conflicts_at_boot.iter().filter(|t| valid_unit(t)) {
                    p.steps.push(run2(&["systemctl", "disable", r], &["systemctl", "enable", r]));
                    p.notes.push(format!("{r} also starts at boot and conflicts with {n}: it no longer starts at boot, so boot doesn't have to drop one of them"));
                }
            }
            // Enable last: rollback then disables first, so an [Install] RequiredBy= link (ssh.socket
            // has one for ssh.service) can't pull the socket back in when the service restarts.
            if !u.at_boot() {
                let mut undo: Vec<&str> = vec!["systemctl", "disable", n];
                let new: Vec<&str> = wiring.iter().map(|(_, l)| l.as_str()).filter(|l| !root.exists(l)).collect();
                if (linked.is_some() || also(true)) && !new.is_empty() {
                    undo = [&["rm", "-f", "--"], new.as_slice()].concat();
                    p.after.push(vec!["systemctl".into(), "daemon-reload".into()]);
                    exact = true;
                }
                p.steps.push(run2(&["systemctl", "enable", n], &undo));
            }
            if !now {
                p.notes.push("takes effect at the next boot; it isn't started now".into());
            }
            p
        }
        UnitAction::Disable | UnitAction::DisableNow if u.state == "transient" => {
            if action != UnitAction::DisableNow || !u.running() {
                return Err(format!("{n} is transient: it was created at runtime and doesn't start at boot"));
            }
            Plan::new(format!("Stop transient unit: {n}"), "startup")
                .step(Step::run(&["systemctl", "stop", n]))
                .note("a transient unit is gone once stopped, so this can't be rolled back; it would not have survived a reboot anyway")
        }
        UnitAction::Disable | UnitAction::DisableNow => {
            if u.masked() {
                return Err(format!("{n} is masked, so it can't start at all; unmask it to change that"));
            }
            refuse_state(u, "disable")?;
            let now = action == UnitAction::DisableNow;
            if !u.at_boot() && (!now || !u.running()) {
                return Err(format!("{n} already doesn't start at boot{}", if now { " and isn't running" } else { "" }));
            }
            let mut p = Plan::new(format!("{}: {n}", if now { "Stop now and don't start at boot" } else { "Don't start at boot" }), "startup");
            // stopping a remote-access or network unit now: the revert timer, armed first, puts it back
            // as it was (enabled and started, or only started)
            let guarded = now && u.running() && matches!(boot_risk(n), Some((Risk::Remote | Risk::Network, _)));
            if guarded {
                let t = format!("ctrlpanel-startup-revert-{}", now_epoch());
                let systemctl = bin_path("systemctl");
                let back: Vec<String> = if u.at_boot() { vec![systemctl, "enable".into(), "--now".into(), n.into()] } else { vec![systemctl, "start".into(), n.into()] };
                p.steps.push(revert_guard(&t, &back, &u.triggers_active));
                p.keep = Some(Keep { secs: 180, unit: format!("{t}.timer") });
            }
            let mut links = u.links.clone();
            links.extend(wiring.iter().map(|(_, l)| l).filter(|l| !u.links.contains(l) && is_symlink(root, l)).cloned());
            if u.at_boot() && (linked.is_some() || !u.by_hand && also(false)) && !links.is_empty() {
                for path in links {
                    p.steps.push(Step::Unlink { path });
                }
                p.after.push(vec!["systemctl".into(), "daemon-reload".into()]);
                exact = true;
                let mut with: Vec<&str> = Vec::new();
                for (x, l) in &wiring {
                    if x != n && root.exists(l) && !with.contains(&x.as_str()) {
                        with.push(x);
                    }
                }
                if !with.is_empty() {
                    p.notes.push(format!("{n} is enabled and disabled together with others (Also= in its [Install] section): {} no longer start at boot either", with.join(", ")));
                }
                if let Some(file) = &linked {
                    p.notes.push(format!("{n} is linked in from {file}: systemctl disable would remove the unit itself, so only the links that start it are removed"));
                }
            } else if u.at_boot() && u.by_hand && !u.links.is_empty() {
                // `systemctl enable` can't recreate links its [Install] section doesn't name, so
                // remove (and on rollback restore) exactly the links that exist.
                for l in &u.links {
                    p.steps.push(Step::Unlink { path: l.clone() });
                }
                p.after.push(vec!["systemctl".into(), "daemon-reload".into()]);
                p.notes.push(format!("{n} is wired in by hand (links its [Install] section doesn't create), so the links themselves are removed; rollback puts them back"));
            } else if u.at_boot() {
                p.steps.push(run2(&["systemctl", "disable", n], &["systemctl", "enable", n]));
            }
            if now && u.running() {
                // links removed by hand count once systemd read its units again: until then those that
                // need this one by such a link would be stopped with it
                if p.steps.iter().any(|s| matches!(s, Step::Unlink { .. })) {
                    p.steps.push(run2(&["systemctl", "daemon-reload"], &["systemctl", "daemon-reload"]));
                }
                // Stop what the socket started first, so a rollback starts the socket (port free)
                // before the service, which then gets the socket's descriptor.
                for t in u.triggers_active.iter().filter(|t| valid_unit(t)) {
                    p.steps.push(run2(&["systemctl", "stop", t], &["systemctl", "start", t]));
                    p.notes.push(format!("{t} was started through {n} and would keep listening on its own, so it is stopped too"));
                }
                p.steps.push(run2(&["systemctl", "stop", n], &["systemctl", "start", n]));
            }
            if !now && u.running() {
                p.notes.push("it keeps running until it is stopped or the machine reboots".into());
            }
            p
        }
        UnitAction::Mask => {
            if u.masked() {
                return Err(format!("{n} is already masked"));
            }
            // `systemctl mask` makes /etc/systemd/system/NAME a link to /dev/null, so a real unit file
            // there is in the way
            let local = format!("/etc/systemd/system/{n}");
            if root.stat(&local).is_some_and(|m| !m.is_dir) && !is_symlink(root, &local) {
                return Err(format!("can't mask {n}: its unit file is {local}, where the mask link would go; disable it instead, or move the file to /usr/local/lib/systemd/system"));
            }
            let mut p = Plan::new(format!("Mask (block every start): {n}"), "startup").step(run2(&["systemctl", "mask", n], &["systemctl", "unmask", n]));
            p.notes.push("a masked unit can't start at all, not even when another unit needs it".into());
            if u.running() {
                p.notes.push("the running instance keeps running until it is stopped".into());
            }
            p
        }
        UnitAction::Unmask => {
            if !u.masked() {
                return Err(format!("{n} isn't masked"));
            }
            // A runtime mask lives in /run and needs --runtime to be lifted (and put back).
            let step = if u.state == "masked-runtime" {
                run2(&["systemctl", "unmask", "--runtime", n], &["systemctl", "mask", "--runtime", n])
            } else {
                run2(&["systemctl", "unmask", n], &["systemctl", "mask", n])
            };
            Plan::new(format!("Unmask: {n}"), "startup").step(step).note("unmasking doesn't enable or start it")
        }
    };
    // who needs it, those that require it first; disabled, not by a link that goes with it
    let mut needed = u.needed.clone();
    if let Some(needed) = needed.as_mut().filter(|_| u.at_boot() && matches!(action, UnitAction::Disable | UnitAction::DisableNow)) {
        let stays = |x: &String| !LINK_KINDS.iter().any(|k| u.links.contains(&format!("/etc/systemd/system/{x}.{k}/{n}"))) || names_unit(root, x, n);
        needed.require.retain(stays);
        needed.want.retain(stays);
    }
    let taken = match action {
        UnitAction::Disable => Some(systemd::Taken::Disabled),
        UnitAction::DisableNow => Some(systemd::Taken::Stopped),
        UnitAction::Mask => Some(systemd::Taken::Masked),
        UnitAction::Enable | UnitAction::EnableNow | UnitAction::Unmask => None,
    };
    if let Some(t) = taken {
        plan.notes.splice(0..0, systemd::need_notes(needed.as_ref(), t));
    }
    // the risk comes first among the notes
    if blocks && let Some((_, r)) = boot_risk(n) {
        plan.notes.insert(0, r.into());
    }
    if matches!(action, UnitAction::Enable | UnitAction::Disable) && !u.by_hand && !exact {
        plan.notes.push("rollback runs the opposite systemctl command, which recreates links from the unit's [Install] section".into());
    }
    if u.sysv && matches!(action, UnitAction::Enable | UnitAction::Disable | UnitAction::EnableNow | UnitAction::DisableNow) {
        plan.notes.push("this is a System V init script: systemctl hands the change to systemd-sysv-install (update-rc.d or chkconfig)".into());
    }
    if !u.dropins.is_empty() {
        plan.notes.push(format!("drop-ins change this unit: {}", u.dropins.join(", ")));
    }
    Ok(plan)
}

/// The target this machine boots into, or why it can't be told (no systemctl: a system that
/// doesn't boot with systemd, or a container image without it).
pub fn default_target_status() -> Result<String, String> {
    let o = run(&["systemctl", "get-default"]);
    let t = sanitize(o.out.trim());
    match o.code {
        _ if o.ok() && !t.is_empty() => Ok(t),
        // run() reports a program it couldn't find as exit status 127
        127 => Err("systemctl isn't installed".into()),
        _ => Err(o.reason()),
    }
}

/// [`default_target_status`] for display: the target, or "unknown (why)".
pub fn default_target_label() -> String {
    default_target_status().unwrap_or_else(|e| format!("unknown ({e})"))
}

/// The plan to boot into graphical.target or multi-user.target (`systemctl set-default`); the
/// everyday words for them (desktop, console, text) work too. Refused when it already is the
/// default or the target isn't installed.
pub fn target_plan(want: &str) -> Result<Plan, String> {
    let t = match want.trim() {
        "graphical" | "graphical.target" | "desktop" => "graphical.target",
        "multi-user" | "multi-user.target" | "console" | "text" => "multi-user.target",
        _ => return Err("choose graphical (desktop) or multi-user (console, no desktop)".into()),
    };
    // without systemctl there's no default target to change; any other failure only means the
    // current one is unknown
    let cur = match default_target_status() {
        Err(e) if !crate::util::which("systemctl") => return Err(format!("the default target is systemd's, and {e}")),
        r => r.unwrap_or_default(),
    };
    if cur == t {
        return Err(format!("this machine already boots into {t}"));
    }
    // a target that isn't installed has LoadState=not-found
    if run(&["systemctl", "show", "-p", "LoadState", "--value", t]).out.trim() != "loaded" {
        return Err(format!("{t} isn't available on this machine"));
    }
    // the undo needs a target to go back to: multi-user when the current one couldn't be read
    let old = if cur.is_empty() { "multi-user.target".to_string() } else { cur };
    let mut p = Plan::new(format!("Boot into {t}"), "startup")
        .step(Step::run_undo(&["systemctl", "set-default", t], &["systemctl", "set-default", &old]))
        .note("takes effect at the next boot; the running session isn't touched");
    // display managers install themselves as display-manager.service (Alias=); without one,
    // graphical.target still ends at a console login
    if t == "graphical.target" && run(&["systemctl", "show", "-p", "LoadState", "--value", "display-manager.service"]).out.trim() != "loaded" {
        p.notes.push("no display manager is installed, so the machine will still come up at a console".into());
    }
    Ok(p)
}

/// Unit parsing and plans, against temporary roots and made-up unit states.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::startup::testutil::*;

    /// A unit as list-unit-files and list-units would report it.
    fn uf(name: &str, state: &str, active: &str) -> UnitFile {
        UnitFile { name: name.into(), kind: kind_of(name), state: state.into(), active: active.into(), ..Default::default() }
    }

    /// Boot links: hand wiring (a link no WantedBy= explains), instances explained by their
    /// template, drop-ins, a SysV script enabled through rc2.d, and disabling a hand-wired unit by
    /// removing its links.
    #[test]
    fn boot_links_find_hand_wiring_instances_and_sysv() {
        let root = tree(
            "links",
            &[
                ("/etc/systemd/system/hand.service", "[Unit]\nDescription=hand\n[Service]\nExecStart=/bin/true\n"),
                ("/usr/lib/systemd/system/cups.service", "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target printer.target\nAlias=lp.service\n"),
                ("/usr/lib/systemd/system/getty@.service", "[Service]\nExecStart=/sbin/agetty\n[Install]\nWantedBy=getty.target\nDefaultInstance=tty1\n"),
                ("/etc/systemd/system/cron.service.d/override.conf", "[Service]\nExecStartPre=/bin/true\n"),
                ("/etc/init.d/legacy", "#!/bin/sh\n"),
            ],
        );
        for (l, t) in [
            ("/etc/systemd/system/multi-user.target.wants/hand.service", "/etc/systemd/system/hand.service"),
            ("/etc/systemd/system/multi-user.target.wants/cups.service", "/usr/lib/systemd/system/cups.service"),
            ("/etc/systemd/system/graphical.target.wants/cups.service", "/usr/lib/systemd/system/cups.service"),
            ("/etc/systemd/system/getty.target.wants/getty@tty3.service", "/usr/lib/systemd/system/getty@.service"),
            ("/etc/rc2.d/S01legacy", "../init.d/legacy"),
        ] {
            fs::create_dir_all(root.p(l).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(t, root.p(l)).unwrap();
        }
        let links = boot_links(&root);
        assert_eq!(links.len(), 4, "{links:?}");
        assert_eq!(install_keys("[Install]\nWantedBy=a.target b.target\nAlso=x.socket\n"), vec![("WantedBy".into(), "a.target".into()), ("WantedBy".into(), "b.target".into()), ("Also".into(), "x.socket".into())]);
        let mut hand = UnitFile { name: "hand.service".into(), state: "enabled".into(), ..Default::default() };
        annotate(&root, &mut hand, &links);
        assert!(hand.by_hand && hand.links == vec!["/etc/systemd/system/multi-user.target.wants/hand.service".to_string()] && hand.boot_label() == "yes (by hand)");
        // cups: WantedBy=multi-user.target printer.target, but linked into graphical.target too
        let mut cups = UnitFile { name: "cups.service".into(), state: "enabled".into(), ..Default::default() };
        annotate(&root, &mut cups, &links);
        assert!(cups.by_hand && cups.links.len() == 2, "an extra link [Install] doesn't name counts as by hand");
        let mut tty3 = UnitFile { name: "getty@tty3.service".into(), state: "enabled".into(), ..Default::default() };
        annotate(&root, &mut tty3, &links);
        assert!(!tty3.by_hand, "the template's [Install] explains the instance link");
        let mut cron = UnitFile { name: "cron.service".into(), state: "enabled".into(), ..Default::default() };
        annotate(&root, &mut cron, &links);
        assert_eq!(cron.dropins, vec!["/etc/systemd/system/cron.service.d/override.conf".to_string()]);
        let mut legacy = UnitFile { name: "legacy.service".into(), state: "generated".into(), ..Default::default() };
        annotate(&root, &mut legacy, &links);
        assert!(legacy.sysv && legacy.state == "enabled" && legacy.boot_label() == "yes (SysV)");
        // Fedora and RHEL: scripts in /etc/rc.d/init.d, links in /etc/rc.d/rcN.d (without
        // chkconfig's /etc/init.d and /etc/rcN.d links); a K link only means it doesn't start
        let rhel = tree("sysvrhel", &[("/etc/rc.d/init.d/oldd", "#!/bin/sh\n"), ("/etc/rc.d/init.d/offd", "#!/bin/sh\n")]);
        for (l, t) in [("/etc/rc.d/rc3.d/S90oldd", "../init.d/oldd"), ("/etc/rc.d/rc3.d/K10offd", "../init.d/offd")] {
            fs::create_dir_all(rhel.p("/etc/rc.d/rc3.d")).unwrap();
            std::os::unix::fs::symlink(t, rhel.p(l)).unwrap();
        }
        let rl = boot_links(&rhel);
        let mut old = UnitFile { name: "oldd.service".into(), state: "generated".into(), ..Default::default() };
        annotate(&rhel, &mut old, &rl);
        assert!(old.sysv && old.state == "enabled");
        let mut off = UnitFile { name: "offd.service".into(), state: "generated".into(), ..Default::default() };
        annotate(&rhel, &mut off, &rl);
        assert!(off.sysv && off.state == "disabled");
        assert_eq!(sysv_script(&rhel, "oldd").as_deref(), Some("/etc/rc.d/init.d/oldd"));
        // SourcePath= as systemctl shows it, on Debian and on RHEL
        assert!(sysv_source("/etc/init.d/legacy\n") && sysv_source("/etc/rc.d/init.d/oldd") && !sysv_source("/etc/init.d/") && !sysv_source("/etc/init.d/a/b") && !sysv_source("/usr/lib/systemd/system/x.service"));
        let _ = fs::remove_dir_all(&rhel.0);
        // disabling a hand-wired unit removes exactly its links; rollback recreates them
        let p = unit_plan(&root, &hand, UnitAction::Disable).unwrap();
        assert_eq!(p.steps, vec![Step::Unlink { path: "/etc/systemd/system/multi-user.target.wants/hand.service".into() }]);
        assert_eq!(p.after, vec![vec!["systemctl".to_string(), "daemon-reload".to_string()]]);
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A unit whose file is elsewhere (`systemctl enable /opt/app/app.service` links it into /etc):
    /// `systemctl disable` takes that link away too, and with it the unit, so nothing could enable it
    /// again. Only the links that start it go, its Alias= among them, and a rollback of enabling it
    /// removes only what enabling made.
    #[test]
    fn a_linked_unit_keeps_its_link() {
        let root = tree("linked", &[("/opt/app/app.service", "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\nAlias=application.service\n"), ("/usr/lib/systemd/system/own.service", "[Install]\nWantedBy=multi-user.target\n")]);
        let (unit, wants, alias) = ("/etc/systemd/system/app.service", "/etc/systemd/system/multi-user.target.wants/app.service", "/etc/systemd/system/application.service");
        for l in [unit, wants, alias] {
            root.symlink(l, "/opt/app/app.service").unwrap();
        }
        let on = |state: &str| {
            let mut u = uf("app.service", state, "inactive");
            annotate(&root, &mut u, &boot_links(&root));
            u
        };
        let p = unit_plan(&root, &on("enabled"), UnitAction::Disable).unwrap();
        assert_eq!(p.steps, [Step::Unlink { path: wants.into() }, Step::Unlink { path: alias.into() }]);
        assert_eq!(p.after, [["systemctl", "daemon-reload"]]);
        assert!(p.notes.iter().any(|n| n.contains("/opt/app/app.service")) && !p.notes.iter().any(|n| n.contains("opposite systemctl command")), "{:?}", p.notes);
        for l in [wants, alias] {
            root.remove(l).unwrap();
        }
        let p = unit_plan(&root, &on("linked"), UnitAction::Enable).unwrap();
        assert_eq!(p.steps, [Step::run_undo(&["systemctl", "enable", "app.service"], &["rm", "-f", "--", wants, alias])]);
        assert_eq!(p.after, [["systemctl", "daemon-reload"]]);
        // a unit of the distribution's: systemctl both ways, as before
        root.symlink("/etc/systemd/system/multi-user.target.wants/own.service", "/usr/lib/systemd/system/own.service").unwrap();
        let mut own = uf("own.service", "enabled", "inactive");
        annotate(&root, &mut own, &boot_links(&root));
        assert_eq!(unit_plan(&root, &own, UnitAction::Disable).unwrap().steps, [Step::run_undo(&["systemctl", "disable", "own.service"], &["systemctl", "enable", "own.service"])]);
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Also= (systemd.unit(5)): enabling or disabling one unit does the same to others. Where those
    /// weren't all as it leaves them, the opposite command changes more than it should: libvirtd's
    /// sockets were on before libvirtd.service was enabled, and off after its rollback.
    #[test]
    fn units_named_in_also_are_left_as_they_were() {
        let root = tree("also", &[
            ("/usr/lib/systemd/system/pr.service", "[Install]\nWantedBy=multi-user.target\nAlso=pr.socket pr.path\n"),
            ("/usr/lib/systemd/system/pr.socket", "[Install]\nWantedBy=sockets.target\nAlso=pr.service pr-admin.socket\n"),
            ("/usr/lib/systemd/system/pr-admin.socket", "[Install]\nWantedBy=sockets.target\n"),
            ("/usr/lib/systemd/system/pr.path", "[Install]\nWantedBy=multi-user.target\n"),
        ]);
        let link = |t: &str, u: &str| format!("/etc/systemd/system/{t}.target.wants/{u}");
        let (svc, sock, admin, path) = (link("multi-user", "pr.service"), link("sockets", "pr.socket"), link("sockets", "pr-admin.socket"), link("multi-user", "pr.path"));
        let make = |l: &str| root.symlink(l, &format!("/usr/lib/systemd/system/{}", l.rsplit('/').next().unwrap())).unwrap();
        let on = |state: &str| {
            let mut u = uf("pr.service", state, "inactive");
            annotate(&root, &mut u, &boot_links(&root));
            u
        };
        let systemctl = |a: &str, b: &str| Step::run_undo(&["systemctl", a, "pr.service"], &["systemctl", b, "pr.service"]);
        // nothing on: the opposite command is exact
        assert_eq!(unit_plan(&root, &on("disabled"), UnitAction::Enable).unwrap().steps, [systemctl("enable", "disable")]);
        make(&sock);
        let p = unit_plan(&root, &on("disabled"), UnitAction::Enable).unwrap();
        assert_eq!(p.steps, [Step::run_undo(&["systemctl", "enable", "pr.service"], &["rm", "-f", "--", &svc, &path, &admin])]);
        // the service on, with one socket off: off again after a rollback
        make(&svc);
        make(&path);
        let p = unit_plan(&root, &on("enabled"), UnitAction::Disable).unwrap();
        assert_eq!(p.steps, [svc.clone(), sock.clone(), path.clone()].map(|path| Step::Unlink { path }));
        assert!(p.notes.iter().any(|n| n.contains("pr.socket, pr.path") && n.contains("Also=")), "{:?}", p.notes);
        // all of them on
        make(&admin);
        assert_eq!(unit_plan(&root, &on("enabled"), UnitAction::Disable).unwrap().steps, [systemctl("disable", "enable")]);
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A unit that only a link ties to another one doesn't start with it any more once it is disabled, as
    /// disabling takes the link away: "it still starts" had people mask it. One that the other names in
    /// its own file, in a drop-in or by a link of its package does.
    #[test]
    fn disabling_says_who_still_starts_it() {
        let root = tree("tied", &[
            ("/usr/lib/systemd/system/n.timer", "[Install]\nWantedBy=linked.service\nRequiredBy=needs.service named.service\n"),
            ("/usr/lib/systemd/system/linked.service", "[Unit]\nAfter=n.timer\n"),
            ("/usr/lib/systemd/system/needs.service", "[Service]\nExecStart=/bin/true\n"),
            ("/usr/lib/systemd/system/named.service", "[Unit]\nRequires=a.service n.timer\n"),
            ("/etc/systemd/system/dropin.service.d/x.conf", "[Unit]\nWants=n.timer\n"),
        ]);
        let link = |p: &str| {
            root.symlink(p, "/usr/lib/systemd/system/n.timer").unwrap();
        };
        for by in ["linked.service.wants", "needs.service.requires", "named.service.requires", "dropin.service.wants", "vendor.service.wants"] {
            link(&format!("/etc/systemd/system/{by}/n.timer"));
        }
        link("/usr/lib/systemd/system/vendor.service.wants/n.timer");
        let all = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let mut u = uf("n.timer", "enabled", "active");
        u.needed = Some(systemd::Needed { require: all(&["named.service", "needs.service"]), want: all(&["dropin.service", "linked.service", "vendor.service"]), start: vec![] });
        annotate(&root, &mut u, &boot_links(&root));
        assert_eq!(u.links.len(), 5);
        let notes_of = |u: &UnitFile, a| unit_plan(&root, u, a).unwrap().notes;
        let notes = |a| notes_of(&u, a);
        assert!(notes(UnitAction::Disable)[0].starts_with("named.service, dropin.service, vendor.service need it: it still starts"), "{:?}", notes(UnitAction::Disable));
        assert!(notes(UnitAction::DisableNow)[0].starts_with("named.service requires it: it is stopped with it"));
        assert!(notes(UnitAction::Mask)[0].starts_with("named.service, needs.service require it"));
        // its links taken away one by one (wired by hand): systemd reads that before the stop
        assert!(u.by_hand);
        let p = argvs(&unit_plan(&root, &u, UnitAction::DisableNow).unwrap());
        assert_eq!(p[p.len() - 2..], ["systemctl daemon-reload", "systemctl stop n.timer"]);
        // only links: nothing is left that starts it
        u.needed = Some(systemd::Needed { want: all(&["linked.service"]), ..Default::default() });
        assert!(notes_of(&u, UnitAction::Disable).iter().all(|n| !n.contains("linked.service")));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Description= comes from the `[Unit]` section, and the last one wins.
    #[test]
    fn descriptions_from_unit_files() {
        assert_eq!(unit_description("[Unit]\nDescription=First\nDescription = Second one\n[Service]\nDescription=not this\n"), "Second one");
        assert_eq!(unit_description("[Service]\nExecStart=/bin/true\n"), "");
    }

    /// A transient unit can only be stopped, and that can't be rolled back.
    #[test]
    fn transient_units_can_be_stopped_once() {
        let t = uf("run-r1.timer", "transient", "active");
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &t, UnitAction::DisableNow).unwrap();
        assert_eq!(p.steps, vec![Step::run(&["systemctl", "stop", "run-r1.timer"])]);
        assert!(!p.reversible());
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &t, UnitAction::Disable).unwrap_err().contains("transient"));
    }

    /// systemd time spans, blame lines, the critical chain without its header, and
    /// list-unit-files lines.
    #[test]
    fn durations_blame_and_chain() {
        assert_eq!(parse_duration("1min 2.5s"), Some(62.5));
        assert_eq!(parse_duration("123ms"), Some(0.123));
        assert_eq!(parse_duration("abc"), None);
        let b = parse_blame("  2.104s apt-daily.service\n   96ms systemd-journald.service\n1min 3.001s snapd.seeded.service\n");
        assert_eq!(b[0], ("apt-daily.service".to_string(), 2.104));
        assert_eq!(b[2].1, 63.001);
        let c = parse_chain("The time when unit became active or started is printed after the \"@\" character.\nThe time the unit took to start is printed after the \"+\" character.\n\ngraphical.target @4.2s\n└─multi-user.target @4.2s\n");
        assert_eq!(c, vec!["graphical.target @4.2s", "└─multi-user.target @4.2s"]);
        assert_eq!(parse_unit_files("ssh.service enabled enabled\ngetty@.service enabled enabled\n")[1], ("getty@.service".to_string(), "enabled".to_string()));
    }

    /// Plans follow the current state: core units refused, separate steps with their own undo,
    /// the revert timer for SSH, socket and service ordered both ways, masking around a local unit
    /// file, and runtime masks.
    #[test]
    fn unit_plans_follow_the_current_state() {
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("systemd-journald.service", "static", "active"), UnitAction::Disable).unwrap_err().contains("core system unit"));
        // disable + stop as separate steps, each with its own undo
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("cups.service", "enabled", "active"), UnitAction::DisableNow).unwrap();
        assert_eq!(argvs(&p), vec!["systemctl disable cups.service", "systemctl stop cups.service"]);
        assert!(p.keep.is_none());
        // enabled but not running: "start now and at boot" only starts it
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("cups.service", "enabled", "inactive"), UnitAction::EnableNow).unwrap();
        assert_eq!(p.steps, vec![Step::run_undo(&["systemctl", "start", "cups.service"], &["systemctl", "stop", "cups.service"])]);
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("cups.service", "enabled", "active"), UnitAction::Enable).unwrap_err().contains("already"));
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("cups.service", "masked", ""), UnitAction::Enable).unwrap_err().contains("unmask"));
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("foo.service", "static", ""), UnitAction::Disable).unwrap_err().contains("static"));
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("getty@.service", "enabled", ""), UnitAction::Disable).unwrap_err().contains("template"));
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("getty@.service", "enabled", ""), UnitAction::Mask).is_ok(), "masking a template is fine");
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("-x.service", "enabled", ""), UnitAction::Mask).is_err());
        // who needs it is named, after the risk
        let mut db = uf("nftables.service", "enabled", "active");
        db.needed = Some(systemd::Needed { require: vec!["fail2ban.service".into()], ..Default::default() });
        for (a, says) in [(UnitAction::Disable, "still starts"), (UnitAction::DisableNow, "stopped with it"), (UnitAction::Mask, "can't start")] {
            let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &db, a).unwrap();
            assert!(p.notes[0].contains("firewall") && p.notes[1].starts_with("fail2ban.service") && p.notes[1].contains(says), "{a:?}: {:?}", p.notes);
        }
        // stopping the SSH server now gets the 180 s revert timer, first
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("ssh.service", "enabled", "active"), UnitAction::DisableNow).unwrap();
        assert!(matches!(&p.steps[0], Step::Guard { argv } if argv.iter().any(|a| a == "--on-active=195") && argv.ends_with(&["enable".to_string(), "--now".to_string(), "ssh.service".to_string()])));
        assert!(p.keep.as_ref().is_some_and(|k| k.secs == 180 && k.unit.ends_with(".timer")));
        assert!(p.notes[0].contains("remote logins"));
        // a socket whose service is running: the service stops too, before the socket
        let mut sock = uf("ssh.socket", "enabled", "active");
        sock.triggers_active = vec!["ssh.service".into()];
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &sock, UnitAction::DisableNow).unwrap();
        assert_eq!(argvs(&p)[1..], ["systemctl disable ssh.socket", "systemctl stop ssh.service", "systemctl stop ssh.socket"]);
        assert!(matches!(&p.steps[0], Step::Guard { .. }) && p.notes.iter().any(|n| n.contains("ssh.service was started through ssh.socket")));
        // the other way round: a socket whose service runs on its own gets a handoff
        let mut sock = uf("ssh.socket", "disabled", "inactive");
        sock.triggers_active = vec!["ssh.service".into()];
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &sock, UnitAction::EnableNow).unwrap();
        assert_eq!(argvs(&p)[1..], ["systemctl stop ssh.service", "systemctl start ssh.socket", "systemctl start ssh.service", "systemctl enable ssh.socket"]);
        assert!(matches!(&p.steps[0], Step::Guard { argv } if argv.ends_with(&["start".to_string(), "ssh.service".to_string()])) && p.keep.is_some());
        // Ubuntu 22.04: ssh.socket (Accept=yes) conflicts with ssh.service, which runs and starts
        // at boot: the service is stopped and disabled as steps of their own, under the timer
        let mut sock = uf("ssh.socket", "disabled", "inactive");
        sock.conflicts_running = vec!["ssh.service".into()];
        sock.conflicts_at_boot = vec!["ssh.service".into()];
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &sock, UnitAction::EnableNow).unwrap();
        assert_eq!(argvs(&p)[1..], ["systemctl stop ssh.service", "systemctl start ssh.socket", "systemctl disable ssh.service", "systemctl enable ssh.socket"]);
        assert!(matches!(&p.steps[0], Step::Guard { argv } if argv.ends_with(&["start".to_string(), "ssh.service".to_string()]) && argv.iter().any(|a| a.ends_with("reset-failed ssh.service"))));
        assert!(p.keep.is_some() && p.notes.iter().any(|n| n.contains("Conflicts=")) && p.notes.iter().any(|n| n.contains("no longer starts at boot")));
        // only at boot: nothing is stopped, but the rival stops starting at boot
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &sock, UnitAction::Enable).unwrap();
        assert_eq!(argvs(&p), ["systemctl disable ssh.service", "systemctl enable ssh.socket"]);
        assert!(p.keep.is_none());
        // a conflict between two harmless units: stopped, no timer
        let mut ntp = uf("chronyd.service", "disabled", "inactive");
        ntp.conflicts_running = vec!["systemd-timesyncd.service".into()];
        let p = unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &ntp, UnitAction::EnableNow).unwrap();
        assert_eq!(argvs(&p), ["systemctl stop systemd-timesyncd.service", "systemctl start chronyd.service", "systemctl enable chronyd.service"]);
        assert!(p.keep.is_none());
        // ...but not when it only stops starting at boot
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("ssh.service", "enabled", "active"), UnitAction::Disable).unwrap().keep.is_none());
        assert!(unit_plan(&Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), &uf("ssh.service", "masked", ""), UnitAction::Unmask).is_ok());
        // a unit file in /etc/systemd/system sits where the mask link would go
        let root = tree("mask", &[("/etc/systemd/system/local.service", "[Service]\nExecStart=/bin/true\n")]);
        assert!(unit_plan(&root, &uf("local.service", "disabled", ""), UnitAction::Mask).unwrap_err().contains("where the mask link would go"));
        let p = unit_plan(&root, &uf("rt.service", "masked-runtime", ""), UnitAction::Unmask).unwrap();
        assert_eq!(argvs(&p), vec!["systemctl unmask --runtime rt.service"]);
        let _ = fs::remove_dir_all(&root.0);
    }
}
