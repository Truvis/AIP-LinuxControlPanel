// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Virtual machines and containers that start when the host boots, and the switch for each:
//!
//! | Manager | Read from | Start at boot | Order | Source |
//! |---|---|---|---|---|
//! | Proxmox VE VMs and containers | /etc/pve/{qemu-server,lxc}/*.conf | `qm set` / `pct set --onboot 0\|1` | `--startup order=N,up=S,down=S` | qm(1), pct(1) |
//! | libvirt (QEMU/KVM and LXC drivers) | /etc/libvirt/{qemu,lxc}/*.xml and autostart/ | `virsh autostart [--disable]` | | virsh(1) |
//! | LXC | `lxc.lxcpath` (/var/lib/lxc)/*/config | `lxc.start.auto = 1\|0`, if its lxc.group is in BOOTGROUPS | `lxc.start.order` (lower first) | lxc.container.conf(5), lxc-autostart(1) |
//! | Incus, LXD | `incus\|lxc list --format json` | `config set boot.autostart=true\|false` | `boot.autostart.priority` | Incus docs |
//! | Docker | `docker inspect` | restart policy `always`\|`no` | | `docker update`, moby daemon restore |
//! | Podman containers | `podman inspect` | restart policy (started at boot by podman-restart.service) | | `podman update`, libpod ShouldStartOnBoot |
//! | Podman quadlets | /run, /etc, /usr/share containers/systemd (recursive) | the `[Install]` WantedBy= line | | podman-systemd.unit(5) |
//!
//! Docker and Podman start a container at boot only if it has run before: moby restores
//! `c.ShouldRestart() && c.HasBeenStartedBefore`, and libpod's ShouldStartOnBoot returns false
//! for containers still in the created state. `unless-stopped` skips a container stopped by hand.
//!
//! Every change is the manager's own command or file edit, with the opposite as its undo.

use serde::Serialize;
use serde_json::Value;

use super::*;
use crate::engine::Step;
use crate::util::{run, sanitize, which};

/// Which manager a guest belongs to. Serialized in kebab-case (`proxmox-vm`, ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestKind {
    /// A Proxmox VE virtual machine (qm).
    ProxmoxVm,
    /// A Proxmox VE container (pct).
    ProxmoxCt,
    /// A libvirt domain (QEMU/KVM or LXC driver).
    Libvirt,
    /// A plain LXC container.
    Lxc,
    /// An Incus instance.
    Incus,
    /// An LXD instance.
    Lxd,
    /// A Docker container.
    Docker,
    /// A Podman container.
    Podman,
    /// A Podman quadlet (a systemd unit the quadlet generator makes from a file).
    Quadlet,
}

impl GuestKind {
    /// The manager's name as shown.
    pub fn label(self) -> &'static str {
        match self {
            GuestKind::ProxmoxVm => "Proxmox VM",
            GuestKind::ProxmoxCt => "Proxmox CT",
            GuestKind::Libvirt => "libvirt",
            GuestKind::Lxc => "LXC",
            GuestKind::Incus => "Incus",
            GuestKind::Lxd => "LXD",
            GuestKind::Docker => "Docker",
            GuestKind::Podman => "Podman",
            GuestKind::Quadlet => "Podman quadlet",
        }
    }
}

/// A VM or container and whether it starts with the host.
#[derive(Clone, Debug, Serialize)]
pub struct Guest {
    /// kind:key, e.g. "proxmox-vm:101", "docker:web".
    pub id: String,
    /// Its manager.
    pub kind: GuestKind,
    /// Its name (Proxmox: the id and the name).
    pub name: String,
    /// Starts with the host, taking everything that decides it into account (its own setting and
    /// the service that acts on it).
    pub autostart: bool,
    /// What start-at-boot means right now, in words.
    pub state: String,
    /// Startup order or priority, where the manager has one.
    pub order: String,
    /// Running now, when the manager can tell cheaply; None when unknown.
    pub running: Option<bool>,
    /// More about it: config file, project, image, service.
    pub detail: String,
    /// The raw setting, so the undo restores exactly it (e.g. a restart policy, or "" = unset).
    pub raw: String,
    /// Its config file, when a change edits one.
    pub path: String,
    /// false when ctrlpanel won't change it (`note` says why).
    pub changeable: bool,
    /// A remark shown with it: why it's locked, or what else decides its start.
    pub note: String,
    /// Set to start, but the service that starts it at boot (named here) is off.
    pub service_off: Option<String>,
}

impl Guest {
    /// A guest that's changeable, with its state in words from `autostart`; the name is sanitized.
    fn new(id: String, kind: GuestKind, name: impl Into<String>, autostart: bool) -> Guest {
        Guest {
            id,
            kind,
            name: sanitize(&name.into()),
            autostart,
            state: if autostart { "starts at boot".into() } else { "doesn't start at boot".into() },
            order: String::new(),
            running: None,
            detail: String::new(),
            raw: String::new(),
            path: String::new(),
            changeable: true,
            note: String::new(),
            service_off: None,
        }
    }
}

/// Everything found, plus notes about managers that answered with an error.
pub fn guests(root: &Root) -> (Vec<Guest>, Vec<String>) {
    let mut v = Vec::new();
    let mut notes = Vec::new();
    proxmox(root, &mut v);
    libvirt(root, &mut v);
    lxc(root, &mut v);
    quadlets(root, &mut v);
    if root.is_real() {
        for (bin, kind) in [("incus", GuestKind::Incus), ("lxc", GuestKind::Lxd)] {
            // LXD's client is also called lxc; only use it when LXD itself is installed.
            if which(bin) && (kind == GuestKind::Incus || which("lxd") || std::path::Path::new("/snap/bin/lxd").exists()) {
                let o = run(&[bin, "list", "--all-projects", "--format", "json"]);
                if o.ok() {
                    v.extend(parse_incus(&o.out, kind));
                } else {
                    notes.push(format!("{bin}: {}", o.reason()));
                }
            }
        }
        for (bin, kind) in [("docker", GuestKind::Docker), ("podman", GuestKind::Podman)] {
            if !which(bin) {
                continue;
            }
            // every container's id, running or not, then all of them inspected in one call
            let ids = run(&[bin, "ps", "-aq"]);
            if !ids.ok() {
                notes.push(format!("{bin}: {}", ids.reason()));
                continue;
            }
            // ids are hex: anything else (a warning line) isn't passed on to inspect
            let list: Vec<&str> = ids.out.split_whitespace().filter(|i| i.chars().all(|c| c.is_ascii_hexdigit())).collect();
            if list.is_empty() {
                continue;
            }
            let mut argv = vec![bin, "inspect"];
            argv.extend(list);
            let o = run(&argv);
            if o.ok() {
                v.extend(parse_container_inspect(&o.out, kind, podman_boot(root)));
            } else {
                notes.push(format!("{bin} inspect: {}", o.reason()));
            }
        }
        // The thing that starts each kind at boot must itself start at boot.
        let checks: [(GuestKind, &[&str], &str); 4] = [
            (GuestKind::Podman, &["podman-restart.service"], "Podman starts these at boot through podman-restart.service, which isn't enabled"),
            (GuestKind::Docker, &["docker.service"], "Docker starts these when docker.service starts, and it isn't enabled at boot (socket activation starts it only on first use)"),
            (GuestKind::Lxc, &["lxc.service"], "lxc.service runs lxc-autostart at boot, and it isn't enabled"),
            (GuestKind::Libvirt, &["libvirtd.service", "virtqemud.service", "virtlxcd.service"], "libvirt autostarts guests when its daemon starts, and no libvirt daemon is enabled at boot"),
        ];
        for (kind, units, why) in checks {
            if !v.iter().any(|g| g.kind == kind && g.autostart) {
                continue;
            }
            // one of the services that start them at boot is enabled: nothing to add
            if units.iter().any(|u| run(&["systemctl", "is-enabled", "--quiet", u]).ok()) {
                continue;
            }
            for g in v.iter_mut().filter(|g| g.kind == kind && g.autostart) {
                g.autostart = false;
                g.state = format!("off: {} is disabled", units[0]);
                g.note = why.into();
                g.service_off = Some(units[0].into());
            }
        }
        if let Some(n) = libvirt_guests_note(root) {
            notes.push(n);
        }
    }
    (v, notes)
}

/// libvirt-guests.service with ON_BOOT=start also starts every guest that was running at
/// shutdown, whatever its autostart flag. The default is in the script and differs by distro
/// (Debian and Ubuntu ship "ignore", upstream "start").
fn libvirt_guests_note(root: &Root) -> Option<String> {
    if !run(&["systemctl", "is-enabled", "--quiet", "libvirt-guests.service"]).ok() {
        return None;
    }
    // the setting in /etc (Debian's default file, RHEL's sysconfig), else the script's own
    // default, else upstream's start
    let conf = ["/etc/default/libvirt-guests", "/etc/sysconfig/libvirt-guests"].iter().find_map(|f| root.read_string(f).and_then(|t| shell_var(&t, "ON_BOOT")).map(|(v, _)| v));
    let default = ["/usr/lib/libvirt/libvirt-guests.sh", "/usr/libexec/libvirt-guests.sh"].iter().find_map(|f| root.read_string(f).and_then(|t| shell_var(&t, "ON_BOOT")).map(|(v, _)| v));
    let on_boot = conf.or(default).unwrap_or_else(|| "start".into());
    (on_boot == "start").then(|| "libvirt-guests.service has ON_BOOT=start: it also starts every guest that was running at shutdown, whatever its autostart setting".into())
}

// ------------------------------------------------------------------------------- Proxmox

/// The main section of a Proxmox guest config ("key: value" lines before the first
/// `[snapshot]` section).
pub fn pve_config(text: &str) -> Vec<(String, String)> {
    text.lines()
        .take_while(|l| !l.trim_start().starts_with('['))
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            // `#` lines are the guest's description, which Proxmox keeps as comments
            (!k.trim().starts_with('#')).then(|| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Guests the Proxmox HA stack manages (/etc/pve/ha/resources.cfg: `vm: 100` or `ct: 200`, then
/// indented options; `state` defaults to started). pve-guests skips them at boot: the HA manager
/// starts or leaves them stopped by that state, and onboot and the startup order are ignored.
pub fn pve_ha_resources(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for l in text.lines() {
        if l.starts_with(|c: char| c.is_whitespace()) {
            if let (Some(last), Some(v)) = (out.last_mut(), l.trim().strip_prefix("state").filter(|r| r.starts_with(char::is_whitespace))) {
                last.1 = v.trim().to_string();
            }
        } else if let Some((t, id)) = l.split_once(':').filter(|(t, _)| matches!(t.trim(), "vm" | "ct")) {
            out.push((format!("{}:{}", t.trim(), id.trim()), "started".into()));
        }
    }
    out
}

/// Proxmox VMs (/etc/pve/qemu-server) and containers (/etc/pve/lxc): onboot and startup from
/// each config, running from qemu-server's pid file or the container's cgroup, and HA, which
/// overrides both.
fn proxmox(root: &Root, v: &mut Vec<Guest>) {
    let ha = pve_ha_resources(&root.read_string("/etc/pve/ha/resources.cfg").unwrap_or_default());
    for (dir, kind, name_key) in [("/etc/pve/qemu-server", GuestKind::ProxmoxVm, "name"), ("/etc/pve/lxc", GuestKind::ProxmoxCt, "hostname")] {
        for f in root.list(dir).into_iter().filter(|f| f.ends_with(".conf")) {
            let id = f.trim_end_matches(".conf").to_string();
            if !id.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let path = format!("{dir}/{f}");
            let cfg = pve_config(&root.read_string(&path).unwrap_or_default());
            let get = |k: &str| cfg.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone());
            let onboot = get("onboot");
            let on = onboot.as_deref() == Some("1");
            let prefix = if kind == GuestKind::ProxmoxVm { "proxmox-vm" } else { "proxmox-ct" };
            let mut g = Guest::new(format!("{prefix}:{id}"), kind, format!("{id} {}", get(name_key).unwrap_or_default()), on);
            g.order = get("startup").unwrap_or_default();
            g.raw = onboot.unwrap_or_default();
            // a VM runs while qemu-server's pid file exists, a container while its cgroup does
            g.running = Some(if kind == GuestKind::ProxmoxVm {
                root.exists(&format!("/run/qemu-server/{id}.pid")) || root.exists(&format!("/var/run/qemu-server/{id}.pid"))
            } else {
                root.exists(&format!("/sys/fs/cgroup/lxc/{id}"))
            });
            g.detail = path.clone();
            g.path = path;
            let sid = format!("{}:{id}", if kind == GuestKind::ProxmoxVm { "vm" } else { "ct" });
            if let Some((_, state)) = ha.iter().find(|(s, _)| *s == sid) {
                // "enabled" is the older name for started
                g.autostart = state == "started" || state == "enabled";
                g.state = format!("managed by HA (state {})", sanitize(state));
                g.changeable = false;
                g.note = format!("Proxmox HA starts and stops it (`ha-manager set {sid} --state started|stopped`); onboot and the startup order are ignored for HA guests");
            }
            v.push(g);
        }
    }
}

/// `order=N,up=S,down=S` with each part optional (qm(1) --startup).
pub fn valid_startup_spec(s: &str) -> bool {
    !s.is_empty()
        && s.split(',').enumerate().all(|(i, part)| match part.split_once('=') {
            Some(("order" | "up" | "down", n)) => !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()),
            // a bare number, allowed first only, is the order
            None => i == 0 && part.chars().all(|c| c.is_ascii_digit()),
            _ => false,
        })
}

// ------------------------------------------------------------------------------- libvirt

/// The `<name>` of a libvirt domain definition.
pub fn domain_name(xml: &str) -> Option<String> {
    let start = xml.find("<name>")? + 6;
    let end = xml[start..].find("</name>")? + start;
    Some(sanitize(xml[start..end].trim()))
}

/// libvirt domains of the QEMU and LXC drivers: defined in /etc/libvirt/DRIVER, set to start
/// by a link in its autostart/ folder (what `virsh autostart` makes), running while the
/// driver's pid file exists.
fn libvirt(root: &Root, v: &mut Vec<Guest>) {
    for (driver, uri) in [("qemu", "qemu:///system"), ("lxc", "lxc:///system")] {
        let dir = format!("/etc/libvirt/{driver}");
        for f in root.list(&dir).into_iter().filter(|f| f.ends_with(".xml")) {
            let path = format!("{dir}/{f}");
            let Some(name) = domain_name(&root.read_string(&path).unwrap_or_default()) else { continue };
            let on = root.exists(&format!("{dir}/autostart/{f}"));
            let mut g = Guest::new(format!("libvirt-{driver}:{name}"), GuestKind::Libvirt, name.clone(), on);
            g.running = Some(root.exists(&format!("/run/libvirt/{driver}/{name}.pid")));
            g.detail = format!("{driver} driver · {path}");
            // the connection URI virsh needs for this driver
            g.raw = uri.into();
            g.path = path;
            if !valid_guest_name(&name) {
                g.changeable = false;
                g.note = "unusual characters in the name; change it with virsh".into();
            }
            v.push(g);
        }
    }
}

/// A name safe to pass to the managers' commands: no leading -, ordinary characters only.
fn valid_guest_name(n: &str) -> bool {
    !n.is_empty() && !n.starts_with('-') && n.len() < 256 && n.chars().all(|c| c.is_ascii_alphanumeric() || "._-+:@".contains(c))
}

// ------------------------------------------------------------------------------- LXC

/// Value of an LXC config key (`key = value`, last one wins).
pub fn lxc_key(text: &str, key: &str) -> Option<String> {
    text.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().to_string()).next_back()
}

/// Set an LXC config key, keeping every other byte (replaces the last assignment or appends).
pub fn set_lxc_key(text: &str, key: &str, value: &str) -> String {
    let mut lines = split_lines(text);
    match lines.iter().rposition(|(l, _)| l.split_once('=').is_some_and(|(k, _)| k.trim() == key) && !l.trim_start().starts_with('#')) {
        Some(i) => lines[i].0 = format!("{key} = {value}"),
        None => push_line(&mut lines, format!("{key} = {value}")),
    }
    join_lines(&lines)
}

/// Every value of a multi-value LXC key such as lxc.group.
pub fn lxc_keys(text: &str, key: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().to_string()).collect()
}

/// What lxc.service does at boot: /usr/libexec/lxc/lxc-containers sources /etc/default/lxc
/// (Debian) or /etc/sysconfig/lxc (RHEL) and runs `lxc-autostart $OPTIONS -g $BOOTGROUPS`.
#[derive(Debug, PartialEq)]
pub struct LxcBoot {
    /// LXC_AUTO is true (the default): lxc.service starts containers at all.
    pub enabled: bool,
    /// Groups started, in order; "" is the NULL group (containers without lxc.group).
    pub groups: Vec<String>,
    /// OPTIONS has -a: every group.
    pub all_groups: bool,
    /// OPTIONS has -A: lxc.start.auto is ignored, every container starts.
    pub ignore_auto: bool,
    /// The file the settings came from; empty when neither exists, and the defaults apply.
    pub source: String,
}

/// lxc.service's boot settings, with the defaults of its script (LXC_AUTO=true,
/// BOOTGROUPS=onboot,) where unset.
pub fn lxc_boot(root: &Root) -> LxcBoot {
    let (text, source) = ["/etc/default/lxc", "/etc/sysconfig/lxc"].iter().find_map(|f| root.read_string(f).map(|t| (t, f.to_string()))).unwrap_or_default();
    let var = |k: &str, d: &str| shell_var(&text, k).map(|(v, _)| v).unwrap_or_else(|| d.to_string());
    let bootgroups = var("BOOTGROUPS", "onboot,");
    let options = var("OPTIONS", "");
    let opts: Vec<&str> = options.split_whitespace().collect();
    // -a/--all and -A/--ignore-auto, also inside a cluster of short options such as -aA
    let flag = |short: char, long: &str| opts.iter().any(|o| *o == long || (o.starts_with('-') && !o.starts_with("--") && o.contains(short)));
    LxcBoot {
        enabled: var("LXC_AUTO", "true") == "true",
        // An empty BOOTGROUPS means no -g at all, which lxc-autostart takes as the NULL group.
        groups: if bootgroups.is_empty() { vec![String::new()] } else { bootgroups.split(',').map(str::to_string).collect() },
        all_groups: flag('a', "--all"),
        ignore_auto: flag('A', "--ignore-auto"),
        source,
    }
}

/// Where LXC keeps its containers: lxc.lxcpath from /etc/lxc/lxc.conf (only an absolute path
/// without ..), else /var/lib/lxc.
fn lxcpath(root: &Root) -> String {
    root.read_string("/etc/lxc/lxc.conf").and_then(|t| lxc_key(&t, "lxc.lxcpath")).filter(|p| p.starts_with('/') && !p.contains("..")).unwrap_or_else(|| "/var/lib/lxc".into())
}

/// LXC containers under lxcpath: they start at boot when lxc.start.auto = 1 and their group is
/// one lxc.service starts, or whatever they say when OPTIONS has -A.
fn lxc(root: &Root, v: &mut Vec<Guest>) {
    let boot = lxc_boot(root);
    let base = lxcpath(root);
    let src = if boot.source.is_empty() { "the lxc defaults".to_string() } else { boot.source.clone() };
    for name in root.list(&base) {
        let path = format!("{base}/{name}/config");
        let Some(text) = root.read_string(&path) else { continue };
        let auto = lxc_key(&text, "lxc.start.auto");
        let groups = lxc_keys(&text, "lxc.group");
        // a container without lxc.group is in the NULL group, an empty entry in BOOTGROUPS (the
        // default `onboot,` ends with one)
        let in_boot_group = boot.all_groups || if groups.is_empty() { boot.groups.iter().any(|g| g.is_empty()) } else { groups.iter().any(|g| boot.groups.contains(g)) };
        let flag = auto.as_deref() == Some("1");
        let mut g = Guest::new(format!("lxc:{name}"), GuestKind::Lxc, name.clone(), boot.enabled && (boot.ignore_auto || (flag && in_boot_group)));
        g.order = lxc_key(&text, "lxc.start.order").unwrap_or_default();
        g.detail = if groups.is_empty() { path.clone() } else { format!("group {} · {path}", groups.join(",")) };
        g.raw = auto.unwrap_or_default();
        g.path = path;
        if !boot.enabled {
            g.state = "off: LXC_AUTO isn't true".into();
            g.changeable = false;
            g.note = format!("set LXC_AUTO=\"true\" in {src} to let containers start at boot");
        } else if boot.ignore_auto {
            g.state = "starts at boot (OPTIONS has -A)".into();
            g.changeable = false;
            g.note = format!("OPTIONS in {src} has -A, so every container starts at boot whatever lxc.start.auto says");
        } else if flag && !in_boot_group {
            g.state = format!("off: group {} isn't in BOOTGROUPS", groups.join(","));
            g.note = format!("lxc.service starts only the BOOTGROUPS in {src}: {}", boot.groups.iter().map(|g| if g.is_empty() { "containers without a group".to_string() } else { format!("group {g}") }).collect::<Vec<_>>().join(", then "));
        }
        v.push(g);
    }
}

// ------------------------------------------------------------------------------- Incus, LXD

/// Instances from `incus list --format json` (or LXD's): boot.autostart and its priority. With
/// boot.autostart unset an instance comes back in the state it had when the daemon stopped.
pub fn parse_incus(json: &str, kind: GuestKind) -> Vec<Guest> {
    let Ok(Value::Array(list)) = serde_json::from_str::<Value>(json) else { return Vec::new() };
    let prefix = if kind == GuestKind::Incus { "incus" } else { "lxd" };
    list.iter()
        .filter_map(|i| {
            let name = i.get("name")?.as_str()?.to_string();
            let project = i.get("project").and_then(Value::as_str).unwrap_or("default").to_string();
            let cfg = i.get("config");
            let get = |k: &str| cfg.and_then(|c| c.get(k)).and_then(Value::as_str).map(str::to_string);
            let raw = get("boot.autostart");
            let mut g = Guest::new(format!("{prefix}:{project}/{name}"), kind, name.clone(), raw.as_deref() == Some("true"));
            if raw.is_none() {
                g.state = "restores its last state".into();
            }
            g.order = get("boot.autostart.priority").unwrap_or_default();
            g.running = i.get("status").and_then(Value::as_str).map(|s| s == "Running");
            g.detail = format!("project {project}");
            g.raw = raw.unwrap_or_default();
            // names go on a command line
            g.changeable = valid_guest_name(&name) && valid_guest_name(&project);
            Some(g)
        })
        .collect()
}

// ------------------------------------------------------------------------------- Docker, Podman

/// How podman-restart.service picks containers: `--filter should-start-on-boot=true` (Podman
/// 5: restart=always, or unless-stopped not stopped by hand, and never a container that hasn't
/// run) or, in older releases, `--filter restart-policy=always`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PodmanBoot {
    /// `--filter should-start-on-boot=true` (Podman 5).
    ShouldStartOnBoot,
    /// `--filter restart-policy=always` (older Podman).
    AlwaysOnly,
}

/// Which filter this machine's podman-restart.service uses, read from its unit file.
pub fn podman_boot(root: &Root) -> PodmanBoot {
    let unit = ["/etc/systemd/system/podman-restart.service", "/usr/lib/systemd/system/podman-restart.service", "/lib/systemd/system/podman-restart.service"].iter().find_map(|f| root.read_string(f)).unwrap_or_default();
    if unit.contains("restart-policy=always") && !unit.contains("should-start-on-boot") { PodmanBoot::AlwaysOnly } else { PodmanBoot::ShouldStartOnBoot }
}

/// Containers from `docker inspect` or `podman inspect`: whether the daemon starts each at
/// boot, from its restart policy and whether it has run before (see the module doc).
pub fn parse_container_inspect(json: &str, kind: GuestKind, podman: PodmanBoot) -> Vec<Guest> {
    let Ok(Value::Array(list)) = serde_json::from_str::<Value>(json) else { return Vec::new() };
    let prefix = if kind == GuestKind::Docker { "docker" } else { "podman" };
    list.iter()
        .filter_map(|c| {
            let name = c.get("Name")?.as_str()?.trim_start_matches('/').to_string();
            let rp = c.get("HostConfig").and_then(|h| h.get("RestartPolicy"));
            let policy = rp.and_then(|r| r.get("Name")).and_then(Value::as_str).unwrap_or("").to_string();
            let retries = rp.and_then(|r| r.get("MaximumRetryCount")).and_then(Value::as_u64).unwrap_or(0);
            let st = c.get("State");
            let status = st.and_then(|s| s.get("Status")).and_then(Value::as_str).unwrap_or("");
            let running = st.and_then(|s| s.get("Running")).and_then(Value::as_bool);
            let restarting = st.and_then(|s| s.get("Restarting")).and_then(Value::as_bool).unwrap_or(false);
            let started_at = st.and_then(|s| s.get("StartedAt")).and_then(Value::as_str).unwrap_or("");
            // Docker: HasBeenStartedBefore isn't in the API, but StartedAt stays at the zero time
            // and the status stays "created" until the first start. Podman: created/configured.
            let started_before = !matches!(status, "created" | "configured") && !started_at.starts_with("0001-01-01");
            let stopped_by_user = st.and_then(|s| s.get("StoppedByUser")).and_then(Value::as_bool);
            let manual_stop = match kind {
                // Docker restarts an unless-stopped container that exits by itself, so one that
                // sits exited was stopped by hand (HasBeenManuallyStopped isn't in the API).
                GuestKind::Docker => !(running == Some(true) || restarting),
                _ => stopped_by_user.unwrap_or(false),
            };
            let on = match policy.as_str() {
                "always" => started_before,
                "unless-stopped" => started_before && !manual_stop && !(kind == GuestKind::Podman && podman == PodmanBoot::AlwaysOnly),
                _ => false,
            };
            let mut g = Guest::new(format!("{prefix}:{name}"), kind, name.clone(), on);
            g.state = match policy.as_str() {
                _ if !started_before && matches!(policy.as_str(), "always" | "unless-stopped") => "off: has never run".into(),
                "always" => "starts at boot (always)".into(),
                "unless-stopped" if kind == GuestKind::Podman && podman == PodmanBoot::AlwaysOnly => "off: only restart=always starts".into(),
                "unless-stopped" if manual_stop => "off: stopped by hand".into(),
                "unless-stopped" => "starts at boot (unless-stopped)".into(),
                "on-failure" => "only after an error (on-failure)".into(),
                _ => "off: no restart policy".into(),
            };
            // the policy as `--restart` takes it, for the undo: on-failure:N keeps its count, and no
            // policy is `no`
            g.raw = if policy == "on-failure" && retries > 0 { format!("on-failure:{retries}") } else if policy.is_empty() { "no".into() } else { policy };
            g.running = running;
            let image = c.get("Config").and_then(|x| x.get("Image")).or_else(|| c.get("ImageName")).and_then(Value::as_str).unwrap_or("");
            g.detail = format!("image {}", sanitize(image));
            g.changeable = valid_guest_name(&name);
            if g.state == "off: stopped by hand" {
                g.note = "unless-stopped skips a container stopped by hand; starting it at boot sets restart=always".into();
            } else if g.state == "off: only restart=always starts" {
                g.note = "this Podman's podman-restart.service starts only restart=always containers at boot".into();
            } else if policy_is_on_failure(&g.raw) {
                g.note = "on-failure restarts it at daemon start only if it last exited with an error".into();
            }
            if !started_before {
                g.changeable = false;
                g.note = format!("{} starts a container at boot only after it has run once; start it with `{prefix} start {}` first", if kind == GuestKind::Docker { "Docker" } else { "Podman" }, g.name);
            }
            Some(g)
        })
        .collect()
}

/// An on-failure policy, with or without a retry count.
fn policy_is_on_failure(raw: &str) -> bool {
    raw == "on-failure" || raw.starts_with("on-failure:")
}

// ------------------------------------------------------------------------------- Podman quadlets

/// Search path in order of precedence (podman-systemd.unit(5)); the root generator also reads
/// subdirectories, except users/, which holds rootless quadlets.
const QUADLET_DIRS: [&str; 3] = ["/run/containers/systemd", "/etc/containers/systemd", "/usr/share/containers/systemd"];
/// Quadlet file types and the suffix each adds to its service's name (podman-systemd.unit(5):
/// web.pod becomes web-pod.service).
const QUADLET_EXT: [(&str, &str); 8] = [(".container", ""), (".pod", "-pod"), (".kube", ""), (".network", "-network"), (".volume", "-volume"), (".build", "-build"), (".image", "-image"), (".artifact", "-artifact")];

/// The service a quadlet file becomes (podman-systemd.unit(5)); ServiceName= overrides it.
pub fn quadlet_service(file: &str) -> Option<String> {
    QUADLET_EXT.iter().find_map(|(ext, suffix)| file.strip_suffix(ext).map(|b| format!("{b}{suffix}.service")))
}

/// Every quadlet the root generator reads: the search directories with their subdirectories
/// (not users/, not drop-in .d folders, not hidden ones), the first file of a name winning.
fn quadlet_files(root: &Root) -> Vec<(String, String)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for top in QUADLET_DIRS {
        let mut stack = vec![(top.to_string(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            for f in root.list(&dir) {
                let path = format!("{dir}/{f}");
                if quadlet_service(&f).is_some() {
                    // The same file name higher in the search path wins.
                    if seen.insert(f.clone()) {
                        out.push((top.to_string(), path));
                    }
                } else if depth < 8 && !f.ends_with(".d") && !f.starts_with('.') && !(depth == 0 && f == "users") && root.stat(&path).is_some_and(|m| m.is_dir) {
                    stack.push((path, depth + 1));
                }
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

/// WantedBy=/RequiredBy=/UpheldBy= lines of the `[Install]` section, with their state.
pub fn quadlet_install(text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut install = false;
    for l in text.lines() {
        let (on, body) = match l.strip_prefix(MARK) {
            Some(r) => (false, r),
            None => (true, l),
        };
        let t = body.trim();
        if t.starts_with('[') {
            install = t == "[Install]";
            continue;
        }
        if install && ["WantedBy=", "RequiredBy=", "UpheldBy="].iter().any(|k| t.starts_with(k)) {
            out.push((t.to_string(), on));
        }
    }
    out
}

/// A key outside `[Install]`, last one wins (ServiceName=), or inside it (DefaultInstance=).
fn quadlet_key(text: &str, key: &str, in_install: bool) -> Option<String> {
    let mut install = false;
    let mut found = None;
    for t in text.lines().map(str::trim) {
        if t.starts_with('[') {
            install = t == "[Install]";
        } else if let Some(v) = t.strip_prefix(key).and_then(|r| r.trim_start().strip_prefix('=')).filter(|_| install == in_install) {
            found = Some(v.trim().to_string());
        }
    }
    found
}

/// Drop-in .conf files that apply to a quadlet: foo-bar.container.d, the truncated foo-.container.d
/// and foo-bar-.container.d, and the type-wide container.d, in its directory and the search roots.
fn quadlet_dropins(root: &Root, path: &str) -> Vec<String> {
    let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
    let Some((stem, ext)) = file.rsplit_once('.') else { return Vec::new() };
    let mut names = vec![format!("{file}.d"), format!("{ext}.d")];
    // every prefix of the name up to a dash: foo-bar.container also takes foo-.container.d
    for (i, _) in stem.match_indices('-') {
        names.push(format!("{}-.{ext}.d", &stem[..i]));
    }
    let mut dirs = vec![dir.to_string()];
    dirs.extend(QUADLET_DIRS.iter().map(|d| d.to_string()));
    dirs.dedup();
    let mut out = Vec::new();
    for d in dirs {
        for n in &names {
            let dd = format!("{d}/{n}");
            out.extend(root.list(&dd).into_iter().filter(|c| c.ends_with(".conf")).map(|c| format!("{dd}/{c}")));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Boot links the generator made at the last daemon-reload: the unit names in the .wants,
/// .requires and .upholds folders of /run/systemd/generator; None when that isn't there.
fn generated_links(root: &Root) -> Option<Vec<String>> {
    let base = "/run/systemd/generator";
    if !root.exists(base) {
        return None;
    }
    let mut v = Vec::new();
    for sub in root.list(base).into_iter().filter(|s| LINK_KINDS.iter().any(|k| s.ends_with(&format!(".{k}")))) {
        v.extend(root.list(&format!("{base}/{sub}")));
    }
    Some(v)
}

/// Quadlets as guests: on when an `[Install]` line (in the file or a drop-in) is active, and
/// for a template only with DefaultInstance=. Packaged quadlets, ones wired in a drop-in, and
/// templates without an instance are locked; a note says when the boot link lags behind.
fn quadlets(root: &Root, v: &mut Vec<Guest>) {
    let links = generated_links(root);
    for (top, path) in quadlet_files(root) {
        let f = path.rsplit('/').next().unwrap_or_default().to_string();
        let text = root.read_string(&path).unwrap_or_default();
        let dropins: Vec<(String, String)> = quadlet_dropins(root, &path).into_iter().map(|d| (root.read_string(&d).unwrap_or_default(), d)).collect();
        let main = quadlet_install(&text);
        let dropped: Vec<&String> = dropins.iter().filter(|(t, _)| quadlet_install(t).iter().any(|(_, on)| *on)).map(|(_, d)| d).collect();
        // ServiceName= renames the service: the last drop-in that sets it wins, then the file, then
        // the name derived from the file name
        let service = dropins.iter().rev().find_map(|(t, _)| quadlet_key(t, "ServiceName", false)).or_else(|| quadlet_key(&text, "ServiceName", false)).map(|n| format!("{n}.service")).or_else(|| quadlet_service(&f)).unwrap_or_default();
        let template = service.contains("@.");
        let instance = dropins.iter().rev().find_map(|(t, _)| quadlet_key(t, "DefaultInstance", true)).or_else(|| quadlet_key(&text, "DefaultInstance", true));
        let wanted = main.iter().any(|(_, on)| *on) || !dropped.is_empty();
        let on = wanted && (!template || instance.is_some());
        let mut g = Guest::new(format!("quadlet:{path}"), GuestKind::Quadlet, f.clone(), on);
        g.detail = format!("{service} · {}", main.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>().join(" "));
        g.path = path.clone();
        if top.starts_with("/usr/") {
            g.changeable = false;
            g.note = format!("a packaged quadlet; copy it to /etc/containers/systemd/{f} to change it");
        } else if !dropped.is_empty() {
            g.changeable = false;
            g.note = format!("its [Install] lines are in a drop-in ({}); change them there", dropped.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(", "));
        } else if template && instance.is_none() {
            g.state = "off: template without DefaultInstance=".into();
            g.changeable = false;
            g.note = "add DefaultInstance= to its [Install] section, or link an instance (name@x.container)".into();
        } else if top.starts_with("/run/") {
            g.note = "a temporary quadlet in /run: changes last until reboot".into();
        }
        // compare with the links the generator actually made, to say when they're out of date
        if let Some(links) = &links {
            let base = service.trim_end_matches(".service").trim_end_matches('@');
            let linked = links.iter().any(|l| *l == service || (template && l.starts_with(&format!("{base}@")) && l.ends_with(".service")));
            if linked != on && g.note.is_empty() {
                g.note = if on { "the boot link appears at the next daemon-reload or boot".into() } else { "the boot link goes away at the next daemon-reload or boot".into() };
            }
        }
        v.push(g);
    }
}

/// Toggle the `[Install]` lines of a quadlet with the ctrlpanel prefix; turning on a quadlet
/// that never had one adds `WantedBy=multi-user.target`.
pub fn set_quadlet_enabled(text: &str, enable: bool) -> String {
    let mut lines = split_lines(text);
    let mut install = false;
    let mut changed = false;
    for (body, _) in lines.iter_mut() {
        let (on, rest) = match body.strip_prefix(MARK) {
            Some(r) => (false, r.to_string()),
            None => (true, body.clone()),
        };
        let t = rest.trim();
        if t.starts_with('[') {
            install = t == "[Install]";
            continue;
        }
        if install && ["WantedBy=", "RequiredBy=", "UpheldBy="].iter().any(|k| t.starts_with(k)) && on != enable {
            *body = if enable { rest } else { format!("{MARK}{rest}") };
            changed = true;
        }
    }
    if enable && !changed && !quadlet_install(text).iter().any(|(_, on)| *on) {
        push_line(&mut lines, String::new());
        push_line(&mut lines, "[Install]".into());
        push_line(&mut lines, "WantedBy=multi-user.target".into());
    }
    join_lines(&lines)
}

// ------------------------------------------------------------------------------- plans

/// Find a guest by its id among everything listed.
pub fn find_guest(root: &Root, id: &str) -> Option<Guest> {
    guests(root).0.into_iter().find(|g| g.id == id)
}

/// The plan to make a guest start at boot or not, with its manager's own command or file and
/// the opposite as the undo. When the guest's own setting is on and only the service acting
/// on it is off, the plan enables that service instead.
pub fn guest_plan(root: &Root, g: &Guest, enable: bool) -> Result<Plan, String> {
    if !g.changeable {
        return Err(if g.note.is_empty() { "ctrlpanel can't change this one".into() } else { g.note.clone() });
    }
    if g.autostart == enable {
        return Err(format!("{} already {}", g.name, if enable { "starts at boot" } else { "doesn't start at boot" }));
    }
    if enable {
        if let Some(svc) = &g.service_off {
            // The guest's own setting is already on; what's missing is the service.
            if g.kind == GuestKind::Libvirt {
                return Err(format!("its autostart flag is already set; enable {svc} (or the modular daemon you use, such as virtqemud.service) so libvirt starts at boot"));
            }
            let mut plan = Plan::new(format!("Start at boot: {} {} (enable {svc})", g.kind.label(), g.name), "startup");
            plan.steps.push(Step::run_undo(&["systemctl", "enable", svc], &["systemctl", "disable", svc]));
            plan.notes.push(format!("{} is already set to start; {svc} is what starts it at boot", g.name));
            return Ok(plan);
        }
        if g.kind == GuestKind::Lxc && g.raw == "1" {
            return Err(format!("{}; add the group there, or `lxc.group = onboot` to the container", g.note));
        }
    }
    let key = g.id.split_once(':').map(|(_, k)| k).unwrap_or("");
    let title = format!("{} at boot: {} {}", if enable { "Start" } else { "Don't start" }, g.kind.label(), g.name);
    let mut plan = Plan::new(title, "startup");
    // the undo deletes onboot when it wasn't set, so the config comes back as it was
    let undo_onboot = |tool: &str| -> Vec<String> {
        if g.raw.is_empty() { vec![tool.into(), "set".into(), key.into(), "--delete".into(), "onboot".into()] } else { vec![tool.into(), "set".into(), key.into(), "--onboot".into(), g.raw.clone()] }
    };
    match g.kind {
        GuestKind::ProxmoxVm | GuestKind::ProxmoxCt => {
            let tool = if g.kind == GuestKind::ProxmoxVm { "qm" } else { "pct" };
            plan.steps.push(Step::Run { argv: vec![tool.into(), "set".into(), key.into(), "--onboot".into(), if enable { "1".into() } else { "0".into() }], undo: Some(undo_onboot(tool)) });
            plan.notes.push("takes effect at the next host boot; the guest keeps running now".into());
        }
        GuestKind::Libvirt => {
            let uri = g.raw.clone();
            let (a, b): (Vec<&str>, Vec<&str>) = if enable { (vec!["autostart"], vec!["autostart", "--disable"]) } else { (vec!["autostart", "--disable"], vec!["autostart"]) };
            let mk = |x: &[&str]| -> Vec<String> { ["virsh", "-c", &uri].iter().map(|s| s.to_string()).chain(x.iter().map(|s| s.to_string())).chain([g.name.clone()]).collect() };
            plan.steps.push(Step::Run { argv: mk(&a), undo: Some(mk(&b)) });
            plan.notes.push("libvirt starts autostart guests when its daemon starts at boot".into());
        }
        GuestKind::Lxc => {
            let text = root.read_string(&g.path).ok_or("can't read the container config")?;
            let mode = root.stat(&g.path).map_or(0o640, |m| m.mode);
            plan.steps.push(Step::Write { path: g.path.clone(), content: set_lxc_key(&text, "lxc.start.auto", if enable { "1" } else { "0" }), mode });
            // the flag does nothing while lxc.service is disabled
            if enable && root.is_real() && !run(&["systemctl", "is-enabled", "--quiet", "lxc.service"]).ok() {
                plan.steps.push(Step::run_undo(&["systemctl", "enable", "lxc.service"], &["systemctl", "disable", "lxc.service"]));
                plan.notes.push("lxc.service runs lxc-autostart at boot, so it is enabled too".into());
            }
        }
        GuestKind::Incus | GuestKind::Lxd => {
            let bin = if g.kind == GuestKind::Incus { "incus" } else { "lxc" };
            let (project, name) = key.split_once('/').ok_or("unexpected id")?;
            let set = |val: &str| -> Vec<String> { vec![bin.into(), "config".into(), "set".into(), name.into(), format!("boot.autostart={val}"), "--project".into(), project.into()] };
            let undo = if g.raw.is_empty() { vec![bin.into(), "config".into(), "unset".into(), name.into(), "boot.autostart".into(), "--project".into(), project.into()] } else { set(&g.raw) };
            plan.steps.push(Step::Run { argv: set(if enable { "true" } else { "false" }), undo: Some(undo) });
        }
        GuestKind::Docker | GuestKind::Podman => {
            let bin = if g.kind == GuestKind::Docker { "docker" } else { "podman" };
            // always: unless-stopped would still skip a container stopped by hand.
            let new = if enable { "always" } else { "no" };
            plan.steps.push(Step::Run {
                argv: vec![bin.into(), "update".into(), format!("--restart={new}"), g.name.clone()],
                undo: Some(vec![bin.into(), "update".into(), format!("--restart={}", g.raw), g.name.clone()]),
            });
            plan.notes.push(if enable { "restart=always: started whenever the daemon starts, including after a stop by hand; it also restarts when it exits".into() } else { "with no restart policy it isn't started at boot; it keeps running now".into() });
            let svc = if g.kind == GuestKind::Docker { "docker.service" } else { "podman-restart.service" };
            if enable && root.is_real() && !run(&["systemctl", "is-enabled", "--quiet", svc]).ok() {
                plan.steps.push(Step::run_undo(&["systemctl", "enable", svc], &["systemctl", "disable", svc]));
                plan.notes.push(format!("{svc} is what starts these at boot, so it is enabled too"));
            }
        }
        GuestKind::Quadlet => {
            let text = root.read_string(&g.path).ok_or("can't read the quadlet")?;
            let mode = root.stat(&g.path).map_or(0o644, |m| m.mode);
            plan.steps.push(Step::Write { path: g.path.clone(), content: set_quadlet_enabled(&text, enable), mode });
            plan.after.push(vec!["systemctl".into(), "daemon-reload".into()]);
            plan.notes.push("the quadlet generator turns [Install] into boot links at daemon-reload; the running container isn't touched".into());
        }
    }
    Ok(plan)
}

/// Proxmox startup order (`order=N,up=S,down=S`) or LXC lxc.start.order.
pub fn order_plan(root: &Root, g: &Guest, spec: &str) -> Result<Plan, String> {
    let spec = spec.trim();
    let key = g.id.split_once(':').map(|(_, k)| k).unwrap_or("");
    let mut plan = Plan::new(format!("Startup order of {} {}: {spec}", g.kind.label(), g.name), "startup");
    match g.kind {
        GuestKind::ProxmoxVm | GuestKind::ProxmoxCt => {
            if !g.changeable {
                return Err(g.note.clone());
            }
            if !valid_startup_spec(spec) {
                return Err("use order=N[,up=SECONDS][,down=SECONDS], for example order=2,up=30".into());
            }
            let tool = if g.kind == GuestKind::ProxmoxVm { "qm" } else { "pct" };
            let undo = if g.order.is_empty() { vec![tool.into(), "set".into(), key.into(), "--delete".into(), "startup".into()] } else { vec![tool.into(), "set".into(), key.into(), "--startup".into(), g.order.clone()] };
            plan.steps.push(Step::Run { argv: vec![tool.into(), "set".into(), key.into(), "--startup".into(), spec.into()], undo: Some(undo) });
            plan.notes.push("lower numbers start first and stop last; up is the wait before the next guest starts".into());
        }
        GuestKind::Lxc => {
            if spec.is_empty() || !spec.chars().all(|c| c.is_ascii_digit()) {
                return Err("use a number: lower lxc.start.order starts first".into());
            }
            let text = root.read_string(&g.path).ok_or("can't read the container config")?;
            let mode = root.stat(&g.path).map_or(0o640, |m| m.mode);
            plan.steps.push(Step::Write { path: g.path.clone(), content: set_lxc_key(&text, "lxc.start.order", spec), mode });
        }
        _ => return Err(format!("{} has no startup order ctrlpanel can set", g.kind.label())),
    }
    Ok(plan)
}

/// Guest listings and plans, against temporary roots and recorded JSON.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::startup::testutil::*;

    /// Proxmox (snapshot sections ignored, HA overriding onboot, unset onboot restored as unset,
    /// startup order), LXC groups, libvirt autostart links, and quadlets.
    #[test]
    fn proxmox_and_lxc_configs() {
        let root = tree(
            "guests",
            &[
                ("/etc/pve/qemu-server/101.conf", "boot: order=scsi0\nname: web\nonboot: 1\nstartup: order=2,up=30\nscsi0: local-lvm:vm-101-disk-0\n\n[pre-upgrade]\nonboot: 0\n"),
                ("/etc/pve/lxc/200.conf", "hostname: dns\nmemory: 512\n"),
                ("/etc/pve/qemu-server/102.conf", "name: db\nonboot: 1\n"),
                ("/etc/pve/lxc/201.conf", "hostname: proxy\n"),
                ("/etc/pve/ha/resources.cfg", "vm: 102\n\tcomment primary db\n\tstate stopped\n\nct: 201\n\tmax_restart 2\n"),
                ("/var/lib/lxc/c1/config", "lxc.uts.name = c1\nlxc.start.auto = 1\nlxc.group = onboot\n"),
                ("/var/lib/lxc/c2/config", "lxc.uts.name = c2\nlxc.start.auto = 1\nlxc.group = web\n"),
                ("/var/lib/lxc/c3/config", "lxc.uts.name = c3\nlxc.start.auto = 0\n"),
                ("/etc/libvirt/qemu/vm1.xml", "<domain type='kvm'>\n  <name>vm1</name>\n</domain>\n"),
                ("/etc/libvirt/qemu/autostart/vm1.xml", "<domain type='kvm'>\n  <name>vm1</name>\n</domain>\n"),
                ("/etc/libvirt/lxc/box.xml", "<domain type='lxc'><name>box</name></domain>"),
                ("/etc/containers/systemd/web.container", "[Container]\nImage=localhost/web\n\n[Install]\nWantedBy=multi-user.target\n"),
                ("/etc/containers/systemd/db.pod", "[Pod]\n"),
            ],
        );
        let (v, _) = guests(&root);
        let get = |id: &str| v.iter().find(|g| g.id == id).unwrap_or_else(|| panic!("{id}: {:?}", v.iter().map(|g| &g.id).collect::<Vec<_>>())).clone();
        let vm = get("proxmox-vm:101");
        assert!(vm.autostart && vm.name == "101 web" && vm.order == "order=2,up=30", "snapshot sections are ignored");
        assert_eq!(guest_plan(&root, &vm, false).unwrap().steps, vec![Step::Run { argv: owned(&["qm", "set", "101", "--onboot", "0"]), undo: Some(owned(&["qm", "set", "101", "--onboot", "1"])) }]);
        let db = get("proxmox-vm:102");
        assert!(!db.autostart && !db.changeable && db.state == "managed by HA (state stopped)", "onboot: 1 doesn't count under HA");
        assert!(guest_plan(&root, &db, true).unwrap_err().contains("ha-manager") && order_plan(&root, &db, "order=1").is_err());
        let proxy = get("proxmox-ct:201");
        assert!(proxy.autostart && proxy.state == "managed by HA (state started)", "state defaults to started");
        let ct = get("proxmox-ct:200");
        assert!(!ct.autostart && ct.raw.is_empty());
        assert_eq!(guest_plan(&root, &ct, true).unwrap().steps, vec![Step::Run { argv: owned(&["pct", "set", "200", "--onboot", "1"]), undo: Some(owned(&["pct", "set", "200", "--delete", "onboot"])) }], "unset comes back as unset");
        assert_eq!(argvs(&order_plan(&root, &ct, "order=1,up=10").unwrap()), vec!["pct set 200 --startup order=1,up=10"]);
        assert!(order_plan(&root, &ct, "order=1;reboot").is_err() && valid_startup_spec("3") && !valid_startup_spec("up=x"));
        let c1 = get("lxc:c1");
        assert!(c1.autostart && c1.detail.starts_with("group onboot"));
        let c2 = get("lxc:c2");
        assert!(!c2.autostart && c2.state.contains("isn't in BOOTGROUPS"), "{}", c2.state);
        assert!(guest_plan(&root, &c2, true).unwrap_err().contains("lxc.group = onboot"));
        assert!(guest_plan(&root, &get("lxc:c3"), true).is_ok());
        assert!(order_plan(&root, &c1, "x").unwrap_err().contains("lower"));
        let Step::Write { content, .. } = &guest_plan(&root, &c1, false).unwrap().steps[0] else { panic!() };
        assert_eq!(content, "lxc.uts.name = c1\nlxc.start.auto = 0\nlxc.group = onboot\n");
        let vm1 = get("libvirt-qemu:vm1");
        assert!(vm1.autostart);
        assert_eq!(argvs(&guest_plan(&root, &vm1, false).unwrap()), vec!["virsh -c qemu:///system autostart --disable vm1"]);
        assert!(!get("libvirt-lxc:box").autostart);
        let web = get("quadlet:/etc/containers/systemd/web.container");
        assert!(web.autostart && web.detail.starts_with("web.service"));
        let p = guest_plan(&root, &web, false).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { content, .. } if content.ends_with("[Install]\n#ctrlpanel-off# WantedBy=multi-user.target\n")));
        let db = get("quadlet:/etc/containers/systemd/db.pod");
        assert!(!db.autostart && db.detail.starts_with("db-pod.service"));
        assert!(matches!(&guest_plan(&root, &db, true).unwrap().steps[0], Step::Write { content, .. } if content == "[Pod]\n\n[Install]\nWantedBy=multi-user.target\n"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// docker and podman inspect (restart policies, never-run containers, stopped by hand, older
    /// Podman), Incus instances, and their plans.
    #[test]
    fn container_and_incus_json() {
        // not the machine the tests run on: there, whether docker.service is enabled adds a step
        let root = Root("/nonexistent/ctrlpanel-guests".into());
        let docker = r#"[{"Name":"/web","State":{"Running":true},"Config":{"Image":"nginx:1.29"},"HostConfig":{"RestartPolicy":{"Name":"on-failure","MaximumRetryCount":3}}},
                         {"Name":"/db","State":{"Running":false},"Config":{"Image":"postgres"},"HostConfig":{"RestartPolicy":{"Name":"always","MaximumRetryCount":0}}}]"#;
        let v = parse_container_inspect(docker, GuestKind::Docker, PodmanBoot::ShouldStartOnBoot);
        assert_eq!((v[0].name.as_str(), v[0].autostart, v[0].raw.as_str()), ("web", false, "on-failure:3"));
        assert!(v[1].autostart && v[1].running == Some(false));
        let p = guest_plan(&root, &v[1], false).unwrap();
        assert_eq!(p.steps, vec![Step::Run { argv: owned(&["docker", "update", "--restart=no", "db"]), undo: Some(owned(&["docker", "update", "--restart=always", "db"])) }]);
        let p = guest_plan(&root, &v[0], true).unwrap();
        assert_eq!(argvs(&p), vec!["docker update --restart=always web"]);
        // Docker: never started, or unless-stopped and stopped by hand, means not at boot.
        let more = r#"[{"Name":"/fresh","State":{"Status":"created","Running":false,"StartedAt":"0001-01-01T00:00:00Z"},"HostConfig":{"RestartPolicy":{"Name":"always"}}},
                       {"Name":"/held","State":{"Status":"exited","Running":false,"StartedAt":"2026-11-01T10:00:00Z"},"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}}},
                       {"Name":"/up","State":{"Status":"running","Running":true,"StartedAt":"2026-11-01T10:00:00Z"},"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}}}]"#;
        let v = parse_container_inspect(more, GuestKind::Docker, PodmanBoot::ShouldStartOnBoot);
        assert!(!v[0].autostart && !v[0].changeable && v[0].note.contains("docker start fresh"));
        assert!(!v[1].autostart && v[1].state.contains("stopped by hand"));
        assert_eq!(argvs(&guest_plan(&root, &v[1], true).unwrap()), vec!["docker update --restart=always held"]);
        assert!(v[2].autostart);
        // Podman: StoppedByUser decides unless-stopped; older Podman starts only restart=always.
        let pm = r#"[{"Name":"a","State":{"Status":"exited","Running":false,"StoppedByUser":true},"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}}},
                     {"Name":"b","State":{"Status":"exited","Running":false},"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}}},
                     {"Name":"c","State":{"Status":"created","Running":false},"HostConfig":{"RestartPolicy":{"Name":"always"}}}]"#;
        let v = parse_container_inspect(pm, GuestKind::Podman, PodmanBoot::ShouldStartOnBoot);
        assert_eq!(v.iter().map(|g| g.autostart).collect::<Vec<_>>(), vec![false, true, false]);
        let v = parse_container_inspect(pm, GuestKind::Podman, PodmanBoot::AlwaysOnly);
        assert!(!v[1].autostart && v[1].state.contains("only restart=always"));
        let incus = r#"[{"name":"c1","project":"default","status":"Running","config":{"boot.autostart":"false","boot.autostart.priority":"5"}},{"name":"c2","project":"lab","status":"Stopped","config":{}}]"#;
        let v = parse_incus(incus, GuestKind::Incus);
        assert!(!v[0].autostart && v[0].order == "5" && v[1].state == "restores its last state");
        let p = guest_plan(&root, &v[1], true).unwrap();
        assert_eq!(p.steps, vec![Step::Run { argv: owned(&["incus", "config", "set", "c2", "boot.autostart=true", "--project", "lab"]), undo: Some(owned(&["incus", "config", "unset", "c2", "boot.autostart", "--project", "lab"])) }]);
    }

    /// lxc.service's settings: BOOTGROUPS with the NULL group, -a, lxc.lxcpath, and LXC_AUTO off.
    #[test]
    fn lxc_boot_groups_and_options() {
        let root = tree("lxcboot", &[("/etc/default/lxc", "LXC_AUTO=\"true\"\nBOOTGROUPS=\"web,\"\nOPTIONS=\"-a\"\n"), ("/etc/lxc/lxc.conf", "lxc.lxcpath = /srv/lxc\n"), ("/srv/lxc/w/config", "lxc.start.auto = 1\nlxc.group = db\n")]);
        let b = lxc_boot(&root);
        assert_eq!((b.groups.clone(), b.all_groups, b.ignore_auto), (vec!["web".to_string(), String::new()], true, false));
        let (v, _) = guests(&root);
        assert!(v.iter().any(|g| g.id == "lxc:w" && g.autostart), "lxc.lxcpath is followed and -a selects every group");
        let _ = fs::remove_dir_all(&root.0);
        let root = tree("lxcboot2", &[("/etc/default/lxc", "LXC_AUTO=false\n"), ("/var/lib/lxc/x/config", "lxc.start.auto = 1\n")]);
        let (v, _) = guests(&root);
        assert!(!v[0].autostart && !v[0].changeable && v[0].state.contains("LXC_AUTO"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Quadlets: subfolders, rootless ones skipped, /run winning over /etc, ServiceName=, an
    /// `[Install]` in a drop-in, templates with and without DefaultInstance=, and artifacts.
    #[test]
    fn quadlet_search_path_dropins_and_templates() {
        let c = "[Container]\nImage=localhost/x\n";
        let i = "[Install]\nWantedBy=multi-user.target\n";
        let root = tree(
            "quadlets",
            &[
                ("/etc/containers/systemd/sub/deep.container", &format!("{c}{i}")),
                ("/etc/containers/systemd/users/rootless.container", &format!("{c}{i}")),
                ("/etc/containers/systemd/named.container", &format!("{c}ServiceName=renamed\n{i}")),
                ("/etc/containers/systemd/dropped.container", c),
                ("/etc/containers/systemd/dropped.container.d/10-boot.conf", i),
                ("/etc/containers/systemd/tpl@.container", &format!("{c}{i}")),
                ("/etc/containers/systemd/inst@.container", &format!("{c}{i}DefaultInstance=100\n")),
                ("/etc/containers/systemd/thing.artifact", "[Artifact]\n"),
                ("/run/containers/systemd/deep.container", c),
                ("/run/systemd/generator/multi-user.target.wants/inst@100.service", ""),
                ("/run/systemd/generator/multi-user.target.wants/renamed.service", ""),
            ],
        );
        let (v, _) = guests(&root);
        let get = |id: &str| v.iter().find(|g| g.id == id).unwrap_or_else(|| panic!("{id}: {:?}", v.iter().map(|g| &g.id).collect::<Vec<_>>())).clone();
        assert!(v.iter().all(|g| !g.id.contains("/users/")), "rootless quadlets aren't the root generator's");
        let deep = get("quadlet:/run/containers/systemd/deep.container");
        assert!(!deep.autostart && deep.note.contains("/run"), "/run wins over /etc for the same name");
        assert!(!v.iter().any(|g| g.id.ends_with("/sub/deep.container")));
        let named = get("quadlet:/etc/containers/systemd/named.container");
        assert!(named.autostart && named.detail.starts_with("renamed.service") && named.note.is_empty(), "{named:?}");
        let dropped = get("quadlet:/etc/containers/systemd/dropped.container");
        assert!(dropped.autostart && !dropped.changeable && dropped.note.contains("10-boot.conf"));
        let tpl = get("quadlet:/etc/containers/systemd/tpl@.container");
        assert!(!tpl.autostart && !tpl.changeable && tpl.state.contains("DefaultInstance"));
        assert!(get("quadlet:/etc/containers/systemd/inst@.container").autostart);
        let art = get("quadlet:/etc/containers/systemd/thing.artifact");
        assert!(art.detail.starts_with("thing-artifact.service") && !art.autostart);
        let _ = fs::remove_dir_all(&root.0);
    }

    /// An argv of owned strings, for comparing with plan steps.
    fn owned(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }
}
