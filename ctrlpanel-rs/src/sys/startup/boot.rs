// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Boot settings: which boot loader runs, the kernel command line (running and configured),
//! the GRUB menu timeout, and the boot time report. Changes follow each distribution's own
//! tool (update-grub, grub-mkconfig, grubby, proxmox-boot-tool).

use serde::Serialize;

use super::*;
use crate::distro::Family;
use crate::engine::Step;
use crate::util::{run, sanitize, which};

/// The boot loader, from LoaderInfo or the configuration files present.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoaderKind {
    /// GRUB 2.
    Grub,
    /// systemd-boot.
    SystemdBoot,
    /// Limine.
    Limine,
    /// Not recognized, or not decided (GRUB and Limine both configured).
    Unknown,
}

impl LoaderKind {
    /// The loader's name as shown.
    pub fn label(self) -> &'static str {
        match self {
            LoaderKind::Grub => "GRUB",
            LoaderKind::SystemdBoot => "systemd-boot",
            LoaderKind::Limine => "Limine",
            LoaderKind::Unknown => "unknown",
        }
    }
}

/// What the boot settings view shows, and what ctrlpanel may change.
#[derive(Clone, Debug, Serialize)]
pub struct Boot {
    /// The boot loader in use.
    pub loader: LoaderKind,
    /// LoaderInfo from the boot loader interface (systemd-boot sets it), if any.
    pub loader_info: String,
    /// The command line the running kernel got (/proc/cmdline).
    pub running_cmdline: String,
    /// Where the configured kernel command line lives, and its value.
    pub cmdline_file: Option<String>,
    /// The configured command line (for GRUB both variables, joined as GRUB joins them).
    pub cmdline: Option<String>,
    /// The file that sets GRUB_TIMEOUT last.
    pub timeout_file: Option<String>,
    /// The configured menu timeout, in seconds.
    pub timeout: Option<String>,
    /// How changes are applied, or why ctrlpanel only shows them.
    pub how: String,
    /// ctrlpanel can change the kernel parameters here.
    pub params_editable: bool,
    /// ctrlpanel can change the menu timeout here (GRUB with its menu generator installed).
    pub timeout_editable: bool,
    /// Command that regenerates the GRUB menu after /etc/default/grub changes.
    pub regen: Option<Vec<String>>,
    /// RHEL: kernel parameters are changed with grubby (boot loader spec entries).
    pub grubby: bool,
    /// In a container the running kernel (and its command line) belongs to the host.
    pub container: bool,
}

/// The LoaderInfo EFI variable as efivarfs names it, NAME-VENDORUUID; the UUID is the boot
/// loader interface's (systemd.io/BOOT_LOADER_INTERFACE).
const LOADER_INFO: &str = "/sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// The boot loader interface's LoaderInfo variable: efivarfs prefixes the value with 4 bytes
/// of attributes; the value is a NUL-terminated UTF-16LE string such as "systemd-boot 257".
pub fn loader_info(root: &Root) -> Option<String> {
    let b = root.read(LOADER_INFO).ok()?;
    let units: Vec<u16> = b.get(4..)?.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&c| c != 0).collect();
    let s = sanitize(&String::from_utf16_lossy(&units));
    (!s.is_empty()).then_some(s)
}

/// Value of a shell variable in a file sourced by grub-mkconfig (last assignment wins), and
/// whether the value uses shell expansion ($VAR or backquotes), which ctrlpanel won't rewrite.
pub fn shell_var(text: &str, key: &str) -> Option<(String, bool)> {
    let mut found = None;
    for l in text.lines().map(str::trim) {
        // plain KEY=... lines only, indented ones included: an assignment inside an if-block counts
        // as if it always ran
        let Some(rest) = l.strip_prefix(key).and_then(|r| r.strip_prefix('=')) else { continue };
        found = Some(parse_shell_value(rest).0);
    }
    found
}

/// (value, uses expansion, length of the value text including quotes)
fn parse_shell_value(rest: &str) -> ((String, bool), usize) {
    let mut chars = rest.char_indices().peekable();
    match chars.peek().map(|&(_, c)| c) {
        Some('"') => {
            chars.next();
            let mut out = String::new();
            let mut expands = false;
            while let Some((i, c)) = chars.next() {
                match c {
                    // a backslash takes the next character literally (sh keeps the backslash
                    // before characters other than $ ` " \ and newline; only such values would
                    // read differently)
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            out.push(n);
                        }
                    }
                    '"' => return ((out, expands), i + 1),
                    '$' | '`' => {
                        expands = true;
                        out.push(c);
                    }
                    c => out.push(c),
                }
            }
            ((out, expands), rest.len())
        }
        // An unterminated quote takes the rest of the line (slicing one byte short of the end
        // would split a multi-byte character).
        Some('\'') => match rest[1..].find('\'') {
            Some(e) => ((rest[1..1 + e].to_string(), false), e + 2),
            None => ((rest[1..].to_string(), false), rest.len()),
        },
        _ => {
            let end = rest.find(|c: char| c.is_whitespace() || c == '#' || c == ';').unwrap_or(rest.len());
            let v = &rest[..end];
            ((v.to_string(), v.contains('$') || v.contains('`')), end)
        }
    }
}

/// Replace the last assignment of `key` (or append one), keeping a trailing comment.
pub fn set_shell_var(text: &str, key: &str, value: &str, quote: bool) -> String {
    let v = if quote { format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('`', "\\`")) } else { value.to_string() };
    let mut lines = split_lines(text);
    // the last assignment is the one that counts when the file is sourced
    let pos = lines.iter().rposition(|(l, _)| l.trim().strip_prefix(key).is_some_and(|r| r.starts_with('=')));
    match pos {
        Some(i) => {
            let line = lines[i].0.clone();
            let indent = &line[..line.len() - line.trim_start().len()];
            let rest = &line.trim_start()[key.len() + 1..];
            // keep the indentation and whatever follows the old value (a trailing comment)
            let (_, used) = parse_shell_value(rest);
            lines[i].0 = format!("{indent}{key}={v}{}", &rest[used.min(rest.len())..]);
        }
        None => push_line(&mut lines, format!("{key}={v}")),
    }
    join_lines(&lines)
}

/// The file that decides a GRUB variable, and the value. grub-mkconfig sources
/// /etc/default/grub; Debian's GRUB then also sources /etc/default/grub.d/*.cfg, so there
/// the last file that sets the variable wins.
pub fn grub_source(root: &Root, family: Family, key: &str) -> (String, Option<(String, bool)>) {
    let mut files = vec!["/etc/default/grub".to_string()];
    if family == Family::Debian {
        files.extend(root.list("/etc/default/grub.d").into_iter().filter(|n| n.ends_with(".cfg")).map(|n| format!("/etc/default/grub.d/{n}")));
    }
    let mut found = ("/etc/default/grub".to_string(), None);
    for f in files {
        if let Some(v) = root.read_string(&f).and_then(|t| shell_var(&t, key)) {
            found = (f, Some(v));
        }
    }
    found
}

/// The generated GRUB menu: RHEL 9 keeps it in /boot/grub2 also on UEFI (the copy under
/// /boot/efi is a stub that must not be overwritten); RHEL 8 on UEFI uses /boot/efi/EFI/*/.
fn grub_cfg(root: &Root, family: Family) -> Option<String> {
    let mut c: Vec<String> = match family {
        Family::Rhel => vec!["/boot/grub2/grub.cfg".into()],
        Family::Debian | Family::Arch => vec!["/boot/grub/grub.cfg".into()],
        Family::Other => vec!["/boot/grub/grub.cfg".into(), "/boot/grub2/grub.cfg".into()],
    };
    // RHEL 8 on UEFI keeps the menu in /boot/efi/EFI/VENDOR/ (BOOT is the fallback loader's
    // folder, not a vendor's)
    if family == Family::Rhel {
        c.extend(root.list("/boot/efi/EFI").into_iter().filter(|d| d != "BOOT").map(|d| format!("/boot/efi/EFI/{d}/grub.cfg")));
    }
    c.into_iter().find(|p| root.exists(p))
}

/// The command that regenerates the GRUB menu: update-grub (Debian), grub-mkconfig -o (Arch)
/// or grub2-mkconfig -o (RHEL), when it is installed and a generated grub.cfg exists.
fn grub_regen(root: &Root, family: Family) -> Option<Vec<String>> {
    let cfg = grub_cfg(root, family)?;
    let v: Vec<String> = match family {
        Family::Debian if which("update-grub") => vec!["update-grub".into()],
        Family::Arch if which("grub-mkconfig") => vec!["grub-mkconfig".into(), "-o".into(), cfg],
        Family::Rhel if which("grub2-mkconfig") => vec!["grub2-mkconfig".into(), "-o".into(), cfg],
        _ => return None,
    };
    Some(v)
}

/// Running in a container, where the kernel and the boot loader are the host's.
fn in_container() -> bool {
    crate::util::container_kind().is_some()
}

/// Where a Limine configuration is found on common installs.
const LIMINE_CONFS: [&str; 4] = ["/boot/limine.conf", "/boot/limine/limine.conf", "/boot/EFI/limine/limine.conf", "/efi/limine.conf"];

/// Which boot loader booted this machine and where its settings live. LoaderInfo, set by the
/// loader itself, decides first; otherwise the configuration files present do, unless GRUB
/// and Limine are both configured. Only the setups ctrlpanel knows how to update are editable.
pub fn boot_info(root: &Root, family: Family) -> Boot {
    let info = loader_info(root).unwrap_or_default();
    let mut b = Boot {
        loader: LoaderKind::Unknown,
        loader_info: info.clone(),
        running_cmdline: sanitize(root.read_string("/proc/cmdline").unwrap_or_default().trim()),
        cmdline_file: None,
        cmdline: None,
        timeout_file: None,
        timeout: None,
        how: String::new(),
        params_editable: false,
        timeout_editable: false,
        regen: None,
        grubby: false,
        container: root.is_real() && in_container(),
    };
    // GRUB counts only with both its settings file and a generated menu
    let grub = root.exists("/etc/default/grub") && grub_cfg(root, family).is_some();
    let limine = LIMINE_CONFS.iter().any(|p| root.exists(p));
    b.loader = if info.starts_with("systemd-boot") {
        LoaderKind::SystemdBoot
    } else if info.starts_with("Limine") {
        LoaderKind::Limine
    } else if grub && limine {
        b.how = "both GRUB and Limine are configured and the firmware doesn't say which one booted, so ctrlpanel only shows the settings".into();
        LoaderKind::Unknown
    } else if grub {
        LoaderKind::Grub
    } else if limine {
        LoaderKind::Limine
    } else {
        LoaderKind::Unknown
    };
    match b.loader {
        LoaderKind::SystemdBoot => {
            // Proxmox's systemd-boot setups keep the command line in /etc/kernel/cmdline and apply it
            // with proxmox-boot-tool refresh; other systemd-boot setups have tooling of their own
            if root.exists("/etc/kernel/cmdline") && (which("proxmox-boot-tool") || !root.is_real()) && family == Family::Debian {
                b.cmdline_file = Some("/etc/kernel/cmdline".into());
                b.cmdline = root.read_string("/etc/kernel/cmdline").map(|t| sanitize(t.trim()));
                b.params_editable = true;
                b.how = "kernel parameters: /etc/kernel/cmdline, then proxmox-boot-tool refresh (Proxmox). ctrlpanel doesn't change the systemd-boot menu timeout".into();
            } else {
                b.how = "systemd-boot: change the kernel command line with your distribution's tool (kernel-install reads /etc/kernel/cmdline); ctrlpanel only shows it".into();
            }
        }
        LoaderKind::Grub => {
            let (tf, t) = grub_source(root, family, "GRUB_TIMEOUT");
            b.timeout_file = Some(tf);
            b.timeout = t.map(|(v, _)| v);
            b.regen = grub_regen(root, family);
            b.timeout_editable = b.regen.is_some();
            // RHEL keeps the kernel parameters in its boot entries (Boot Loader Specification files),
            // which grubby edits
            if family == Family::Rhel {
                b.grubby = which("grubby") || !root.is_real();
                b.params_editable = b.grubby;
                if b.grubby && root.is_real() {
                    b.cmdline = run(&["grubby", "--info=DEFAULT"]).out.lines().find_map(|l| l.strip_prefix("args=")).map(|a| sanitize(a.trim_matches('"')));
                }
                b.cmdline_file = Some("boot entries (grubby --info=DEFAULT)".into());
                b.how = "kernel parameters: grubby --update-kernel=ALL; menu timeout: /etc/default/grub, then grub2-mkconfig".into();
            } else {
                let (cf, c) = grub_source(root, family, "GRUB_CMDLINE_LINUX_DEFAULT");
                let (lf, l) = grub_source(root, family, "GRUB_CMDLINE_LINUX");
                // editable with a menu generator, and only while the value isn't built with shell expansion
                b.params_editable = b.regen.is_some() && !c.as_ref().is_some_and(|(_, e)| *e);
                // GRUB's normal entries get GRUB_CMDLINE_LINUX followed by GRUB_CMDLINE_LINUX_DEFAULT
                let both = format!("{} {}", l.map(|(v, _)| v).unwrap_or_default(), c.map(|(v, _)| v).unwrap_or_default());
                b.cmdline = Some(sanitize(both.trim()));
                b.cmdline_file = Some(if lf == cf { format!("GRUB_CMDLINE_LINUX and _DEFAULT in {cf}") } else { format!("GRUB_CMDLINE_LINUX in {lf}, _DEFAULT in {cf}") });
                b.how = match &b.regen {
                    Some(r) => format!("GRUB_CMDLINE_LINUX_DEFAULT and GRUB_TIMEOUT in /etc/default/grub (or the grub.d file that sets them last), then {}", r.join(" ")),
                    None => "GRUB is configured, but its menu generator (update-grub or grub-mkconfig) isn't installed".into(),
                };
            }
        }
        LoaderKind::Limine => {
            b.how = "Limine: change the kernel command line with your distribution's Limine tooling; ctrlpanel only shows it".into();
        }
        LoaderKind::Unknown if b.how.is_empty() => {
            b.how = "no GRUB, systemd-boot or Limine configuration found (a container has no boot loader of its own)".into();
        }
        LoaderKind::Unknown => {}
    }
    b
}

/// Parameters that locate or unlock the root file system, set by the installer or loader.
const REFUSED: [&str; 8] = ["root", "init", "rdinit", "rootfstype", "rootflags", "BOOT_IMAGE", "boot", "cryptdevice"];

/// Prefixes of the initramfs parameters that unlock or assemble the root (LUKS, LVM, MD RAID:
/// dracut.cmdline(7); ZFS).
const REFUSED_PREFIX: [&str; 4] = ["rd.luks.", "rd.lvm.", "rd.md.", "rd.zfs"];

/// Parameters that legitimately appear more than once.
const REPEATABLE: [&str; 1] = ["console"];

/// A warning for parameters that weaken the kernel's protections or change how the machine
/// boots.
fn param_warning(p: &str) -> Option<&'static str> {
    match p {
        "mitigations=off" | "nopti" | "pti=off" | "nospectre_v1" | "nospectre_v2" | "spectre_v2=off" | "nospec_store_bypass_disable" => Some("this turns off CPU vulnerability mitigations"),
        "selinux=0" | "enforcing=0" => Some("this turns off SELinux enforcement"),
        "apparmor=0" => Some("this turns off AppArmor"),
        "audit=0" => Some("this turns off the kernel audit subsystem"),
        "module.sig_enforce=0" | "lockdown=none" => Some("this weakens kernel lockdown or module signature checks"),
        _ if p.starts_with("systemd.unit=") || matches!(p, "single" | "emergency" | "rescue" | "s" | "1") => Some("the machine will boot into a maintenance mode, not normally"),
        _ => None,
    }
}

/// A token ctrlpanel accepts as a kernel parameter: letters, digits and `_ . : , = / + - @`,
/// at most 200 characters, not starting with - or =. With no blanks or quotes it can't slip a
/// second parameter or shell syntax into the file it's written to.
pub fn valid_param(p: &str) -> bool {
    !p.is_empty() && p.len() <= 200 && !p.starts_with('-') && !p.starts_with('=') && p.chars().all(|c| c.is_ascii_alphanumeric() || "_.:,=/+-@".contains(c))
}

/// Add or remove a kernel parameter. Adding `key=value` replaces other values of the same
/// key (except keys that repeat, such as console=); removing `key` drops every `key[=…]`,
/// removing `key=value` drops only that exact token.
pub fn edit_params(current: &str, param: &str, add: bool) -> Result<String, String> {
    let key = param.split('=').next().unwrap_or(param);
    let key_of = |t: &str| t.split('=').next().unwrap_or(t).to_string();
    let toks: Vec<&str> = current.split_whitespace().collect();
    let mut out: Vec<&str> = if add {
        if toks.contains(&param) {
            return Err(format!("{param} is already set"));
        }
        if REPEATABLE.contains(&key) { toks.clone() } else { toks.iter().copied().filter(|t| key_of(t) != key).collect() }
    } else if param.contains('=') {
        toks.iter().copied().filter(|t| *t != param).collect()
    } else {
        toks.iter().copied().filter(|t| key_of(t) != key).collect()
    };
    if add {
        out.push(param);
    } else if out.len() == toks.len() {
        return Err(format!("{param} isn't set"));
    }
    Ok(out.join(" "))
}

/// grubby's steps from one kernel command line to another, key by key, each with its undo.
/// grubby-bls (update_args) takes `--remove-args=k=v` out as that exact token, but
/// `--args=k=v` first drops every `k[=…]`, whatever its value, then appends: `--args=console=tty0`
/// alone would also drop console=ttyS0. So a key whose tokens only lose some is changed with
/// `--remove-args` and those exact tokens; any other change, and the undo of a key that had
/// tokens, gives the key's whole list in order (`--args=console=tty0 console=ttyS0,115200`), so
/// the repeated ones come back with the last still last.
fn grubby_steps(cur: &str, new: &str) -> Vec<Step> {
    let key_of = |t: &str| t.split('=').next().unwrap_or(t).to_string();
    let of = |line: &str, k: &str| -> Vec<String> { line.split_whitespace().filter(|t| key_of(t) == k).map(str::to_string).collect() };
    let mut keys: Vec<String> = Vec::new();
    for k in cur.split_whitespace().chain(new.split_whitespace()).map(key_of) {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    let mut steps = Vec::new();
    for k in keys {
        let (was, now) = (of(cur, &k), of(new, &k));
        if was == now {
            continue;
        }
        // the tokens of `was` that aren't in `now`, if `now` is just `was` with those taken out
        let mut rest = now.iter().peekable();
        let mut gone = Vec::new();
        for t in &was {
            if rest.peek() == Some(&t) {
                rest.next();
            } else {
                gone.push(t.as_str());
            }
        }
        let fwd = if rest.peek().is_none() && !gone.is_empty() { format!("--remove-args={}", gone.join(" ")) } else { format!("--args={}", now.join(" ")) };
        let undo = if was.is_empty() { format!("--remove-args={}", now.join(" ")) } else { format!("--args={}", was.join(" ")) };
        steps.push(Step::run_undo(&["grubby", "--update-kernel=ALL", &fwd], &["grubby", "--update-kernel=ALL", &undo]));
    }
    steps
}

/// The files `grubby --update-kernel=ALL --args/--remove-args` rewrites (grubby-bls,
/// update_bls_fragment): each boot entry's options line, GRUB_CMDLINE_LINUX in /etc/default/grub,
/// the kernelopts variable in grubenv where entries use it (RHEL 8), and /etc/kernel/cmdline, the
/// line newly installed kernels get (created when missing). grubby appends what it adds, so its
/// own undo would put a removed parameter back at the end of the line, and order can matter (the
/// last console= is /dev/console): these are saved first, and a rollback puts back each one that
/// is still as the change left it.
fn grubby_files(root: &Root) -> Vec<String> {
    let dir = "/boot/loader/entries";
    let mut v: Vec<String> = root.list(dir).into_iter().filter(|f| f.ends_with(".conf")).map(|f| format!("{dir}/{f}")).collect();
    v.sort();
    v.push("/etc/default/grub".into());
    if root.read_string("/boot/grub2/grubenv").is_some_and(|t| t.lines().any(|l| l.starts_with("kernelopts="))) {
        v.push("/boot/grub2/grubenv".into());
    }
    v.push("/etc/kernel/cmdline".into());
    v
}

/// The plan to add or remove one kernel parameter with this machine's tool: grubby on RHEL,
/// the GRUB defaults file (then the menu generator) elsewhere, /etc/kernel/cmdline with
/// proxmox-boot-tool on Proxmox's systemd-boot. Parameters that find or unlock the root file
/// system are refused.
pub fn param_plan(root: &Root, family: Family, b: &Boot, param: &str, add: bool) -> Result<Plan, String> {
    params_plan(root, family, b, &[param], add)
}

/// The same for several parameters at once, as one change (one boot loader update, one
/// rollback). Each is checked as `param_plan` checks one.
pub fn params_plan(root: &Root, family: Family, b: &Boot, params: &[&str], add: bool) -> Result<Plan, String> {
    if params.is_empty() {
        return Err("no kernel parameter given".into());
    }
    for param in params {
        if !valid_param(param) {
            return Err(format!("\"{param}\" isn't a kernel parameter (letters, digits and _ . : , = / + - @ only)"));
        }
        let key = param.split('=').next().unwrap_or(param);
        if REFUSED.contains(&key) || REFUSED_PREFIX.iter().any(|p| key.starts_with(p)) {
            return Err(format!("{key} is set by the installer or boot loader to find the root file system; ctrlpanel won't change it"));
        }
    }
    if !b.params_editable {
        return Err(b.how.clone());
    }
    // each edit applied to the line the previous one left
    let fold = |start: &str| params.iter().try_fold(start.to_string(), |cur, p| edit_params(&cur, p, add));
    let what = params.join(" ");
    let mut plan = Plan::new(format!("{} kernel parameter{} {what}", if add { "Add" } else { "Remove" }, if params.len() == 1 { "" } else { "s" }), "startup");
    match b.loader {
        LoaderKind::Grub if b.grubby => {
            let cur = b.cmdline.clone().unwrap_or_default();
            let new = fold(&cur)?;
            // edit_params works out the new line; grubby gets it key by key
            plan.steps.extend(grubby_files(root).into_iter().map(|path| Step::SnapshotExact { path }));
            plan.steps.extend(grubby_steps(&cur, &new));
            plan.notes.push("grubby changes every boot entry; RHEL 9.1 and later carry the parameters over to newly installed kernels".into());
        }
        LoaderKind::Grub => {
            // New parameters go to GRUB_CMDLINE_LINUX_DEFAULT (what Debian, Ubuntu and Proxmox
            // document); a parameter to remove is looked for there first, then in GRUB_CMDLINE_LINUX.
            let (lfile, lcur) = grub_source(root, family, "GRUB_CMDLINE_LINUX");
            let linux = lcur.as_ref().map(|(v, _)| v.clone()).unwrap_or_default();
            let mut var = "GRUB_CMDLINE_LINUX_DEFAULT";
            let (mut file, mut cur) = grub_source(root, family, var);
            let mut edited = fold(cur.as_ref().map(|(v, _)| v.as_str()).unwrap_or(""));
            if !add && edited.is_err() && fold(&linux).is_ok() {
                var = "GRUB_CMDLINE_LINUX";
                (file, cur) = (lfile, lcur);
                edited = fold(&linux);
            }
            // a value built with $VAR or backquotes can't be rewritten safely
            if cur.as_ref().is_some_and(|(_, e)| *e) {
                return Err(format!("{var} in {file} uses shell expansion; edit it by hand"));
            }
            let new = edited?;
            let text = root.read_string(&file).unwrap_or_default();
            let mode = root.stat(&file).map_or(0o644, |m| m.mode);
            plan.steps.push(Step::Write { path: file.clone(), content: set_shell_var(&text, var, &new, true), mode });
            // grub-mkconfig sources the file with sh: check its syntax before the menu is regenerated
            plan.steps.push(Step::Check { argv: vec!["sh".into(), "-n".into(), file] });
            plan.after.push(b.regen.clone().ok_or("the GRUB menu generator isn't installed")?);
            for param in params {
                let key = param.split('=').next().unwrap_or(param);
                if add && linux.split_whitespace().any(|t| t.split('=').next() == Some(key)) {
                    plan.notes.push(format!("GRUB_CMDLINE_LINUX also sets {key}; the kernel sees both, and for most parameters the last one (this one) wins"));
                }
            }
        }
        LoaderKind::SystemdBoot => {
            let cur = root.read_string("/etc/kernel/cmdline").unwrap_or_default();
            let new = fold(cur.trim())?;
            let mode = root.stat("/etc/kernel/cmdline").map_or(0o644, |m| m.mode);
            // one line; proxmox-boot-tool refresh copies it into the boot entries on its ESPs
            plan.steps.push(Step::Write { path: "/etc/kernel/cmdline".into(), content: format!("{new}\n"), mode });
            plan.after.push(vec!["proxmox-boot-tool".into(), "refresh".into()]);
        }
        _ => return Err(b.how.clone()),
    }
    for param in params {
        if add && let Some(w) = param_warning(param) {
            plan.notes.push(w.into());
        }
    }
    plan.notes.push("takes effect at the next boot. If the machine doesn't come up, choose another entry or edit the line in the boot menu (press e), then roll this change back".into());
    Ok(plan)
}

/// The plan to set GRUB's menu timeout (0 to 600 seconds) in the file that sets it last, then
/// regenerate the menu.
pub fn timeout_plan(root: &Root, family: Family, b: &Boot, secs: &str) -> Result<Plan, String> {
    let n: u32 = secs.trim().parse().map_err(|_| format!("\"{secs}\" isn't a number of seconds"))?;
    if n > 600 {
        return Err("use at most 600 seconds".into());
    }
    if b.loader != LoaderKind::Grub {
        return Err("ctrlpanel changes the boot menu timeout for GRUB only".into());
    }
    let regen = b.regen.clone().ok_or_else(|| b.how.clone())?;
    let (file, cur) = grub_source(root, family, "GRUB_TIMEOUT");
    if cur.as_ref().is_some_and(|(v, _)| v.trim() == n.to_string()) {
        return Err(format!("the timeout is already {n}s"));
    }
    let text = root.read_string(&file).unwrap_or_default();
    let mode = root.stat(&file).map_or(0o644, |m| m.mode);
    let mut plan = Plan::new(format!("Boot menu timeout {n}s"), "startup")
        .step(Step::Write { path: file.clone(), content: set_shell_var(&text, "GRUB_TIMEOUT", &n.to_string(), false), mode })
        .step(Step::Check { argv: vec!["sh".into(), "-n".into(), file] });
    plan.after.push(regen);
    // with GRUB_TIMEOUT_STYLE=hidden the timeout passes without showing the menu
    if grub_source(root, family, "GRUB_TIMEOUT_STYLE").1.is_some_and(|(v, _)| v == "hidden") {
        plan.notes.push("GRUB_TIMEOUT_STYLE=hidden keeps the menu hidden during the timeout; press Esc or hold Shift while booting to see it".into());
    }
    Ok(plan)
}

// ------------------------------------------------------------------------------- default entry

/// One boot menu entry.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BootEntry {
    /// What the tool takes: a GRUB id path, a kernel path (grubby), a kernel version
    /// (proxmox-boot-tool) or a loader entry id (bootctl).
    pub id: String,
    /// What the menu shows.
    pub title: String,
    /// The entry that boots when nobody picks one.
    pub default: bool,
}

/// How this machine stores its default boot entry, which decides how it is changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryMode {
    /// GRUB_DEFAULT=saved: saved_entry in grubenv, written with grub-editenv.
    GrubSaved,
    /// GRUB_DEFAULT in /etc/default/grub, then the menu is regenerated.
    GrubDefault,
    /// RHEL: `grubby --set-default` with a kernel path.
    Grubby,
    /// Proxmox VE: `proxmox-boot-tool kernel pin` with a kernel version.
    ProxmoxPin,
    /// `bootctl set-default` with a loader entry id.
    SystemdBoot,
    /// No supported way here (`how` says why).
    None,
}

/// The boot entries, which one is the default, and how a change is made.
#[derive(Clone, Debug, Serialize)]
pub struct Entries {
    /// How the default is stored and changed.
    pub mode: EntryMode,
    /// The entries, in menu order.
    pub entries: Vec<BootEntry>,
    /// The current setting as the tool stores it (for the undo), "" when unset.
    pub current: String,
    /// How the default is changed, or why it can't be.
    pub how: String,
}

/// Remove `${…}` and quoted strings, so braces in variables don't upset the nesting count.
/// Returns the line's net change in brace depth.
fn grub_braces(line: &str) -> i32 {
    let mut depth = 0;
    let mut chars = line.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'') | (None, '"') => quote = Some(c),
            (None, '$') if chars.peek() == Some(&'{') => {
                for d in chars.by_ref() {
                    if d == '}' {
                        break;
                    }
                }
            }
            (None, '{') => depth += 1,
            (None, '}') => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// The first single- or double-quoted string at the start of `s`, without its quotes.
fn first_quoted(s: &str) -> Option<String> {
    let s = s.trim_start();
    let q = s.chars().next().filter(|c| *c == '\'' || *c == '"')?;
    let rest = &s[1..];
    Some(rest[..rest.find(q)?].to_string())
}

/// Menu entries of a generated grub.cfg as (id path, title path): submenus are joined with
/// '>' the way GRUB_DEFAULT and grub-set-default address them.
pub fn grub_menu(cfg: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack: Vec<(String, String, i32)> = Vec::new();
    let mut depth = 0;
    for line in cfg.lines() {
        let t = line.trim_start();
        let kind = if t.starts_with("menuentry ") { Some("menuentry") } else if t.starts_with("submenu ") { Some("submenu") } else { None };
        if let Some(k) = kind {
            let title = first_quoted(&t[k.len()..]).unwrap_or_default();
            // grub-mkconfig gives each entry an id with `$menuentry_id_option 'ID'`; without one the
            // title stands in
            let id = t.split("$menuentry_id_option").nth(1).and_then(first_quoted).unwrap_or_else(|| title.clone());
            let ids: Vec<&str> = stack.iter().map(|(i, _, _)| i.as_str()).chain([id.as_str()]).collect();
            let titles: Vec<&str> = stack.iter().map(|(_, t, _)| t.as_str()).chain([title.as_str()]).collect();
            if k == "menuentry" {
                out.push((ids.join(">"), titles.join(" > ")));
            } else {
                stack.push((id.clone(), title.clone(), depth + 1));
            }
        }
        // a submenu ends when the brace depth drops below where it opened
        depth += grub_braces(line);
        while stack.last().is_some_and(|(_, _, d)| depth < *d) {
            stack.pop();
        }
    }
    out
}

/// Which entry GRUB_DEFAULT (or saved_entry) points at: an index (numbers count top-level
/// items, submenus included), an id or a title, per path component.
pub fn grub_default_index(cfg: &str, default: &str) -> Option<usize> {
    let menu = grub_menu(cfg);
    let d = default.trim();
    if d.is_empty() {
        return (!menu.is_empty()).then_some(0);
    }
    if let Some(i) = menu.iter().position(|(id, title)| id == d || title == d) {
        return Some(i);
    }
    // numeric paths ("2" or "1>3"): count top-level items, then items inside that submenu
    if d.split('>').all(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty()) {
        // a number too big for usize can't name an entry
        let parts: Vec<usize> = d.split('>').map(|p| p.parse().ok()).collect::<Option<Vec<usize>>>()?;
        let mut tops: Vec<String> = Vec::new();
        for (id, _) in &menu {
            let top = id.split('>').next().unwrap_or("").to_string();
            if !tops.contains(&top) {
                tops.push(top);
            }
        }
        let top = tops.get(*parts.first()?)?;
        let inside: Vec<usize> = menu.iter().enumerate().filter(|(_, (id, _))| id == top || id.starts_with(&format!("{top}>"))).map(|(i, _)| i).collect();
        return inside.get(*parts.get(1).unwrap_or(&0)).copied();
    }
    // a mix of ids and titles per component
    menu.iter().position(|(id, title)| {
        let (ids, titles): (Vec<&str>, Vec<&str>) = (id.split('>').collect(), title.split(" > ").collect());
        let want: Vec<&str> = d.split('>').collect();
        // an id may itself contain '>', so the title path can be shorter than the id path
        want.len() == ids.len() && want.iter().enumerate().all(|(i, w)| Some(w) == ids.get(i) || Some(w) == titles.get(i))
    })
}

/// A variable from grubenv (`key=value` lines; the rest of the 1 KiB block is # padding);
/// None when unset or empty.
pub fn grubenv_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix(&format!("{key}=")).map(str::to_string)).filter(|v| !v.is_empty())
}

/// `grubby --info=ALL`: blocks of index=, kernel=, title= lines.
pub fn parse_grubby_info(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut kernel = String::new();
    for l in text.lines() {
        if let Some(k) = l.strip_prefix("kernel=") {
            kernel = k.trim_matches('"').to_string();
        // title= comes after kernel= within each block
        } else if let Some(t) = l.strip_prefix("title=") {
            out.push((kernel.clone(), t.trim_matches('"').to_string()));
        }
    }
    out
}

/// `proxmox-boot-tool kernel list`: the kernels it boots, and the pinned one if any.
pub fn parse_pbt_kernels(text: &str) -> (Vec<String>, Option<String>) {
    let mut kernels = Vec::new();
    let mut pinned = None;
    let mut section = "";
    for l in text.lines().map(str::trim) {
        if l.ends_with(':') {
            section = l;
            continue;
        }
        if l.is_empty() || l.eq_ignore_ascii_case("none.") {
            continue;
        }
        // headings end with a colon (see above); `None.` stands for an empty section
        if section.starts_with("Pinned kernel") {
            pinned = Some(l.to_string());
        } else if section.contains("selected kernels") && !kernels.contains(&l.to_string()) {
            kernels.push(l.to_string());
        }
    }
    (kernels, pinned)
}

/// A UTF-16 string variable of the boot loader interface (the vendor UUID LoaderInfo uses).
fn utf16_efivar(root: &Root, name: &str) -> Option<String> {
    let b = root.read(&format!("/sys/firmware/efi/efivars/{name}-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")).ok()?;
    let units: Vec<u16> = b.get(4..)?.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&c| c != 0).collect();
    let s = String::from_utf16_lossy(&units);
    (!s.is_empty()).then_some(sanitize(&s))
}

/// Where grubenv lives: /boot/grub2 on RHEL, /boot/grub elsewhere.
fn grubenv_path(family: Family) -> &'static str {
    if family == Family::Rhel { "/boot/grub2/grubenv" } else { "/boot/grub/grubenv" }
}

/// The boot entries and how the default is chosen here: Proxmox's kernel pin when
/// proxmox-boot-tool is installed, then grubby on RHEL, GRUB's menu (saved_entry or
/// GRUB_DEFAULT) elsewhere, and bootctl for systemd-boot.
pub fn boot_entries(root: &Root, family: Family, b: &Boot) -> Entries {
    let none = |how: &str| Entries { mode: EntryMode::None, entries: Vec::new(), current: String::new(), how: how.into() };
    let pbt = root.exists("/usr/sbin/proxmox-boot-tool") || (root.is_real() && which("proxmox-boot-tool"));
    if pbt && root.is_real() {
        let (kernels, pinned) = parse_pbt_kernels(&run(&["proxmox-boot-tool", "kernel", "list"]).out);
        let newest = kernels.last().cloned();
        let entries = kernels.iter().map(|k| BootEntry { id: k.clone(), title: format!("Proxmox kernel {k}"), default: pinned.as_ref().or(newest.as_ref()) == Some(k) }).collect();
        return Entries { mode: EntryMode::ProxmoxPin, entries, current: pinned.unwrap_or_default(), how: "proxmox-boot-tool kernel pin (works with GRUB and systemd-boot on Proxmox VE)".into() };
    }
    match b.loader {
        LoaderKind::Grub if family == Family::Rhel => {
            if !root.is_real() || !which("grubby") {
                return none("grubby isn't installed");
            }
            let current = run(&["grubby", "--default-kernel"]).out.trim().to_string();
            let entries = parse_grubby_info(&run(&["grubby", "--info=ALL"]).out).into_iter().map(|(k, t)| BootEntry { default: k == current, id: k, title: sanitize(&t) }).collect();
            Entries { mode: EntryMode::Grubby, entries, current, how: "grubby --set-default".into() }
        }
        LoaderKind::Grub => {
            let Some(cfg_path) = grub_cfg(root, family) else { return none("no generated grub.cfg") };
            let cfg = root.read_string(&cfg_path).unwrap_or_default();
            let (_, def) = grub_source(root, family, "GRUB_DEFAULT");
            let def = def.map(|(v, _)| v).unwrap_or_else(|| "0".into());
            let saved = def == "saved";
            // GRUB_DEFAULT=saved: the default is grubenv's saved_entry; otherwise GRUB_DEFAULT itself (0
            // when unset)
            let current = if saved { root.read_string(grubenv_path(family)).and_then(|t| grubenv_value(&t, "saved_entry")).unwrap_or_default() } else { def };
            let idx = grub_default_index(&cfg, &current);
            let entries = grub_menu(&cfg).into_iter().enumerate().map(|(i, (id, title))| BootEntry { id, title: sanitize(&title), default: Some(i) == idx }).collect();
            let how = if saved { "saved_entry in grubenv (GRUB_DEFAULT=saved), with grub-editenv".into() } else { format!("GRUB_DEFAULT, then {}", b.regen.as_ref().map(|r| r.join(" ")).unwrap_or_else(|| "the menu generator (not installed)".into())) };
            Entries { mode: if saved { EntryMode::GrubSaved } else { EntryMode::GrubDefault }, entries, current, how }
        }
        LoaderKind::SystemdBoot => {
            if !root.is_real() {
                return none("bootctl needs the running system");
            }
            // the default `bootctl set-default` stores, an EFI variable (empty when unset); bootctl list
            // --json gives the entries
            let current = utf16_efivar(root, "LoaderEntryDefault").unwrap_or_default();
            let o = run(&["bootctl", "list", "--json=short", "--no-pager"]);
            let entries = serde_json::from_str::<Vec<serde_json::Value>>(&o.out)
                .unwrap_or_default()
                .iter()
                .filter_map(|e| {
                    let id = e.get("id")?.as_str()?.to_string();
                    let title = e.get("showTitle").or_else(|| e.get("title")).and_then(|t| t.as_str()).unwrap_or(&id).to_string();
                    Some(BootEntry { default: e.get("isDefault").and_then(|d| d.as_bool()).unwrap_or(false), id, title: sanitize(&title) })
                })
                .collect();
            Entries { mode: EntryMode::SystemdBoot, entries, current, how: "bootctl set-default".into() }
        }
        _ => none(&b.how),
    }
}

/// The plan to make an entry (by its number in the list, or by its id) the default with this
/// machine's tool; the undo restores the current default.
pub fn default_entry_plan(root: &Root, family: Family, e: &Entries, b: &Boot, pick: &str) -> Result<Plan, String> {
    let pick = pick.trim();
    let entry = match pick.parse::<usize>() {
        Ok(n) if n >= 1 && n <= e.entries.len() => &e.entries[n - 1],
        _ => e.entries.iter().find(|x| x.id == pick).ok_or_else(|| format!("no boot entry {pick}; use its number from the list"))?,
    };
    if entry.default {
        return Err(format!("{} already boots by default", entry.title));
    }
    // ids end up in a file sh reads (GRUB_DEFAULT) or in a grubenv line: nothing that could
    // break out of the quotes or the line
    if entry.id.contains(['\n', '"', '`', '$']) {
        return Err("unexpected characters in the entry id".into());
    }
    let mut plan = Plan::new(format!("Boot by default: {}", entry.title), "startup");
    match e.mode {
        EntryMode::GrubSaved => {
            // grub-editenv rather than grub-set-default: the script ends with `exit 0` whatever
            // grub-editenv returned, and it also clears a pending grub-reboot (next_entry).
            // RHEL names it grub2-editenv
            let tool = if which("grub2-editenv") && !which("grub-editenv") { "grub2-editenv" } else { "grub-editenv" };
            let env = grubenv_path(family).to_string();
            let undo = if e.current.is_empty() { vec![tool.to_string(), env.clone(), "unset".into(), "saved_entry".into()] } else { vec![tool.to_string(), env.clone(), "set".into(), format!("saved_entry={}", e.current)] };
            plan.steps.push(Step::Run { argv: vec![tool.into(), env, "set".into(), format!("saved_entry={}", entry.id)], undo: Some(undo) });
            plan.notes.push("GRUB entry ids name a kernel version: when that kernel is removed, GRUB falls back to the first entry".into());
            if grub_source(root, family, "GRUB_SAVEDEFAULT").1.is_some_and(|(v, _)| v == "true") {
                plan.notes.push("GRUB_SAVEDEFAULT=true: whatever you pick at the boot menu becomes the new default".into());
            }
        }
        EntryMode::GrubDefault => {
            let (file, _) = grub_source(root, family, "GRUB_DEFAULT");
            let text = root.read_string(&file).unwrap_or_default();
            let mode = root.stat(&file).map_or(0o644, |m| m.mode);
            plan.steps.push(Step::Write { path: file.clone(), content: set_shell_var(&text, "GRUB_DEFAULT", &entry.id, true), mode });
            plan.steps.push(Step::Check { argv: vec!["sh".into(), "-n".into(), file] });
            plan.after.push(b.regen.clone().ok_or("the GRUB menu generator isn't installed")?);
            plan.notes.push("GRUB entry ids name a kernel version: when that kernel is removed, GRUB falls back to the first entry".into());
        }
        EntryMode::Grubby => {
            if e.current.is_empty() {
                return Err("grubby didn't report the current default kernel, so the change couldn't be undone".into());
            }
            plan.steps.push(Step::Run { argv: vec!["grubby".into(), format!("--set-default={}", entry.id)], undo: Some(vec!["grubby".into(), format!("--set-default={}", e.current)]) });
            // grubby exits 0 even when grub2-editenv couldn't write grubenv ("failed to get canonical
            // path", Fedora 44 on overlayfs): read the default back
            plan.steps.push(Step::Verify { argv: vec!["grubby".into(), "--default-kernel".into()], expect: entry.id.clone() });
        }
        EntryMode::ProxmoxPin => {
            let undo = if e.current.is_empty() { vec!["proxmox-boot-tool".to_string(), "kernel".into(), "unpin".into()] } else { vec!["proxmox-boot-tool".to_string(), "kernel".into(), "pin".into(), e.current.clone()] };
            plan.steps.push(Step::Run { argv: vec!["proxmox-boot-tool".into(), "kernel".into(), "pin".into(), entry.id.clone()], undo: Some(undo) });
            // the ESPs proxmox-boot-tool manages are listed in this file; refresh writes the pin there
            if root.exists("/etc/kernel/proxmox-boot-uuids") {
                plan.after.push(vec!["proxmox-boot-tool".into(), "refresh".into()]);
            }
            plan.notes.push("Proxmox recommends removing a pin as soon as possible, so the host gets new kernels with their security fixes".into());
        }
        EntryMode::SystemdBoot => {
            plan.steps.push(Step::Run { argv: vec!["bootctl".into(), "set-default".into(), entry.id.clone()], undo: Some(vec!["bootctl".into(), "set-default".into(), e.current.clone()]) });
        }
        EntryMode::None => return Err(e.how.clone()),
    }
    plan.notes.push("takes effect at the next boot".into());
    Ok(plan)
}

/// Everything the boot report shows.
#[derive(Clone, Debug, Serialize)]
pub struct BootReport {
    /// The boot loader and its settings.
    pub boot: Boot,
    /// Label and value lines: boot time, target, loader, timeout, command lines, how changes are
    /// made.
    pub facts: Vec<(String, String)>,
    /// The 15 slowest units of this boot.
    pub blame: Vec<(String, f64)>,
    /// The critical chain, at most 30 lines.
    pub chain: Vec<String>,
    /// The boot entries.
    pub entries: Entries,
}

/// Gather the boot report: loader and settings, `systemd-analyze time`, blame and critical
/// chain, and the boot entries.
pub fn boot_report(root: &Root, family: Family) -> BootReport {
    let b = boot_info(root, family);
    let time = run(&["systemd-analyze", "time"]);
    let mut facts = vec![("Boot time".to_string(), sanitize(time.out.lines().next().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("not available (boot still in progress, or no systemd)")))];
    let target = default_target_label();
    let what = match target.as_str() {
        "graphical.target" => " (desktop)",
        "multi-user.target" => " (console, no desktop)",
        _ => "",
    };
    facts.push(("Boots into".into(), format!("{target}{what}")));
    let mut loader = b.loader.label().to_string();
    // a container has none: its host's kernel was started long before it
    if b.loader == LoaderKind::Unknown && root.is_real() && crate::util::container_kind().is_some() {
        loader = "none here: a container starts on its host's kernel".into();
    }
    if !b.loader_info.is_empty() {
        loader.push_str(&format!(" ({})", b.loader_info));
    }
    facts.push(("Boot loader".into(), loader));
    if let Some(t) = &b.timeout {
        facts.push(("Menu timeout".into(), format!("{t}s  ({})", b.timeout_file.clone().unwrap_or_default())));
    }
    // in a container /proc/cmdline is the host's
    facts.push((if b.container { "Host cmdline".into() } else { "Running cmdline".into() }, b.running_cmdline.clone()));
    if let Some(c) = &b.cmdline {
        facts.push(("Configured".into(), format!("{c}  ({})", b.cmdline_file.clone().unwrap_or_default())));
    }
    facts.push(("Changes".into(), b.how.clone()));
    let blame = parse_blame(&run(&["systemd-analyze", "blame", "--no-pager"]).out).into_iter().take(15).collect();
    let chain = parse_chain(&run(&["systemd-analyze", "critical-chain", "--no-pager"]).out).into_iter().take(30).collect();
    let entries = boot_entries(root, family, &b);
    BootReport { boot: b, facts, blame, chain, entries }
}

/// Boot loader detection, GRUB files and menus, and plans, against temporary roots.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::startup::testutil::*;

    /// A grub.cfg the way Ubuntu's grub-mkconfig writes it: an entry, a submenu with two kernels,
    /// and the firmware entry.
    const UBUNTU_CFG: &str = r#"
set default="0"
if [ "${initrdfail}" = 2 ]; then
   set initrdfail=
fi
menuentry 'Ubuntu' --class ubuntu $menuentry_id_option 'gnulinux-simple-1234' {
	recordfail
	linux	/boot/vmlinuz-6.8.0-49-generic root=UUID=1234 ro ${vt_handoff}
}
submenu 'Advanced options for Ubuntu' $menuentry_id_option 'gnulinux-advanced-1234' {
	menuentry 'Ubuntu, with Linux 6.8.0-49-generic' --class ubuntu $menuentry_id_option 'gnulinux-6.8.0-49-generic-advanced-1234' {
		linux	/boot/vmlinuz-6.8.0-49-generic root=UUID=1234 ro ${vt_handoff}
	}
	menuentry 'Ubuntu, with Linux 6.8.0-45-generic' --class ubuntu $menuentry_id_option 'gnulinux-6.8.0-45-generic-advanced-1234' {
		linux	/boot/vmlinuz-6.8.0-45-generic root=UUID=1234 ro
	}
}
menuentry 'UEFI Firmware Settings' $menuentry_id_option 'uefi-firmware' {
	fwsetup
}
"#;

    /// GRUB's menu with a submenu, the default found by index, id path and title path, and
    /// changing it with grub-editenv (GRUB_DEFAULT=saved) or in /etc/default/grub.
    #[test]
    fn grub_menu_and_default_entry() {
        let m = grub_menu(UBUNTU_CFG);
        assert_eq!(m.len(), 4);
        assert_eq!(m[2], ("gnulinux-advanced-1234>gnulinux-6.8.0-45-generic-advanced-1234".to_string(), "Advanced options for Ubuntu > Ubuntu, with Linux 6.8.0-45-generic".to_string()));
        assert_eq!(m[3].0, "uefi-firmware", "the submenu closed before the last entry");
        assert_eq!(grub_default_index(UBUNTU_CFG, "0"), Some(0));
        assert_eq!(grub_default_index(UBUNTU_CFG, "1>1"), Some(2));
        assert_eq!(grub_default_index(UBUNTU_CFG, "2"), Some(3));
        assert_eq!(grub_default_index(UBUNTU_CFG, "gnulinux-advanced-1234>gnulinux-6.8.0-45-generic-advanced-1234"), Some(2));
        assert_eq!(grub_default_index(UBUNTU_CFG, "Advanced options for Ubuntu>Ubuntu, with Linux 6.8.0-45-generic"), Some(2));
        let root = tree("entries", &[("/etc/default/grub", "GRUB_DEFAULT=saved\nGRUB_TIMEOUT=5\n"), ("/boot/grub/grub.cfg", UBUNTU_CFG), ("/boot/grub/grubenv", "# GRUB Environment Block\nsaved_entry=gnulinux-advanced-1234>gnulinux-6.8.0-49-generic-advanced-1234\n#####")]);
        let b = boot_info(&root, Family::Debian);
        let e = boot_entries(&root, Family::Debian, &b);
        assert_eq!(e.mode, EntryMode::GrubSaved);
        assert!(e.entries[1].default && !e.entries[0].default);
        let p = default_entry_plan(&root, Family::Debian, &e, &b, "3").unwrap();
        let env = || "/boot/grub/grubenv".to_string();
        assert_eq!(p.steps, vec![Step::Run { argv: vec!["grub-editenv".into(), env(), "set".into(), "saved_entry=gnulinux-advanced-1234>gnulinux-6.8.0-45-generic-advanced-1234".into()], undo: Some(vec!["grub-editenv".into(), env(), "set".into(), "saved_entry=gnulinux-advanced-1234>gnulinux-6.8.0-49-generic-advanced-1234".into()]) }]);
        assert!(default_entry_plan(&root, Family::Debian, &e, &b, "2").unwrap_err().contains("already"));
        // GRUB_DEFAULT=0: the file is edited and the menu regenerated
        root.write_atomic("/etc/default/grub", b"GRUB_DEFAULT=0\nGRUB_TIMEOUT=5\n", 0o644, None).unwrap();
        let mut b = boot_info(&root, Family::Debian);
        b.regen = Some(vec!["update-grub".into()]);
        let e = boot_entries(&root, Family::Debian, &b);
        assert_eq!((e.mode, e.entries[0].default), (EntryMode::GrubDefault, true));
        let p = default_entry_plan(&root, Family::Debian, &e, &b, "gnulinux-advanced-1234>gnulinux-6.8.0-45-generic-advanced-1234").unwrap();
        assert!(matches!(&p.steps[0], Step::Write { content, .. } if content.starts_with("GRUB_DEFAULT=\"gnulinux-advanced-1234>gnulinux-6.8.0-45-generic-advanced-1234\"\n")));
        assert_eq!(p.after, vec![vec!["update-grub".to_string()]]);
        let _ = fs::remove_dir_all(&root.0);
    }

    /// grubby --info=ALL and proxmox-boot-tool kernel list output, and a pin with its undo.
    #[test]
    fn grubby_and_proxmox_listings() {
        let info = "index=0\nkernel=\"/boot/vmlinuz-5.14.0-503.el9.x86_64\"\nargs=\"ro\"\ntitle=\"AlmaLinux (5.14.0-503.el9.x86_64) 9.5\"\nindex=1\nkernel=\"/boot/vmlinuz-5.14.0-427.el9.x86_64\"\ntitle=\"AlmaLinux (5.14.0-427.el9.x86_64) 9.4\"\n";
        let e = parse_grubby_info(info);
        assert_eq!(e[1], ("/boot/vmlinuz-5.14.0-427.el9.x86_64".to_string(), "AlmaLinux (5.14.0-427.el9.x86_64) 9.4".to_string()));
        let list = "Manually selected kernels:\nNone.\n\nAutomatically selected kernels:\n6.5.13-5-pve\n6.8.12-4-pve\n\nPinned kernel:\n6.5.13-5-pve\n";
        assert_eq!(parse_pbt_kernels(list), (vec!["6.5.13-5-pve".to_string(), "6.8.12-4-pve".to_string()], Some("6.5.13-5-pve".to_string())));
        let e = Entries { mode: EntryMode::ProxmoxPin, entries: vec![BootEntry { id: "6.5.13-5-pve".into(), title: "a".into(), default: true }, BootEntry { id: "6.8.12-4-pve".into(), title: "b".into(), default: false }], current: "6.5.13-5-pve".into(), how: String::new() };
        let root = tree("pbt", &[]);
        let b = boot_info(&root, Family::Debian);
        let p = default_entry_plan(&root, Family::Debian, &e, &b, "2").unwrap();
        assert_eq!(argvs(&p), vec!["proxmox-boot-tool kernel pin 6.8.12-4-pve"]);
        assert!(matches!(&p.steps[0], Step::Run { undo: Some(u), .. } if u.join(" ") == "proxmox-boot-tool kernel pin 6.5.13-5-pve"));
        // grubby: set, then read back (grubby exits 0 when grub2-editenv couldn't write grubenv)
        let g = Entries { mode: EntryMode::Grubby, entries: vec![BootEntry { id: "/vmlinuz-6.19.10-300.fc44.x86_64".into(), title: "new".into(), default: true }, BootEntry { id: "/vmlinuz-6.18.4-200.fc44.x86_64".into(), title: "old".into(), default: false }], current: "/vmlinuz-6.19.10-300.fc44.x86_64".into(), how: String::new() };
        let p = default_entry_plan(&root, Family::Rhel, &g, &b, "2").unwrap();
        assert_eq!(argvs(&p), vec!["grubby --set-default=/vmlinuz-6.18.4-200.fc44.x86_64", "grubby --default-kernel reports \"/vmlinuz-6.18.4-200.fc44.x86_64\""]);
        assert_eq!(p.steps[1], Step::Verify { argv: vec!["grubby".into(), "--default-kernel".into()], expect: "/vmlinuz-6.18.4-200.fc44.x86_64".into() });
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Kernel parameter edits (a key replaced, console= repeating, exact removal), shell variables
    /// read and written, the grub.d file that wins on Debian, refused parameters, warnings and the
    /// timeout.
    #[test]
    fn kernel_params_and_grub_files() {
        assert_eq!(edit_params("quiet splash", "intel_iommu=on", true).unwrap(), "quiet splash intel_iommu=on");
        assert_eq!(edit_params("quiet iommu=soft", "iommu=pt", true).unwrap(), "quiet iommu=pt");
        assert_eq!(edit_params("quiet iommu=pt", "iommu", false).unwrap(), "quiet");
        assert_eq!(edit_params("console=tty1 console=ttyS0", "console=ttyS1,115200", true).unwrap(), "console=tty1 console=ttyS0 console=ttyS1,115200", "console= repeats");
        assert_eq!(edit_params("console=tty1 console=ttyS0", "console=tty1", false).unwrap(), "console=ttyS0");
        assert!(edit_params("quiet", "quiet", true).is_err() && edit_params("quiet", "splash", false).is_err());
        assert!(!valid_param("a b") && !valid_param("x;rm") && !valid_param("-x") && valid_param("vfio-pci.ids=10de:1b81,10de:10f0"));

        let g = "GRUB_DEFAULT=0\nGRUB_TIMEOUT=5 # seconds\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\n";
        assert_eq!(shell_var(g, "GRUB_CMDLINE_LINUX_DEFAULT"), Some(("quiet splash".into(), false)));
        assert_eq!(shell_var(g, "GRUB_TIMEOUT"), Some(("5".into(), false)), "a trailing comment isn't part of the value");
        assert_eq!(shell_var("X='a b' # c\n", "X"), Some(("a b".into(), false)));
        assert_eq!(shell_var("X=\"$X quiet\"\n", "X"), Some(("$X quiet".into(), true)));
        assert_eq!(set_shell_var(g, "GRUB_TIMEOUT", "2", false), "GRUB_DEFAULT=0\nGRUB_TIMEOUT=2 # seconds\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\n");
        assert!(set_shell_var(g, "GRUB_CMDLINE_LINUX_DEFAULT", "a \"b\" $x", true).contains("GRUB_CMDLINE_LINUX_DEFAULT=\"a \\\"b\\\" \\$x\""));
        assert!(set_shell_var("A=1\n", "GRUB_TIMEOUT", "3", false).ends_with("A=1\nGRUB_TIMEOUT=3\n"));

        let cloud = "GRUB_CMDLINE_LINUX_DEFAULT=\"console=tty1 console=ttyS0\"\nGRUB_TIMEOUT=0\n";
        let root = tree("grub", &[("/etc/default/grub", g), ("/etc/default/grub.d/50-cloudimg-settings.cfg", cloud), ("/boot/grub/grub.cfg", "")]);
        let (f, v) = grub_source(&root, Family::Debian, "GRUB_CMDLINE_LINUX_DEFAULT");
        assert_eq!((f.as_str(), v.map(|x| x.0).as_deref()), ("/etc/default/grub.d/50-cloudimg-settings.cfg", Some("console=tty1 console=ttyS0")), "grub.d is read last and wins on Debian");
        assert_eq!(grub_source(&root, Family::Arch, "GRUB_CMDLINE_LINUX_DEFAULT").0, "/etc/default/grub");
        let mut b = boot_info(&root, Family::Debian);
        assert_eq!(b.loader, LoaderKind::Grub);
        b.regen = Some(vec!["update-grub".into()]);
        b.params_editable = true;
        let p = param_plan(&root, Family::Debian, &b, "intel_iommu=on", true).unwrap();
        let Step::Write { path, content, .. } = &p.steps[0] else { panic!() };
        assert_eq!(path, "/etc/default/grub.d/50-cloudimg-settings.cfg");
        assert!(content.starts_with("GRUB_CMDLINE_LINUX_DEFAULT=\"console=tty1 console=ttyS0 intel_iommu=on\"\n"));
        assert_eq!(p.steps[1], Step::Check { argv: vec!["sh".into(), "-n".into(), "/etc/default/grub.d/50-cloudimg-settings.cfg".into()] });
        assert_eq!(p.after, vec![vec!["update-grub".to_string()]]);
        assert!(param_plan(&root, Family::Debian, &b, "root=/dev/sda1", true).unwrap_err().contains("won't change"));
        // a parameter that only GRUB_CMDLINE_LINUX has is removed from there
        root.write_atomic("/etc/default/grub", "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX=\"net.ifnames=0 biosdevname=0\"\n".as_bytes(), 0o644, None).unwrap();
        let p = param_plan(&root, Family::Debian, &b, "net.ifnames", false).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { path, content, .. } if path == "/etc/default/grub" && content.contains("GRUB_CMDLINE_LINUX=\"biosdevname=0\"")));
        assert!(param_plan(&root, Family::Debian, &b, "net.ifnames=1", true).unwrap().notes.iter().any(|n| n.contains("also sets net.ifnames")));
        root.write_atomic("/etc/default/grub", g.as_bytes(), 0o644, None).unwrap();
        assert!(param_plan(&root, Family::Debian, &b, "rd.luks.uuid=x", false).unwrap_err().contains("won't change"));
        assert!(param_plan(&root, Family::Debian, &b, "mitigations=off", true).unwrap().notes.iter().any(|n| n.contains("mitigations")));
        let t = timeout_plan(&root, Family::Debian, &b, "3").unwrap();
        assert!(matches!(&t.steps[0], Step::Write { path, content, .. } if path.ends_with("50-cloudimg-settings.cfg") && content.contains("GRUB_TIMEOUT=3")));
        assert!(timeout_plan(&root, Family::Debian, &b, "0").unwrap_err().contains("already"));
        assert!(timeout_plan(&root, Family::Debian, &b, "9999").is_err());
        let _ = fs::remove_dir_all(&root.0);
    }

    /// On RHEL, replacing a parameter removes the old token and adds the new one with grubby.
    #[test]
    fn grubby_on_rhel_replaces_exact_tokens() {
        let root = tree("grubby", &[("/etc/default/grub", "GRUB_TIMEOUT=5\n"), ("/boot/grub2/grub.cfg", "")]);
        let mut b = boot_info(&root, Family::Rhel);
        assert!(b.grubby && b.loader == LoaderKind::Grub);
        b.cmdline = Some("ro crashkernel=1G-4G:192M rhgb quiet".into());
        let p = param_plan(&root, Family::Rhel, &b, "crashkernel=2G-64G:256M", true).unwrap();
        assert_eq!(argvs(&p), vec!["save /etc/default/grub", "save /etc/kernel/cmdline", "grubby --update-kernel=ALL --args=crashkernel=2G-64G:256M"]);
        assert_eq!(p.steps[2], Step::run_undo(&["grubby", "--update-kernel=ALL", "--args=crashkernel=2G-64G:256M"], &["grubby", "--update-kernel=ALL", "--args=crashkernel=1G-4G:192M"]));
        let p = param_plan(&root, Family::Rhel, &b, "rhgb", false).unwrap();
        let snap = |p: &str| Step::SnapshotExact { path: p.into() };
        assert_eq!(p.steps, vec![snap("/etc/default/grub"), snap("/etc/kernel/cmdline"), Step::run_undo(&["grubby", "--update-kernel=ALL", "--remove-args=rhgb"], &["grubby", "--update-kernel=ALL", "--args=rhgb"])]);
        // the boot entries are saved too, and grubenv where it holds kernelopts (RHEL 8)
        let root2 = tree("grubby8", &[("/etc/default/grub", "GRUB_TIMEOUT=5\n"), ("/boot/grub2/grub.cfg", ""), ("/boot/grub2/grubenv", "# GRUB Environment Block\nkernelopts=root=/dev/sda1 ro rhgb\n"), ("/boot/loader/entries/b-5.14.conf", "options $kernelopts\n"), ("/boot/loader/entries/a-5.15.conf", "options $kernelopts\n"), ("/boot/loader/entries/README", "")]);
        let p = param_plan(&root2, Family::Rhel, &b, "rhgb", false).unwrap();
        let saved: Vec<&str> = p.steps.iter().filter_map(|s| if let Step::SnapshotExact { path } = s { Some(path.as_str()) } else { None }).collect();
        assert_eq!(saved, ["/boot/loader/entries/a-5.15.conf", "/boot/loader/entries/b-5.14.conf", "/etc/default/grub", "/boot/grub2/grubenv", "/etc/kernel/cmdline"]);
        let _ = fs::remove_dir_all(&root2.0);
        let _ = fs::remove_dir_all(&root.0);
    }

    /// grubby's `--args=k=v` drops every k first: a repeated key is handed over whole, in order,
    /// both ways, and a removal names only the exact tokens.
    #[test]
    fn grubby_keeps_repeated_keys_whole() {
        let line = |s: &[Step]| s.iter().map(|s| if let Step::Run { argv, undo } = s { format!("{} / {}", argv[2], undo.as_ref().unwrap()[2]) } else { String::new() }).collect::<Vec<_>>();
        let cur = "ro console=tty0 console=ttyS0,115200 rhgb quiet";
        assert_eq!(line(&grubby_steps(cur, "ro console=ttyS0,115200 rhgb quiet")), ["--remove-args=console=tty0 / --args=console=tty0 console=ttyS0,115200"]);
        assert_eq!(line(&grubby_steps(cur, &edit_params(cur, "console=ttyS1", true).unwrap())), ["--args=console=tty0 console=ttyS0,115200 console=ttyS1 / --args=console=tty0 console=ttyS0,115200"]);
        assert_eq!(line(&grubby_steps(cur, &edit_params(cur, "console", false).unwrap())), ["--remove-args=console=tty0 console=ttyS0,115200 / --args=console=tty0 console=ttyS0,115200"]);
        assert_eq!(line(&grubby_steps(cur, &edit_params(cur, "audit=1", true).unwrap())), ["--args=audit=1 / --remove-args=audit=1"]);
        assert_eq!(line(&grubby_steps(cur, &edit_params(cur, "nosmt", true).unwrap())), ["--args=nosmt / --remove-args=nosmt"]);
        assert!(grubby_steps(cur, cur).is_empty());
    }

    /// LoaderInfo picks systemd-boot over a leftover GRUB file, Proxmox's /etc/kernel/cmdline is
    /// editable, GRUB plus Limine without LoaderInfo isn't guessed, and an empty tree has no loader.
    #[test]
    fn boot_loader_detection() {
        // systemd-boot announces itself in LoaderInfo: 4 attribute bytes, then UTF-16LE
        let mut var = vec![6u8, 0, 0, 0];
        for u in "systemd-boot 257.9".encode_utf16().chain([0]) {
            var.extend(u.to_le_bytes());
        }
        let root = tree("sdboot", &[("/etc/kernel/cmdline", "root=ZFS=rpool/ROOT/pve-1 boot=zfs\n"), ("/etc/default/grub", "GRUB_TIMEOUT=5\n"), ("/boot/grub/grub.cfg", "")]);
        root.write_atomic(LOADER_INFO, &var, 0o644, None).unwrap();
        assert_eq!(loader_info(&root).as_deref(), Some("systemd-boot 257.9"));
        let b = boot_info(&root, Family::Debian);
        assert_eq!(b.loader, LoaderKind::SystemdBoot, "LoaderInfo wins over a leftover /etc/default/grub");
        assert!(b.params_editable && b.cmdline.as_deref() == Some("root=ZFS=rpool/ROOT/pve-1 boot=zfs"));
        let p = param_plan(&root, Family::Debian, &b, "intel_iommu=on", true).unwrap();
        assert_eq!(p.steps, vec![Step::Write { path: "/etc/kernel/cmdline".into(), content: "root=ZFS=rpool/ROOT/pve-1 boot=zfs intel_iommu=on\n".into(), mode: 0o644 }]);
        assert_eq!(p.after, vec![vec!["proxmox-boot-tool".to_string(), "refresh".to_string()]]);
        assert!(param_plan(&root, Family::Debian, &b, "boot", false).is_err(), "boot=zfs is refused");
        assert!(timeout_plan(&root, Family::Debian, &b, "3").unwrap_err().contains("GRUB only"));
        // GRUB and Limine both configured, no LoaderInfo: don't guess
        let both = tree("both", &[("/etc/default/grub", "GRUB_TIMEOUT=5\n"), ("/boot/grub/grub.cfg", ""), ("/boot/limine.conf", "timeout: 5\n")]);
        let b = boot_info(&both, Family::Arch);
        assert_eq!(b.loader, LoaderKind::Unknown);
        assert!(!b.params_editable && b.how.contains("both"));
        let none = tree("none", &[]);
        assert!(boot_info(&none, Family::Debian).how.contains("container"));
        for r in [root, both, none] {
            let _ = fs::remove_dir_all(&r.0);
        }
    }
}

