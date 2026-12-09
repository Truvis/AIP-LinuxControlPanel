// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Kernel internals: version, command line, taint flags, security modules, lockdown,
//! Secure Boot, CPU vulnerability mitigations, modules, the sysctl tree and cgroup v2.

use std::fs;
use std::path::Path;

use crate::util::{read, read_trim, sanitize};

/// The facts at the top of the Kernel view, as (label, value); an empty value shows as "-".
pub fn summary() -> Vec<(String, String)> {
    let mut v = Vec::new();
    let mut push = |k: &str, val: String| v.push((k.to_string(), if val.is_empty() { "-".into() } else { val }));
    push("Kernel", read_trim("/proc/sys/kernel/osrelease"));
    push("Build", sanitize(&read_trim("/proc/sys/kernel/version")));
    push("Architecture", std::env::consts::ARCH.to_string());
    push("Command line", sanitize(&read_trim("/proc/cmdline")));
    let cpu = read("/proc/cpuinfo").lines().find_map(|l| l.strip_prefix("model name")).map(|s| sanitize(s.trim_start_matches([' ', '\t', ':']))).unwrap_or_default();
    push("CPU", cpu);
    push("Virtualization", match crate::util::virt().as_str() { "" => "unknown (systemd-detect-virt isn't available)".into(), v => v.to_string() });
    push("Taint", taint());
    // The active LSMs, in order (comma-separated in the file).
    push("Security modules", sanitize(&read_trim("/sys/kernel/security/lsm")).replace(',', ", "));
    // "[none] integrity confidentiality": the active mode is in brackets.
    push("Lockdown", sanitize(&read_trim("/sys/kernel/security/lockdown")));
    push("Secure Boot", secure_boot());
    push("Entropy", format!("{} bits", read_trim("/proc/sys/kernel/random/entropy_avail")));
    push("Module loading", match read_trim("/proc/sys/kernel/modules_disabled").as_str() {
        "1" => "disabled until reboot".into(),
        "0" => "allowed".into(),
        _ => String::new(),
    });
    v
}

/// kernel.tainted decoded: the value and a name for each bit that is set. The flags are bits 0
/// to 18 as admin-guide/tainted-kernels.rst lists them; a bit beyond those isn't named.
pub fn taint() -> String {
    const FLAGS: [(char, &str); 19] = [
        ('P', "proprietary module"), ('F', "forced module load"), ('S', "out-of-spec system"), ('R', "forced module unload"),
        ('M', "machine check"), ('B', "bad page"), ('U', "user request"), ('D', "kernel died recently"),
        ('A', "ACPI table overridden"), ('W', "warning"), ('C', "staging driver"), ('I', "firmware workaround"),
        ('O', "out-of-tree module"), ('E', "unsigned module"), ('L', "soft lockup"), ('K', "live patched"),
        ('X', "auxiliary"), ('T', "struct randomization"), ('N', "in-kernel test"),
    ];
    let v: u64 = read_trim("/proc/sys/kernel/tainted").parse().unwrap_or(0);
    if v == 0 {
        return "not tainted".into();
    }
    let names: Vec<String> = FLAGS.iter().enumerate().filter(|(i, _)| v & (1 << i) != 0).map(|(_, (c, n))| format!("{c} {n}")).collect();
    format!("{v}: {}", names.join(", "))
}

/// Secure Boot's state from the SecureBoot EFI variable. efivarfs files start with 4 bytes of
/// attributes, so the value (1 enabled, 0 disabled) is the last byte.
pub fn secure_boot() -> String {
    if !Path::new("/sys/firmware/efi").exists() {
        return "legacy BIOS boot (no Secure Boot)".into();
    }
    let var = fs::read_dir("/sys/firmware/efi/efivars")
        .ok()
        .and_then(|rd| rd.flatten().find(|e| e.file_name().to_string_lossy().starts_with("SecureBoot-")))
        .and_then(|e| fs::read(e.path()).ok());
    match var.and_then(|b| b.last().copied()) {
        Some(1) => "enabled".into(),
        Some(_) => "disabled".into(),
        None => "UEFI, state unknown".into(),
    }
}

/// The kernel's verdict on each CPU vulnerability ("Not affected", "Mitigation: ...",
/// "Vulnerable"), one file each in /sys/devices/system/cpu/vulnerabilities.
pub fn vulnerabilities() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = fs::read_dir("/sys/devices/system/cpu/vulnerabilities")
        .map(|rd| rd.flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), sanitize(&read_trim(&e.path().to_string_lossy())))).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// One loaded module.
#[derive(Clone, Debug, Default)]
pub struct Module {
    /// The module name.
    pub name: String,
    /// Its size in memory, in bytes.
    pub size: u64,
    /// How many references hold it loaded.
    pub used: u32,
    /// The modules that use it.
    pub by: String,
    /// Its taint letters (O out-of-tree, E unsigned, P proprietary...), from /sys/module.
    pub taint: String,
}

/// The loaded modules from /proc/modules: name, size, use count, users ("-" for none,
/// otherwise a list ending in a comma), state, address.
pub fn modules() -> Vec<Module> {
    let mut v: Vec<Module> = read("/proc/modules")
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 4).then(|| Module {
                name: sanitize(f[0]),
                size: f[1].parse().unwrap_or(0),
                used: f[2].parse().unwrap_or(0),
                by: if f[3] == "-" { String::new() } else { sanitize(&f[3].trim_end_matches(',').replace(',', ", ")) },
                taint: sanitize(&read_trim(&format!("/sys/module/{}/taint", f[0]))),
            })
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// Every readable parameter under /proc/sys as (key, value).
pub fn sysctls() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![Path::new("/proc/sys").to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(p);
            } else if let Ok(val) = fs::read_to_string(&p) {
                // The path with dots for slashes. A dot inside a name (a VLAN interface, eth0.100) can't be
                // told from the separators then; sysctl(8) prints such keys with a slash instead.
                let key = p.strip_prefix("/proc/sys").unwrap_or(&p).to_string_lossy().replace('/', ".");
                let mut val = sanitize(val.trim().replace('\n', " ").as_str());
                if val.len() > 120 {
                    val = crate::util::ellipsize(&val, 120);
                }
                out.push((key, val));
            }
        }
    }
    out.sort();
    out
}

/// One control group.
#[derive(Clone, Debug, Default)]
pub struct Cgroup {
    /// How deep it is under /sys/fs/cgroup.
    pub depth: usize,
    /// Its directory name.
    pub path: String,
    /// memory.current: bytes in use.
    pub memory: u64,
    /// pids.current: tasks in it.
    pub pids: u64,
    /// usage_usec from cpu.stat: CPU time used, in microseconds.
    pub cpu_usec: u64,
}

/// The cgroup v2 tree under /sys/fs/cgroup, `max_depth` levels deep, with each group's
/// memory, task count and CPU time. Only a v2 root has cgroup.controllers, so a v1 or hybrid
/// layout is reported rather than read.
pub fn cgroups(max_depth: usize) -> Result<Vec<Cgroup>, String> {
    let root = Path::new("/sys/fs/cgroup");
    if !root.join("cgroup.controllers").exists() {
        return Err("cgroup v2 is not mounted at /sys/fs/cgroup (legacy cgroup v1 hierarchy)".into());
    }
    let mut out = Vec::new();
    fn walk(dir: &Path, depth: usize, max: usize, out: &mut Vec<Cgroup>) {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return,
        };
        let mut children: Vec<_> = rd.flatten().filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false)).map(|e| e.path()).collect();
        children.sort();
        for c in children {
            let read_num = |f: &str| read_trim(&c.join(f).to_string_lossy()).parse::<u64>().unwrap_or(0);
            let cpu = read(&c.join("cpu.stat").to_string_lossy()).lines().find_map(|l| l.strip_prefix("usage_usec ")?.trim().parse().ok()).unwrap_or(0);
            out.push(Cgroup {
                depth,
                path: sanitize(&c.file_name().unwrap_or_default().to_string_lossy()),
                memory: read_num("memory.current"),
                pids: read_num("pids.current"),
                cpu_usec: cpu,
            });
            if depth + 1 < max {
                walk(&c, depth + 1, max, out);
            }
        }
    }
    walk(root, 0, max_depth, &mut out);
    Ok(out)
}
