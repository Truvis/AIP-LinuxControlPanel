// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Recommended tools: small programs some views read from, which minimal installs and containers
//! often leave out. Each entry names what it adds, so the panel can say why, and the package
//! that provides it on each family. Installing them is a plan like any other (previewed, and
//! rolled back by removing the packages it installed).

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::sys::packages;

/// One recommended tool.
#[derive(Clone, Copy, Debug)]
pub struct Tool {
    /// What shows it is there: a program on PATH, or an absolute path.
    pub probe: &'static str,
    /// The package on the Debian family; empty when it isn't packaged there or is part of the base.
    pub debian: &'static str,
    /// The package on the RHEL family (Fedora too).
    pub rhel: &'static str,
    /// The package on Arch.
    pub arch: &'static str,
    /// What the panel shows with it, in words.
    pub adds: &'static str,
}

/// The tools, in the order they are listed.
pub const TOOLS: &[Tool] = &[
    Tool { probe: "smartctl", debian: "smartmontools", rhel: "smartmontools", arch: "smartmontools", adds: "disk health (SMART) and drive temperatures on the Dashboard" },
    // part of util-linux, which every RHEL-family and Arch system has; its own package on Debian
    Tool { probe: "sfdisk", debian: "fdisk", rhel: "", arch: "", adds: "partition tables in Storage › Disks and `ctrlpanel disk`: reading them, new tables and partitions, deleting" },
    Tool { probe: "lspci", debian: "pciutils", rhel: "pciutils", arch: "pciutils", adds: "PCI devices in Kernel > Hardware" },
    Tool { probe: "lsusb", debian: "usbutils", rhel: "usbutils", arch: "usbutils", adds: "USB devices in Kernel > Hardware" },
    Tool { probe: "ss", debian: "iproute2", rhel: "iproute", arch: "iproute2", adds: "sockets, listening ports, connections and traffic by process in Network" },
    Tool { probe: "ip", debian: "iproute2", rhel: "iproute", arch: "iproute2", adds: "addresses, routes and interface details in Network" },
    Tool { probe: "openssl", debian: "openssl", rhel: "openssl", arch: "openssl", adds: "certificate details and expiry in Security > Certificates" },
    Tool { probe: "sadf", debian: "sysstat", rhel: "sysstat", arch: "sysstat", adds: "performance history (sar) in Troubleshoot › History: what the machine was doing earlier, day by day" },
    Tool { probe: "traceroute", debian: "traceroute", rhel: "traceroute", arch: "traceroute", adds: "route tracing in Network > Tools" },
    Tool { probe: "coredumpctl", debian: "systemd-coredump", rhel: "", arch: "", adds: "crashed programs in Logs > Crashes (part of systemd on the RHEL family and Arch)" },
    Tool { probe: "auditctl", debian: "auditd", rhel: "audit", arch: "audit", adds: "the loaded audit rules in Logs and the audit checks in Security (starts auditd)" },
    Tool { probe: "/usr/lib/python3/dist-packages/dnf-plugins/versionlock.py", debian: "", rhel: "python3-dnf-plugin-versionlock", arch: "", adds: "holding packages at a version in Packages (dnf versionlock)" },
    Tool { probe: "checkupdates", debian: "", rhel: "", arch: "pacman-contrib", adds: "pending updates in Packages without touching the package database (and paccache for Clean-up)" },
    // pacman-contrib only suggests it ("fakeroot: for checkupdates"), and checkupdates stops without it
    Tool { probe: "fakeroot", debian: "", rhel: "", arch: "fakeroot", adds: "what checkupdates (pacman-contrib) needs to list pending updates" },
    Tool { probe: "arch-audit", debian: "", rhel: "", arch: "arch-audit", adds: "which pending updates fix security issues on Arch" },
];

impl Tool {
    /// The package that provides it on `family`, if one does.
    pub fn package(&self, family: Family) -> Option<&'static str> {
        let p = match family {
            Family::Debian => self.debian,
            Family::Rhel => self.rhel,
            Family::Arch => self.arch,
            Family::Other => "",
        };
        (!p.is_empty()).then_some(p)
    }

    /// Whether it is here now.
    pub fn present(&self) -> bool {
        if self.probe.starts_with('/') {
            // the dnf plugin lives under whichever python3 the system has
            if self.probe.contains("/dnf-plugins/") {
                return std::fs::read_dir("/usr/lib").into_iter().flatten().flatten().any(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    n.starts_with("python3") && e.path().join("site-packages/dnf-plugins/versionlock.py").exists()
                });
            }
            return std::path::Path::new(self.probe).exists();
        }
        crate::util::which(self.probe)
    }
}

/// The tools this family has a package for, each with whether it is here.
pub fn status(family: Family) -> Vec<(Tool, &'static str, bool)> {
    TOOLS.iter().filter_map(|t| t.package(family).map(|p| (*t, p, t.present()))).collect()
}

/// The packages of the missing tools (each once: ss and ip share iproute2).
pub fn missing(family: Family) -> Vec<&'static str> {
    let mut v: Vec<&str> = status(family).into_iter().filter(|(_, _, here)| !here).map(|(_, p, _)| p).collect();
    v.dedup();
    v.sort_unstable();
    v.dedup();
    v
}

/// The plan that installs `pkgs` with the package manager, undone by removing them.
pub fn install_plan(family: Family, pkgs: &[&str]) -> Result<Plan, String> {
    if pkgs.is_empty() {
        return Err("every recommended tool is installed".into());
    }
    let inst = packages::install_argv(family, pkgs).ok_or("no supported package manager")?;
    let rm = packages::remove_argv(family, pkgs).ok_or("no supported package manager")?;
    let mut p = Plan::new(format!("Install recommended tools: {}", pkgs.join(", ")), "packages").step(Step::Run { argv: inst, undo: Some(rm) });
    if pkgs.contains(&"auditd") || pkgs.contains(&"audit") {
        p.notes.push("auditd starts and logs to /var/log/audit; the hardening checks then judge its rules and settings".into());
    }
    p.notes.push("each one only lets the panel read more; none changes how the system runs (auditd aside)".into());
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every tool names a package somewhere and says what it adds; the families get their own
    /// names, and the plan installs and removes the same packages.
    #[test]
    fn tools_and_plan() {
        for t in TOOLS {
            assert!(!t.adds.is_empty() && !t.probe.is_empty());
            assert!(!(t.debian.is_empty() && t.rhel.is_empty() && t.arch.is_empty()), "{}", t.probe);
        }
        let ss = TOOLS.iter().find(|t| t.probe == "ss").unwrap();
        assert_eq!(ss.package(Family::Rhel), Some("iproute"));
        assert_eq!(ss.package(Family::Debian), Some("iproute2"));
        assert!(TOOLS.iter().find(|t| t.probe == "checkupdates").unwrap().package(Family::Debian).is_none());
        let p = install_plan(Family::Debian, &["smartmontools", "pciutils"]).unwrap();
        let t = format!("{p:?}");
        assert!(t.contains("smartmontools") && t.contains("pciutils") && t.contains("remove"), "{t}");
        assert!(install_plan(Family::Debian, &[]).is_err());
    }
}
