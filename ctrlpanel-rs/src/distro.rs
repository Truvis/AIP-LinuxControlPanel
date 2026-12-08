// Copyright (c) 2026 TRUValue Information Security
// SPDX-License-Identifier: MIT

//! Distro detection from /etc/os-release, and the per-family differences the rest of the
//! program needs (package manager, service names, firewall tool, MAC system).
//!
//! The family, not the exact distribution, decides how things are done: Ubuntu, Mint and
//! Proxmox VE all behave like Debian (apt, dpkg, `ssh.service`, ufw), Rocky, Alma, CentOS
//! Stream, Fedora and Amazon Linux like RHEL (dnf, rpm, `sshd.service`, firewalld). Anything
//! that isn't recognised is `Other`: the panel still shows everything, but offers fewer fixes.

use serde::Serialize;

use crate::util::{read, sanitize, which};

/// The distribution family, from ID and ID_LIKE in /etc/os-release (see os-release(5)).
/// Serialized in lower case ("debian", "rhel") in JSON output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    /// Debian, Ubuntu and their derivatives (Mint, Pop!_OS, Proxmox VE, Raspberry Pi OS).
    Debian,
    /// RHEL, CentOS, Rocky, AlmaLinux, Oracle Linux, Fedora, Amazon Linux.
    Rhel,
    /// Arch Linux and derivatives (CachyOS, EndeavourOS, Manjaro).
    Arch,
    /// Anything else (openSUSE, Alpine, Void, Gentoo...): read-only views work, family-specific
    /// fixes are not offered.
    Other,
}

impl Family {
    /// The name shown in the header.
    pub fn label(self) -> &'static str {
        match self {
            Family::Debian => "Debian family",
            Family::Rhel => "RHEL family",
            Family::Arch => "Arch family",
            Family::Other => "unsupported family",
        }
    }

    /// Debian/Ubuntu is exercised end to end against a real systemd in the test suite;
    /// the other families are implemented from upstream documentation.
    /// How much of this family has run against a real system, for the header.
    pub fn test_note(self) -> Option<&'static str> {
        match self {
            Family::Debian => None,
            Family::Rhel => Some("partly tested"),
            _ => Some("untested"),
        }
    }

    /// The systemd unit of the SSH server: Debian's openssh-server ships `ssh.service`, the
    /// other families ship `sshd.service`.
    pub fn ssh_unit(self) -> &'static str {
        match self {
            Family::Debian => "ssh",
            _ => "sshd",
        }
    }

    /// The package that provides the Linux audit daemon: `auditd` on Debian, `audit` on RHEL
    /// and Arch.
    pub fn audit_package(self) -> &'static str {
        match self {
            Family::Debian => "auditd",
            _ => "audit",
        }
    }

    /// The shell that refuses logins, for service accounts. Debian and RHEL keep it in /usr/sbin;
    /// Arch merged sbin into bin, so it is /usr/bin/nologin there.
    pub fn nologin(self) -> &'static str {
        match self {
            Family::Debian | Family::Rhel => "/usr/sbin/nologin",
            _ => "/usr/bin/nologin",
        }
    }
}

/// The running distribution as /etc/os-release describes it.
#[derive(Clone, Debug, Serialize)]
pub struct Distro {
    /// The ID field: a lower-case machine name ("ubuntu", "rocky", "cachyos").
    pub id: String,
    /// PRETTY_NAME for display ("Ubuntu 24.04.1 LTS"), or the ID when there is none.
    pub name: String,
    /// VERSION_ID ("24.04", "9.4"); empty on rolling releases such as Arch.
    pub version: String,
    /// Which family it behaves like.
    pub family: Family,
}

/// Read and parse the running system's /etc/os-release.
pub fn detect() -> Distro {
    parse(&read("/etc/os-release"))
}

/// Parse os-release text. The values are KEY=value lines, optionally quoted; they are
/// sanitized because PRETTY_NAME is drawn in the header and the file could have been edited
/// to contain escape sequences.
pub fn parse(text: &str) -> Distro {
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(|v| sanitize(v.trim().trim_matches('"')))
            .unwrap_or_default()
    };
    let id = get("ID");
    let like = get("ID_LIKE");
    // ID first, then each ID_LIKE word (a space-separated list of "parent" distributions, most
    // closely related first), so a derivative is recognised through any of its parents.
    let words: Vec<&str> = std::iter::once(id.as_str()).chain(like.split_whitespace()).collect();
    // Debian is tested before RHEL so an odd ID_LIKE that names both still gets one answer;
    // no real distribution does that.
    let family = if words.iter().any(|w| matches!(*w, "debian" | "ubuntu")) {
        Family::Debian
    } else if words.iter().any(|w| matches!(*w, "rhel" | "fedora" | "centos" | "amzn")) {
        Family::Rhel
    } else if words.iter().any(|w| matches!(*w, "arch" | "archlinux")) {
        Family::Arch
    } else {
        Family::Other
    };
    let name = Some(get("PRETTY_NAME")).filter(|s| !s.is_empty()).unwrap_or_else(|| id.clone());
    Distro { id, name, version: get("VERSION_ID"), family }
}

/// Which host firewall front-end is installed, in order of preference for this family.
///
/// A host can have more than one installed (ufw pulled in by a package on a RHEL box, nft
/// always present underneath both), so the family's usual front-end is preferred: ufw on
/// Debian, firewalld (`firewall-cmd`) on RHEL. `nft` comes last: plain nftables has no
/// front-end to manage rules through, so it is only reported, not changed.
pub fn firewall_tool(family: Family) -> Option<&'static str> {
    let order: &[&str] = match family {
        Family::Debian => &["ufw", "firewall-cmd", "nft"],
        Family::Rhel => &["firewall-cmd", "ufw", "nft"],
        _ => &["ufw", "firewall-cmd", "nft"],
    };
    order.iter().copied().find(|t| which(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real os-release files from each family map to it, with and without quotes, and an
    /// unknown family stays Other.
    #[test]
    fn families() {
        let f = |s: &str| parse(s).family;
        assert_eq!(f("ID=ubuntu\nID_LIKE=debian\n"), Family::Debian);
        assert_eq!(f("ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\""), Family::Debian);
        assert_eq!(f("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\""), Family::Rhel);
        assert_eq!(f("ID=fedora\n"), Family::Rhel);
        assert_eq!(f("ID=amzn\nID_LIKE=\"fedora\""), Family::Rhel);
        assert_eq!(f("ID=cachyos\nID_LIKE=arch\n"), Family::Arch);
        assert_eq!(f("ID=arch\n"), Family::Arch);
        assert_eq!(f("ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\""), Family::Other);
        assert_eq!(parse("ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12\"").name, "Debian GNU/Linux 12");
    }
}
