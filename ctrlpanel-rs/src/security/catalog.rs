// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The hardening checks. Benchmark references were taken from the ComplianceAsCode
//! control files (github.com/ComplianceAsCode/content, commit fa922b1, 2026-11-20):
//! controls/cis_ubuntu2404.yml, controls/stig_ubuntu2404.yml, controls/cis_debian12.yml,
//! products/rhel9/controls/cis_rhel9.yml and products/rhel9/controls/stig_rhel9.yml.
//! KSPP is the Kernel Self Protection Project's recommended settings
//! (kspp.github.io/Recommended_Settings).
//!
//! How to read an entry: `Check::new(id, title, category, severity, kind, why)`, then builder
//! calls. `.risk` says what the fix can break (shown first in the preview); `.single` keeps
//! the fix out of bulk fixes because it can lock someone out or break something; `.only`
//! limits it to some families; `.guard` makes it N/A on a machine that needs the setting;
//! `.refs` gives the benchmark references. The `why` and `risk` strings are what the person
//! reads in the panel and the CLI, so they are the explanation of each check and aren't
//! repeated as comments. The list's order is the audit's order.

use super::checks::*;
use super::pro::{guard_kube, guard_vrrp};
use super::Category as C;
use super::Kind::*;
use super::Severity::*;
use super::Want::*;
use super::{Check, Refs};
use crate::distro::Family;

/// References in the order of the tables in the docs: ComplianceAsCode rule, CIS Ubuntu 24.04,
/// DISA STIG Ubuntu 24.04, CIS Debian 12, CIS RHEL 9, DISA STIG RHEL 9. An empty string means
/// that source has no matching control.
const fn r(cac: &'static str, cis_u24: &'static str, stig_u24: &'static str, cis_d12: &'static str, cis_r9: &'static str, stig_r9: &'static str) -> Refs {
    Refs { cac, cis_u24, stig_u24, cis_r9, stig_r9, cis_d12, other: "" }
}

impl Refs {
    /// Add a note on other sources (KSPP, man pages, ATT&CK techniques, vendor detection rules).
    const fn also(mut self, other: &'static str) -> Refs {
        self.other = other;
        self
    }
}

/// Weak algorithms: those OpenSSH supports that are not on the CIS-approved lists
/// (ComplianceAsCode sshd_strong_ciphers/macs/kex values for cis_ubuntu2404). Post-quantum
/// hybrids added after those lists (mlkem768x25519-sha256) are deliberately not weak.
const WEAK_CIPHERS: &[&str] = &[
    "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256",
    "rijndael-cbc@lysator.liu.se",
];
/// MACs that aren't on the CIS-approved list: MD5, SHA-1 and RIPEMD-160 in every form, UMAC,
/// and the truncated ones.
const WEAK_MACS: &[&str] = &[
    "hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-ripemd160", "hmac-ripemd160@openssh.com",
    "hmac-ripemd160-etm@openssh.com", "hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com",
    "umac-64@openssh.com", "umac-64-etm@openssh.com", "umac-128@openssh.com", "umac-128-etm@openssh.com",
];
/// Key exchanges that aren't on the CIS-approved list: the SHA-1 Diffie-Hellman groups.
const WEAK_KEX: &[&str] = &["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"];

/// The families whose sshd algorithm lists are set in sshd_config. On the RHEL family the
/// system-wide crypto policy governs them (see upd-crypto-policy).
const NOT_RHEL: &[Family] = &[Family::Debian, Family::Arch, Family::Other];
/// The RHEL family only.
const RHEL: &[Family] = &[Family::Rhel];

/// Every check, in audit order; the section comments match the categories.
pub fn all() -> Vec<Check> {
    vec![
        // ------------------------------------------------------------------ kernel
        Check::new("kernel-kptr-restrict", "Hide kernel pointers from unprivileged users", C::Kernel, Medium,
            Sysctl { keys: &["kernel.kptr_restrict"], want: Ge(1), set: "1" },
            "Kernel addresses in /proc/kallsyms and similar files are hidden from normal users, so an exploit can't read where the kernel sits in memory and step around KASLR.")
            .refs(r("sysctl_kernel_kptr_restrict", "", "", "", "", "RHEL-09-213025").also("KSPP recommends 2")),
        Check::new("kernel-dmesg-restrict", "Restrict the kernel log to privileged users", C::Kernel, Low,
            Sysctl { keys: &["kernel.dmesg_restrict"], want: Eq("1"), set: "1" },
            "The kernel log leaks addresses, hardware details and driver errors that help exploit development; only root (CAP_SYSLOG) can read it with this on.")
            .risk("normal users need sudo to run dmesg")
            .refs(r("sysctl_kernel_dmesg_restrict", "", "UBTU-24-600140", "", "", "RHEL-09-213010").also("KSPP")),
        Check::new("kernel-ptrace-scope", "Limit ptrace to parent processes (Yama)", C::Kernel, Medium,
            Sysctl { keys: &["kernel.yama.ptrace_scope"], want: Ge(1), set: "1" },
            "Without it, any process can attach to every other process of the same user and read its memory: one compromised app can lift SSH agent keys, browser sessions and passwords.")
            .risk("debuggers (gdb -p, strace -p) need sudo to attach to a process they didn't start")
            .refs(r("sysctl_kernel_yama_ptrace_scope", "1.5.2", "", "1.5.2", "1.5.2", "RHEL-09-213080").also("KSPP recommends 3")),
        Check::new("kernel-aslr", "Full address space layout randomization", C::Kernel, Medium,
            Sysctl { keys: &["kernel.randomize_va_space"], want: Eq("2"), set: "2" },
            "Stack, heap, libraries and the program break land at random addresses, which turns many memory-corruption bugs from reliable exploits into crashes.")
            .refs(r("sysctl_kernel_randomize_va_space", "1.5.1", "UBTU-24-700310", "1.5.1", "1.5.1", "RHEL-09-213070")),
        Check::new("kernel-suid-dumpable", "No core dumps from setuid programs", C::Kernel, Medium,
            Sysctl { keys: &["fs.suid_dumpable"], want: Eq("0"), set: "0" },
            "A setuid program that crashes could otherwise write its memory, including secrets it read as root, to a core file.")
            .refs(r("sysctl_fs_suid_dumpable", "1.5.3", "", "1.5.3", "", "")),
        Check::new("kernel-protected-links", "Protect symlinks and hardlinks in shared directories", C::Kernel, Medium,
            Sysctl { keys: &["fs.protected_symlinks", "fs.protected_hardlinks"], want: Eq("1"), set: "1" },
            "Blocks the classic /tmp race where an attacker plants a link so a root process overwrites or reads a file of the attacker's choosing.")
            .refs(r("sysctl_fs_protected_symlinks, sysctl_fs_protected_hardlinks", "", "", "", "", "RHEL-09-213035, RHEL-09-213030").also("KSPP")),
        Check::new("kernel-protected-fifos", "Protect FIFOs and regular files in shared directories", C::Kernel, Low,
            Sysctl { keys: &["fs.protected_fifos", "fs.protected_regular"], want: Eq("2"), set: "2" },
            "Stops processes from opening FIFOs or files in sticky world-writable directories (/tmp) that another user created first, closing data spoofing attacks.")
            .risk("programs that share FIFOs or files between users in /tmp can get 'permission denied'")
            .refs(r("sysctl_fs_protected_fifos, sysctl_fs_protected_regular", "", "", "", "", "").also("KSPP")),
        Check::new("kernel-unpriv-bpf", "Disable unprivileged eBPF", C::Kernel, Medium,
            Sysctl { keys: &["kernel.unprivileged_bpf_disabled"], want: Ge(1), set: "1" },
            "Unprivileged eBPF has been the entry point for a long line of kernel privilege-escalation bugs; with this on only privileged processes can load BPF programs.")
            .risk("can't be switched back until reboot; tools that load BPF as a normal user need root")
            .refs(r("sysctl_kernel_unprivileged_bpf_disabled", "", "", "", "", "RHEL-09-213075").also("KSPP")),
        Check::new("kernel-bpf-jit-harden", "Harden the BPF JIT compiler", C::Kernel, Medium,
            Sysctl { keys: &["net.core.bpf_jit_harden"], want: Eq("2"), set: "2" },
            "Blinds constants in JIT-compiled BPF so attackers can't use it to plant executable gadgets in kernel memory (JIT spraying).")
            .risk("BPF programs run slightly slower")
            .refs(r("sysctl_net_core_bpf_jit_harden", "", "", "", "", "RHEL-09-251045").also("KSPP")),
        Check::new("kernel-kexec", "Disable kexec", C::Kernel, Medium,
            Sysctl { keys: &["kernel.kexec_load_disabled"], want: Eq("1"), set: "1" },
            "kexec replaces the running kernel without a reboot, which lets an attacker with root boot an unsigned kernel and get around Secure Boot.")
            .risk("can't be undone until reboot; kexec fast reboots stop working, and a kdump crash kernel must be loaded before this is set")
            .single()
            .refs(r("sysctl_kernel_kexec_load_disabled", "", "", "", "", "RHEL-09-213020").also("KSPP")),
        Check::new("kernel-perf-paranoid", "Restrict perf events for normal users", C::Kernel, Low,
            Sysctl { keys: &["kernel.perf_event_paranoid"], want: Ge(2), set: "2" },
            "Performance counters expose kernel activity to unprivileged users, a source of side channels and of kernel bugs.")
            .risk("profiling as a normal user is limited to user-space measurements of its own processes")
            .refs(r("sysctl_kernel_perf_event_paranoid", "", "", "", "", "RHEL-09-213015").also("KSPP recommends 3")),
        Check::new("kernel-ldisc-autoload", "Don't autoload TTY line disciplines", C::Kernel, Low,
            Sysctl { keys: &["dev.tty.ldisc_autoload"], want: Eq("0"), set: "0" },
            "Normal users could make the kernel load rarely used line-discipline modules, several of which had exploitable bugs.")
            .refs(r("", "", "", "", "", "").also("KSPP")),
        Check::new("kernel-tiocsti", "Block TIOCSTI terminal input injection", C::Kernel, Low,
            Sysctl { keys: &["dev.tty.legacy_tiocsti"], want: Eq("0"), set: "0" },
            "TIOCSTI lets a program push keystrokes into a terminal, the classic way to break out of su or sudo into the caller's shell (kernel 6.2+).")
            .risk("very old tools that type into terminals (some screen readers) stop working")
            .refs(r("", "", "", "", "", "").also("KSPP")),
        Check::new("kernel-userfaultfd", "Disable unprivileged userfaultfd", C::Kernel, Low,
            Sysctl { keys: &["vm.unprivileged_userfaultfd"], want: Eq("0"), set: "0" },
            "userfaultfd lets a user pause the kernel mid-copy, a standard way to win the race in use-after-free exploits.")
            .risk("live-migration tools such as CRIU need root")
            .refs(r("", "", "", "", "", "").also("KSPP")),
        Check::new("kernel-sysrq", "Magic SysRq keys off", C::Kernel, Low,
            Sysctl { keys: &["kernel.sysrq"], want: Eq("0"), set: "0" },
            "SysRq key combinations on a console (or written to /proc/sysrq-trigger) can kill every process, remount disks or reboot without a login.")
            .risk("no emergency SysRq keys on the console (Alt+SysRq+REISUB); distributions ship 16, 176 or 438 to keep some")
            .single()
            .refs(r("", "", "", "", "", "").also("ANSSI-BP-028 R9")),
        Check::new("kernel-mmap-min-addr", "Low memory can't be mapped", C::Kernel, Medium,
            Sysctl { keys: &["vm.mmap_min_addr"], want: Ge(65536), set: "65536" },
            "Keeping the first 64 KiB unmapped turns kernel NULL-pointer bugs into crashes instead of privilege escalations.")
            .risk("very old 16-bit emulators (dosemu) need a lower value")
            .refs(r("", "", "", "", "", "").also("ANSSI-BP-028 R8; KSPP")),
        Check::new("kernel-cmdline-kspp", "Kernel boot options for memory hardening (KSPP)", C::Kernel, Low,
            Custom { detect: crate::security::pro::kspp_cmdline_detect, fix: Some(crate::security::pro::kspp_cmdline_fix) },
            "Zeroing memory on allocation, unmerged slab caches, a shuffled page allocator, a random kernel stack offset, strict IOMMU and no vsyscall page each take a class of kernel exploits off the table for little run-time cost.")
            .risk("takes effect at the next boot; strict IOMMU costs some throughput on very fast network cards, and vsyscall=none stops programs built before glibc 2.14")
            .single()
            .refs(r("", "", "", "", "", "").also("KSPP recommended kernel command line options")),
        Check::new("kernel-mac", "Mandatory access control (AppArmor or SELinux)", C::Kernel, Medium,
            Custom { detect: mac_detect, fix: None },
            "Confines services to the files and capabilities their policy allows, so a compromised daemon can't read the rest of the system.")
            .refs(r("package_apparmor_installed, grub2_enable_apparmor, all_apparmor_profiles_enforced, selinux_state, selinux_policytype", "1.3.1.1-1.3.1.4", "UBTU-24-100500, UBTU-24-100510", "1.3.1.1-1.3.1.4", "1.3.1.2, 1.3.1.3, 1.3.1.5", "RHEL-09-431010, RHEL-09-431015")),
        Check::new("kernel-coredumps", "Disable core dumps", C::Kernel, Medium,
            Custom { detect: coredump_detect, fix: Some(coredump_fix) },
            "Core dumps hold whatever the crashed program had in memory (keys, passwords, session tokens) and can fill the disk.")
            .risk("developers lose crash dumps for debugging")
            .refs(r("disable_users_coredumps, coredump_disable_storage, coredump_disable_backtraces", "1.5.3", "", "1.5.3", "1.5.3, 1.5.4", "RHEL-09-213085, RHEL-09-213090, RHEL-09-213095")),
        // ------------------------------------------------------------------ network
        Check::new("net-ip-forward", "IP forwarding off (not a router)", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"], want: Eq("0"), set: "0" },
            "A host that forwards packets can be used to reach networks behind it.")
            .risk("containers, VMs and VPN gateways need forwarding; ctrlpanel marks this check N/A when it finds them")
            .guard(guard_router)
            .single()
            .refs(r("sysctl_net_ipv4_ip_forward, sysctl_net_ipv6_conf_all_forwarding", "3.3.1", "", "3.3.1", "3.3.1", "RHEL-09-253075, RHEL-09-254025")),
        Check::new("net-rp-filter", "Strict reverse-path filtering", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter"], want: Eq("1"), set: "1" },
            "Drops packets whose source address couldn't have arrived on that interface, which defeats most IP spoofing.")
            .risk("strict mode drops legitimate traffic on multi-homed hosts and with asymmetric or policy routing (some VPNs); Ubuntu ships loose mode (2) for that reason")
            .single()
            .refs(r("sysctl_net_ipv4_conf_all_rp_filter, sysctl_net_ipv4_conf_default_rp_filter", "3.3.7", "", "3.3.7", "3.3.7", "RHEL-09-253035, RHEL-09-253050")),
        Check::new("net-accept-redirects", "Ignore ICMP redirects", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.default.accept_redirects", "net.ipv6.conf.all.accept_redirects", "net.ipv6.conf.default.accept_redirects"], want: Eq("0"), set: "0" },
            "A forged redirect can reroute this host's traffic through an attacker's machine.")
            .refs(r("sysctl_net_ipv4_conf_all_accept_redirects (+3 more)", "3.3.5", "", "3.3.5", "3.3.5", "RHEL-09-253015, RHEL-09-253040, RHEL-09-254015, RHEL-09-254035")),
        Check::new("net-secure-redirects", "Ignore 'secure' ICMP redirects", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.conf.all.secure_redirects", "net.ipv4.conf.default.secure_redirects"], want: Eq("0"), set: "0" },
            "Redirects claiming to come from a known gateway are just as easy to forge.")
            .refs(r("sysctl_net_ipv4_conf_all_secure_redirects, sysctl_net_ipv4_conf_default_secure_redirects", "3.3.6", "", "3.3.6", "3.3.6", "")),
        Check::new("net-send-redirects", "Don't send ICMP redirects", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.conf.all.send_redirects", "net.ipv4.conf.default.send_redirects"], want: Eq("0"), set: "0" },
            "Only routers need to send redirects; a host that does can help an attacker map or misroute the network.")
            .refs(r("sysctl_net_ipv4_conf_all_send_redirects, sysctl_net_ipv4_conf_default_send_redirects", "3.3.2", "", "3.3.2", "3.3.2", "RHEL-09-253065, RHEL-09-253070")),
        Check::new("net-source-route", "Refuse source-routed packets", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.default.accept_source_route", "net.ipv6.conf.all.accept_source_route", "net.ipv6.conf.default.accept_source_route"], want: Eq("0"), set: "0" },
            "Source routing lets the sender pick the path, which can carry traffic around firewalls.")
            .refs(r("sysctl_net_ipv4_conf_all_accept_source_route (+3 more)", "3.3.8", "", "3.3.8", "3.3.8", "RHEL-09-253020, RHEL-09-253045, RHEL-09-254020, RHEL-09-254040")),
        Check::new("net-syncookies", "TCP SYN cookies", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.tcp_syncookies"], want: Eq("1"), set: "1" },
            "Keeps the host accepting connections during a SYN flood instead of running out of half-open connection slots.")
            .refs(r("sysctl_net_ipv4_tcp_syncookies", "3.3.10", "UBTU-24-600190", "3.3.10", "3.3.10", "RHEL-09-253010")),
        Check::new("net-icmp-broadcast", "Ignore broadcast pings", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.icmp_echo_ignore_broadcasts"], want: Eq("1"), set: "1" },
            "Stops the host from joining smurf amplification attacks.")
            .refs(r("sysctl_net_ipv4_icmp_echo_ignore_broadcasts", "3.3.4", "", "3.3.4", "3.3.4", "RHEL-09-253055")),
        Check::new("net-icmp-bogus", "Ignore bogus ICMP error responses", C::Network, Low,
            Sysctl { keys: &["net.ipv4.icmp_ignore_bogus_error_responses"], want: Eq("1"), set: "1" },
            "Keeps malformed ICMP errors from filling the kernel log.")
            .refs(r("sysctl_net_ipv4_icmp_ignore_bogus_error_responses", "3.3.3", "", "3.3.3", "3.3.3", "RHEL-09-253060")),
        Check::new("net-log-martians", "Log packets with impossible addresses", C::Network, Low,
            Sysctl { keys: &["net.ipv4.conf.all.log_martians", "net.ipv4.conf.default.log_martians"], want: Eq("1"), set: "1" },
            "Spoofed or misrouted packets show up in the kernel log, which is often the first sign of spoofing or a routing mistake.")
            .risk("noisy on networks with misconfigured neighbours")
            .refs(r("sysctl_net_ipv4_conf_all_log_martians, sysctl_net_ipv4_conf_default_log_martians", "3.3.9", "", "3.3.9", "3.3.9", "RHEL-09-253025, RHEL-09-253030")),
        Check::new("net-accept-ra", "Ignore IPv6 router advertisements", C::Network, Medium,
            Sysctl { keys: &["net.ipv6.conf.all.accept_ra", "net.ipv6.conf.default.accept_ra"], want: Eq("0"), set: "0" },
            "Anyone on the local network can send router advertisements and make this host route IPv6 traffic through them.")
            .risk("hosts that get their IPv6 address or default route from router advertisements (SLAAC) lose IPv6; systemd-networkd handles advertisements itself and isn't affected. Check how the network is configured first")
            .single()
            .refs(r("sysctl_net_ipv6_conf_all_accept_ra, sysctl_net_ipv6_conf_default_accept_ra", "3.3.11", "", "3.3.11", "3.3.11", "RHEL-09-254010, RHEL-09-254030")),
        Check::new("net-arp-ignore", "Answer ARP only for addresses on the asking interface", C::Network, Low,
            Sysctl { keys: &["net.ipv4.conf.all.arp_ignore"], want: Ge(1), set: "1" },
            "By default Linux answers ARP for any of its addresses on any interface, which leaks addresses between networks on a multi-homed host.")
            .risk("floating addresses that rely on default ARP replies (keepalived/VRRP, some load balancers) can stop failing over")
            .guard(guard_vrrp)
            .single()
            .refs(r("", "", "", "", "", "").also("ANSSI-BP-028 R12")),
        Check::new("net-arp-filter", "ARP filtered per interface; gratuitous ARP dropped", C::Network, Low,
            Sysctl { keys: &["net.ipv4.conf.all.arp_filter", "net.ipv4.conf.all.drop_gratuitous_arp"], want: Eq("1"), set: "1" },
            "Unsolicited (gratuitous) ARP is how a neighbour on the LAN redirects traffic to itself (ARP spoofing).")
            .risk("failover that announces a moved address with gratuitous ARP (keepalived/VRRP, clusters) stops working")
            .guard(guard_vrrp)
            .single()
            .refs(r("", "", "", "", "", "").also("ANSSI-BP-028 R12")),
        Check::new("net-route-localnet", "127.0.0.0/8 is not routed", C::Network, Medium,
            Sysctl { keys: &["net.ipv4.conf.all.route_localnet"], want: Eq("0"), set: "0" },
            "With route_localnet on, packets from the network can reach services that listen on 127.0.0.1 and think they are private.")
            .guard(guard_kube)
            .refs(r("", "", "", "", "", "").also("ANSSI-BP-028 R12")),
        Check::new("net-tcp-rfc1337", "TIME-WAIT assassination protection (RFC 1337)", C::Network, Low,
            Sysctl { keys: &["net.ipv4.tcp_rfc1337"], want: Eq("1"), set: "1" },
            "Drops RST segments for sockets in TIME-WAIT, so a forged reset can't end the wait early and let old packets into a new connection.")
            .refs(r("", "", "", "", "", "").also("ANSSI-BP-028 R12")),
        // ------------------------------------------------------------------ ssh
        Check::new("ssh-root-login", "No root logins over SSH", C::Ssh, Medium,
            Sshd { key: "PermitRootLogin", want: Eq("no"), set: "no" },
            "Admins log in as themselves and use sudo, so every action is tied to a person, and root's password or keys can't be attacked over the network.")
            .risk("refused automatically unless another sudo/wheel account can log in; anything that logs in as root (backup jobs, Ansible as root) must switch to a named account")
            .single()
            .refs(r("sshd_disable_root_login", "5.1.20", "", "5.1.20", "5.1.20", "RHEL-09-255045")),
        Check::new("ssh-empty-passwords", "No SSH logins with empty passwords", C::Ssh, High,
            Sshd { key: "PermitEmptyPasswords", want: Eq("no"), set: "no" },
            "An account with an empty password would otherwise be open to anyone who can reach the SSH port.")
            .refs(r("sshd_disable_empty_passwords", "5.1.19", "UBTU-24-300031", "5.1.19", "5.1.19", "RHEL-09-255040")),
        Check::new("ssh-x11", "X11 forwarding off", C::Ssh, Medium,
            Sshd { key: "X11Forwarding", want: Eq("no"), set: "no" },
            "A forwarded X display gives the remote host access to the client's screen and keyboard.")
            .risk("ssh -X and ssh -Y stop working")
            .refs(r("sshd_disable_x11_forwarding", "", "UBTU-24-300022", "", "", "RHEL-09-255155")),
        Check::new("ssh-max-auth-tries", "At most 4 authentication attempts per connection", C::Ssh, Medium,
            Sshd { key: "MaxAuthTries", want: Le(4), set: "4" },
            "Slows password guessing: each connection gets a few tries before it is dropped and logged.")
            .risk("clients with many keys loaded in their agent can hit the limit before the right key; use IdentitiesOnly or -i")
            .refs(r("sshd_set_max_auth_tries", "5.1.16", "", "5.1.16", "5.1.16", "")),
        Check::new("ssh-login-grace", "60-second login grace time", C::Ssh, Medium,
            Sshd { key: "LoginGraceTime", want: Between(1, 60), set: "60" },
            "Unauthenticated connections are cut after a minute, so they can't pile up and exhaust MaxStartups.")
            .refs(r("sshd_set_login_grace_time", "5.1.13", "", "5.1.13", "5.1.14", "")),
        Check::new("ssh-alive-interval", "Idle SSH sessions are checked (ClientAliveInterval)", C::Ssh, Medium,
            Sshd { key: "ClientAliveInterval", want: Between(1, 600), set: "300" },
            "sshd probes idle clients and drops dead or abandoned sessions instead of leaving them open.")
            .refs(r("sshd_set_idle_timeout", "5.1.7", "UBTU-24-600010", "5.1.7", "5.1.9", "RHEL-09-255100")),
        Check::new("ssh-alive-count", "Unanswered keepalives end the session (ClientAliveCountMax)", C::Ssh, Medium,
            Sshd { key: "ClientAliveCountMax", want: Between(1, 3), set: "3" },
            "Together with ClientAliveInterval this bounds how long an unresponsive session stays open. CIS allows up to 3; the DISA STIGs require 1.")
            .refs(r("sshd_set_keepalive", "5.1.7", "UBTU-24-600000", "5.1.7", "5.1.9", "RHEL-09-255095")),
        Check::new("ssh-ignore-rhosts", "Ignore .rhosts files", C::Ssh, Medium,
            Sshd { key: "IgnoreRhosts", want: Eq("yes"), set: "yes" },
            ".rhosts trust lets one host log in to another without a password, based on spoofable host names.")
            .refs(r("sshd_disable_rhosts", "5.1.11", "", "5.1.11", "5.1.13", "RHEL-09-255145")),
        Check::new("ssh-hostbased", "Host-based authentication off", C::Ssh, Medium,
            Sshd { key: "HostbasedAuthentication", want: Eq("no"), set: "no" },
            "Trusting whole hosts means one compromised machine can log in as its users everywhere.")
            .refs(r("disable_host_auth", "5.1.10", "", "5.1.10", "5.1.12", "RHEL-09-255080")),
        Check::new("ssh-loglevel", "SSH logs at VERBOSE or INFO", C::Ssh, Medium,
            Sshd { key: "LogLevel", want: OneOf(&["VERBOSE", "INFO"]), set: "VERBOSE" },
            "VERBOSE also logs the fingerprint of the key used for each login, which is what an investigation needs.")
            .refs(r("sshd_set_loglevel_verbose, sshd_set_loglevel_info", "5.1.14", "", "5.1.14", "5.1.15", "RHEL-09-255030")),
        Check::new("ssh-ciphers", "No weak SSH ciphers", C::Ssh, Medium,
            SshdAlgos { key: "Ciphers", weak: WEAK_CIPHERS },
            "CBC-mode, RC4 and other legacy ciphers are open to plaintext-recovery and downgrade attacks. The fix keeps every strong cipher sshd offers now.")
            .only(NOT_RHEL)
            .refs(r("sshd_use_strong_ciphers", "5.1.6", "", "5.1.6", "", "").also("RHEL family: governed by the system-wide crypto policy (see upd-crypto-policy)")),
        Check::new("ssh-macs", "No weak SSH MACs", C::Ssh, Medium,
            SshdAlgos { key: "MACs", weak: WEAK_MACS },
            "MD5, SHA-1, RIPEMD-160, 64-bit UMAC and truncated MACs are off the CIS-approved list. The fix keeps the SHA-2 MACs.")
            .only(NOT_RHEL)
            .refs(r("sshd_use_strong_macs", "5.1.15", "", "5.1.15", "", "").also("RHEL family: governed by the system-wide crypto policy")),
        Check::new("ssh-kex", "No weak SSH key exchange", C::Ssh, Medium,
            SshdAlgos { key: "KexAlgorithms", weak: WEAK_KEX },
            "SHA-1 Diffie-Hellman groups are weak against well-funded attackers. The fix keeps everything else, including post-quantum hybrids such as mlkem768x25519-sha256.")
            .only(NOT_RHEL)
            .refs(r("sshd_use_strong_kex", "5.1.12", "", "5.1.12", "", "").also("RHEL family: governed by the system-wide crypto policy")),
        Check::new("ssh-max-startups", "Limit concurrent unauthenticated connections", C::Ssh, Medium,
            Sshd { key: "MaxStartups", want: MaxStartups(10, 30, 60), set: "10:30:60" },
            "Beyond 10 pending logins sshd starts refusing new ones (30% at first, all at 60), which blunts connection floods.")
            .refs(r("sshd_set_maxstartups", "5.1.18", "", "5.1.18", "5.1.17", "")),
        Check::new("ssh-max-sessions", "At most 10 sessions per connection", C::Ssh, Medium,
            Sshd { key: "MaxSessions", want: Le(10), set: "10" },
            "Caps how many shells and channels one authenticated connection can multiplex.")
            .refs(r("sshd_set_max_sessions", "5.1.17", "", "5.1.17", "5.1.18", "")),
        Check::new("ssh-gssapi", "GSSAPI authentication off", C::Ssh, Medium,
            Sshd { key: "GSSAPIAuthentication", want: Eq("no"), set: "no" },
            "Removes an authentication method and its code path unless the host really uses Kerberos.")
            .risk("Kerberos / Active Directory single sign-on over SSH stops working")
            .refs(r("sshd_disable_gssapi_auth", "5.1.9", "", "5.1.9", "5.1.11", "RHEL-09-255135")),
        Check::new("ssh-user-env", "Users can't set environment variables for sshd", C::Ssh, Medium,
            Sshd { key: "PermitUserEnvironment", want: Eq("no"), set: "no" },
            "~/.ssh/environment could set LD_PRELOAD and similar variables to get around restrictions such as forced commands.")
            .refs(r("sshd_do_not_permit_user_env", "5.1.21", "UBTU-24-300031", "5.1.21", "5.1.21", "RHEL-09-255085")),
        Check::new("ssh-disable-forwarding", "SSH forwarding off (DisableForwarding)", C::Ssh, Medium,
            Sshd { key: "DisableForwarding", want: Eq("yes"), set: "yes" },
            "Port, agent, X11 and socket forwarding turn an SSH login into a tunnel past the firewall; one keyword turns all of them off.")
            .risk("ssh -L/-R/-D tunnels, agent forwarding (ssh -A) and jump-host use (ProxyJump through this host) stop working")
            .single()
            .refs(r("sshd_disable_forwarding", "5.1.8", "", "5.1.8", "5.1.10", "")),
        Check::new("ssh-use-pam", "sshd uses PAM", C::Ssh, High,
            Sshd { key: "UsePAM", want: Eq("yes"), set: "yes" },
            "Without PAM, SSH logins skip account lockout, password expiry, login limits and session logging.")
            .refs(r("sshd_enable_pam", "5.1.22", "UBTU-24-500050", "5.1.22", "5.1.22", "RHEL-09-255050")),
        Check::new("ssh-access-list", "SSH limited to listed users or groups", C::Ssh, Medium,
            Custom { detect: crate::security::pro::ssh_access_detect, fix: None },
            "An allow list means a service or forgotten account with a weak password still can't log in over the network.")
            .refs(r("sshd_limit_user_access", "5.1.4", "", "5.1.4", "5.1.7", "")),
        Check::new("ssh-banner", "SSH shows a warning banner", C::Ssh, Low,
            Custom { detect: crate::security::pro::ssh_banner_detect, fix: Some(crate::security::pro::ssh_banner_fix) },
            "A notice before login that access is authorized and monitored; many jurisdictions and policies need it to act on misuse.")
            .refs(r("sshd_enable_warning_banner_net", "5.1.5", "", "5.1.5", "5.1.8", "RHEL-09-255025")),
        Check::new("ssh-config-perms", "sshd configuration readable by root only", C::Ssh, Medium,
            Files { paths: &["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf"], max: 0o600, groups: &["root"] },
            "The config reveals which users and methods are allowed; only root needs to read or change it.")
            .refs(r("file_permissions_sshd_config", "5.1.1", "", "5.1.1", "5.1.1", "RHEL-09-255115")),
        Check::new("ssh-hostkey-private", "SSH host private keys readable by root only", C::Ssh, Medium,
            Files { paths: &["/etc/ssh/ssh_host_*_key"], max: 0o600, groups: &["root", "ssh_keys"] },
            "Anyone who can read a host key can impersonate this server.")
            .refs(r("file_permissions_sshd_private_key", "5.1.2", "", "5.1.2", "5.1.2", "RHEL-09-255120")),
        Check::new("ssh-hostkey-public", "SSH host public keys not writable by others", C::Ssh, Medium,
            Files { paths: &["/etc/ssh/ssh_host_*_key.pub"], max: 0o644, groups: &["root"] },
            "A replaced public key breaks host verification for clients.")
            .refs(r("file_permissions_sshd_pub_key", "5.1.3", "", "5.1.3", "5.1.3", "RHEL-09-255125")),
        // ------------------------------------------------------------------ files
        Check::new("files-passwd", "/etc/passwd permissions", C::Files, Medium,
            Files { paths: &["/etc/passwd", "/etc/passwd-"], max: 0o644, groups: &["root"] },
            "Only root may change the account database.")
            .refs(r("file_permissions_etc_passwd, file_permissions_backup_etc_passwd", "7.1.1, 7.1.2", "", "7.1.1, 7.1.2", "7.1.1, 7.1.2", "RHEL-09-232075, RHEL-09-232080")),
        Check::new("files-group", "/etc/group permissions", C::Files, Medium,
            Files { paths: &["/etc/group", "/etc/group-"], max: 0o644, groups: &["root"] },
            "Only root may change group membership.")
            .refs(r("file_permissions_etc_group", "7.1.3", "", "7.1.3", "7.1.3", "RHEL-09-232055")),
        Check::new("files-shadow", "/etc/shadow permissions", C::Files, Medium,
            Files { paths: &["/etc/shadow", "/etc/shadow-"], max: 0o640, groups: &["root", "shadow"] },
            "Password hashes can be cracked offline by anyone who can read them.")
            .refs(r("file_permissions_etc_shadow, file_owner_etc_shadow, file_groupowner_etc_shadow, file_permissions_backup_etc_shadow", "7.1.5, 7.1.6", "", "7.1.5, 7.1.6", "7.1.5, 7.1.6", "RHEL-09-232270, RHEL-09-232150, RHEL-09-232155, RHEL-09-232085")),
        Check::new("files-gshadow", "/etc/gshadow permissions", C::Files, Medium,
            Files { paths: &["/etc/gshadow", "/etc/gshadow-"], max: 0o640, groups: &["root", "shadow"] },
            "Group password hashes need the same protection as /etc/shadow.")
            .refs(r("file_permissions_etc_gshadow", "7.1.7", "", "7.1.7", "7.1.7", "RHEL-09-232065")),
        Check::new("files-crontab", "/etc/crontab readable by root only", C::Files, Medium,
            Files { paths: &["/etc/crontab"], max: 0o600, groups: &["root"] },
            "Scheduled root jobs tell an attacker what runs as root and when.")
            .refs(r("file_permissions_crontab", "2.4.1.2", "", "2.4.1.2", "2.4.1.2", "")),
        Check::new("files-cron-dirs", "cron directories accessible by root only", C::Files, Medium,
            Files { paths: &["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.d"], max: 0o700, groups: &["root"] },
            "Everything in these directories runs as root; nobody else should be able to read or add to them.")
            .refs(r("file_permissions_cron_hourly, _daily, _weekly, _monthly, file_permissions_cron_d", "2.4.1.3-2.4.1.7", "", "2.4.1.3-2.4.1.7", "2.4.1.3-2.4.1.7", "")),
        Check::new("files-cron-allow", "cron and at limited to listed users", C::Files, Medium,
            Custom { detect: crate::security::pro::cron_allow_detect, fix: Some(crate::security::pro::cron_allow_fix) },
            "Scheduled jobs are a common way to keep a foothold; allow files make every user who may schedule one a deliberate choice.")
            .risk("users not in /etc/cron.allow can no longer edit their crontab (the fix lists everyone who has one now)")
            .single()
            .refs(r("file_cron_allow_exists, file_at_allow_exists", "2.4.1.8, 2.4.2.1", "", "2.4.1.8, 2.4.2.1", "2.4.1.8", "")),
        Check::new("files-world-writable", "No world-writable files", C::Files, Medium,
            Custom { detect: ww_files_detect, fix: Some(ww_files_fix) },
            "Any user can change a world-writable file; if root ever reads or runs it, that is a privilege escalation.")
            .risk("removes write access for 'other' on the listed files; check that nothing relies on it")
            .single()
            .refs(r("file_permissions_unauthorized_world_writable", "7.1.11", "", "7.1.11", "7.1.11", "")),
        Check::new("files-sticky", "World-writable directories have the sticky bit", C::Files, Medium,
            Custom { detect: sticky_detect, fix: Some(sticky_fix) },
            "Without the sticky bit, any user can delete or rename other users' files in a shared directory.")
            .refs(r("dir_perms_world_writable_sticky_bits", "", "UBTU-24-600150", "", "7.1.11", "RHEL-09-232245")),
        Check::new("files-suid", "Setuid and setgid programs (inventory)", C::Files, Low,
            Custom { detect: suid_detect, fix: None },
            "Every setuid program runs with its owner's rights, usually root. An unexpected one is a backdoor or a forgotten risk.")
            .refs(r("file_permissions_unauthorized_suid, file_permissions_unauthorized_sgid", "", "", "", "", "")),
        // ------------------------------------------------------------------ modules
        Check::new("mod-legacy-fs", "Block unneeded filesystem modules", C::Modules, Low,
            Modules { names: &["cramfs", "freevxfs", "hfs", "hfsplus", "jffs2"] },
            "Mounting a crafted image exercises rarely tested filesystem code in the kernel; blocking the module removes that attack surface.")
            .risk("those filesystems can no longer be mounted")
            .refs(r("kernel_module_cramfs_disabled (+4 more)", "1.1.1.1-1.1.1.5", "", "1.1.1.1-1.1.1.5", "1.1.1.1-1.1.1.5", "RHEL-09-231195")),
        Check::new("mod-udf", "Block the udf filesystem module", C::Modules, Low,
            Modules { names: &["udf"] },
            "udf is only needed to read DVD/Blu-ray media; blocking it removes kernel attack surface.")
            .risk("DVD and Blu-ray discs can't be mounted")
            .guard(guard_azure)
            .refs(r("kernel_module_udf_disabled", "1.1.1.8", "", "1.1.1.8", "1.1.1.7", "")),
        Check::new("mod-usb-storage", "Block USB storage", C::Modules, Medium,
            Modules { names: &["usb-storage"] },
            "Stops data being copied off to, or malware brought in on, USB drives.")
            .risk("USB drives, card readers and phones in storage mode stop working")
            .single()
            .refs(r("kernel_module_usb-storage_disabled", "1.1.1.9", "UBTU-24-300039", "1.1.1.9", "1.1.1.8", "RHEL-09-291010")),
        Check::new("dev-bluetooth", "Bluetooth off where there is no controller", C::Modules, Medium,
            Custom { detect: crate::security::pro::bluetooth_detect, fix: Some(crate::security::pro::bluetooth_fix) },
            "The Bluetooth stack parses radio traffic from anyone in range (BlueBorne, BleedingTooth); a machine with no controller gains nothing from it being able to start.")
            .risk("a Bluetooth adapter plugged in later won't work until the module is unblocked and bluetooth.service unmasked")
            .single()
            .refs(r("kernel_module_bluetooth_disabled, service_bluetooth_disabled", "3.1.3", "", "3.1.3", "3.1.3", "RHEL-09-291035")),
        Check::new("dev-usbguard", "USB devices allow-listed (USBGuard)", C::Modules, Medium,
            Custom { detect: crate::security::pro::usbguard_detect, fix: Some(crate::security::pro::usbguard_fix) },
            "A USB device can pose as a keyboard and type commands, or as a network card and take over traffic; USBGuard admits only known devices.")
            .risk("devices plugged in after the policy is generated, keyboards included, are blocked until allowed (usbguard allow-device)")
            .single()
            .refs(r("package_usbguard_installed, service_usbguard_enabled, usbguard_generate_policy, configure_usbguard_auditbackend", "", "", "", "", "RHEL-09-291015, RHEL-09-291020, RHEL-09-291025, RHEL-09-291030")),
        Check::new("mod-net-protocols", "Block rare network protocols (DCCP, SCTP, RDS, TIPC)", C::Modules, Medium,
            Modules { names: &["dccp", "sctp", "rds", "tipc"] },
            "These protocols load on demand when any program opens a socket for them, and each has had remotely or locally exploitable bugs.")
            .risk("software that uses SCTP (telecom signalling, some clustering) or TIPC stops working")
            .refs(r("kernel_module_dccp_disabled, _sctp_, _rds_, _tipc_", "3.2.1-3.2.4", "", "3.2.1-3.2.4", "3.2.1-3.2.4", "RHEL-09-213060, RHEL-09-213065")),
        Check::new("mod-autoload-helper", "Module autoloading runs the real modprobe", C::Modules, High,
            Custom { detect: autoload_helper_detect, fix: None },
            "The kernel runs kernel.modprobe as root whenever a program asks for a socket type or filesystem it hasn't loaded. Pointed at another program, that is root code execution on demand; kernel exploits overwrite the same path for that reason.")
            .refs(r("", "", "", "", "", "").also("Documentation/admin-guide/sysctl/kernel.rst (modprobe); ATT&CK T1547.006")),
        Check::new("mod-install-hooks", "modprobe.d runs no commands of its own", C::Modules, Medium,
            Custom { detect: install_hooks_detect, fix: None },
            "An install or remove line makes modprobe run a shell command as root instead of loading the module, every time anything asks for it. Blocking (/bin/false) and chaining to modprobe are the normal uses; anything else is a quiet persistence spot.")
            .refs(r("", "", "", "", "", "").also("modprobe.d(5); ATT&CK T1547.006; Elastic rule Loadable Kernel Module Configuration File Creation")),
        Check::new("mod-hidden", "Every loaded module is visible", C::Modules, High,
            Custom { detect: hidden_modules_detect, fix: None },
            "Kernel rootkits unlink themselves from the module list that lsmod and /proc/modules read. Comparing it with /sys/module, and the kernel's taint flags with the modules that should account for them, catches the ones that leave either behind.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014, T1547.006 (Reptile, Skidmap, Drovorub); kernel/module/main.c; admin-guide/tainted-kernels.rst")),
        Check::new("mod-files", "Module files came from packages", C::Modules, Medium,
            Custom { detect: module_files_detect, fix: None },
            "Packages run depmod, so every module file they install is in modules.dep. A file depmod doesn't know, or a loaded module with no file at all, was put there by hand (insmod from elsewhere).")
            .refs(r("", "", "", "", "", "").also("depmod(8); ATT&CK T1547.006; Elastic rule Kernel Module Load from Unusual Location")),
        Check::new("mod-rare-buses", "Block FireWire, CAN and ATM", C::Modules, Low,
            Modules { names: &["firewire-core", "can", "atm"] },
            "FireWire allows DMA attacks on memory; CAN and ATM are rarely needed and add attack surface.")
            .risk("FireWire devices, CAN bus (automotive, industrial) and ATM stop working")
            .refs(r("kernel_module_firewire-core_disabled, _can_, _atm_", "", "", "", "", "RHEL-09-213055, RHEL-09-213050, RHEL-09-213045")),
        // ------------------------------------------------------------------ services
        Check::new("svc-firewall", "Host firewall active", C::Services, Medium,
            Custom { detect: firewall_detect, fix: Some(firewall_fix) },
            "Only the ports you allow are reachable, so a service that listens by accident (a debug port, a database) isn't exposed.")
            .risk("everything except SSH is blocked from outside until allowed; you get 180 seconds to confirm, and a timer undoes it if this session drops")
            .single()
            .refs(r("package_ufw_installed, check_ufw_active, set_ufw_default_rule, service_firewalld_enabled", "4.2.1, 4.2.3, 4.2.7", "UBTU-24-100300, UBTU-24-100310", "4.2.1, 4.2.3, 4.2.7", "4.1.2", "RHEL-09-251015")),
        Check::new("svc-avahi", "Avahi (mDNS) off", C::Services, Medium,
            ServiceOff { units: &["avahi-daemon.socket", "avahi-daemon.service"] },
            "Avahi announces the host and its services on the local network and has had remotely exploitable bugs; servers rarely need it.")
            .risk(".local name lookups and printer/service discovery stop working")
            .refs(r("service_avahi-daemon_disabled", "2.1.2", "", "2.1.2", "2.1.2", "")),
        Check::new("svc-cups", "CUPS printing off", C::Services, Low,
            ServiceOff { units: &["cups.socket", "cups.path", "cups.service"] },
            "A print server on a machine that doesn't print is attack surface (cups-browsed was remotely exploitable in 2024).")
            .risk("printing from this machine stops")
            .refs(r("service_cups_disabled", "2.1.11", "", "2.1.11", "2.1.11", "")),
        Check::new("svc-rpcbind", "rpcbind off", C::Services, Low,
            ServiceOff { units: &["rpcbind.socket", "rpcbind.service"] },
            "rpcbind exposes RPC services and is a reflection-attack amplifier; only NFSv3 and NIS need it.")
            .risk("NFSv3 mounts and exports stop working (NFSv4 doesn't need rpcbind)")
            .refs(r("service_rpcbind_disabled", "2.1.12", "", "2.1.12", "2.1.12", "")),
        Check::new("svc-snmpd", "SNMP daemon off", C::Services, Low,
            ServiceOff { units: &["snmpd.service"] },
            "SNMP v1/v2c uses clear-text community strings and leaks detailed system information.")
            .risk("SNMP monitoring of this host stops")
            .refs(r("service_snmpd_disabled", "2.1.15", "", "2.1.15", "", "")),
        Check::new("svc-legacy-servers", "Legacy clear-text servers removed (telnet, rsh, NIS, xinetd)", C::Services, High,
            PkgAbsent { debian: &["telnetd", "inetutils-telnetd", "telnetd-ssl", "rsh-server", "rsh-redone-server", "xinetd", "nis"], rhel: &["telnet-server", "rsh-server", "ypserv", "xinetd", "tftp-server"], arch: &["xinetd"] },
            "These servers send passwords in clear text or trust host names; SSH replaces all of them.")
            .refs(r("package_telnetd_removed, package_rsh-server_removed, package_xinetd_removed, package_nis_removed, package_telnet-server_removed", "2.1.19, 2.2.1", "UBTU-24-100030, UBTU-24-100040", "2.1.19, 2.2.1", "2.1.15", "RHEL-09-215040")),
        Check::new("svc-time-sync", "One time synchronization service running", C::Services, Medium,
            Custom { detect: timesync_detect, fix: Some(timesync_fix) },
            "Correct time keeps log timelines, certificate checks and Kerberos working; two services at once fight over the clock.")
            .refs(r("service_chronyd_enabled, service_systemd-timesyncd_enabled", "2.3.1.1", "", "2.3.1.1", "2.3.1", "").also("the DISA STIGs require chrony specifically (UBTU-24-100700, RHEL-09-252010, RHEL-09-252015)")),
        Check::new("svc-time-nts", "Time sources authenticated with NTS", C::Services, Low,
            Custom { detect: crate::security::pro::nts_detect, fix: None },
            "Unauthenticated NTP lets anyone on the path shift the clock, which breaks certificate expiry checks and Kerberos and scrambles log timelines; NTS (RFC 8915) signs the time.")
            .refs(r("", "", "", "", "", "").also("RFC 8915; chrony.conf(5) nts option")),
        // ------------------------------------------------------------------ logging
        Check::new("log-auditd", "auditd installed and running", C::Logging, Medium,
            Custom { detect: auditd_detect, fix: Some(auditd_fix) },
            "The kernel audit trail records who changed accounts, sudo rules, the clock or kernel modules, independent of application logs.")
            .refs(r("package_audit_installed, service_auditd_enabled", "6.2.1.1, 6.2.1.2", "UBTU-24-100400, UBTU-24-100410", "6.2.1.1, 6.2.1.2", "6.3.1.1, 6.3.1.4", "RHEL-09-653010, RHEL-09-653015")),
        Check::new("log-audit-rules", "Audit rules for the CIS 6.2.3 groups", C::Logging, Medium,
            Custom { detect: audit_rules_detect, fix: Some(audit_rules_fix) },
            "auditd records nothing useful without rules. These cover the CIS 6.2.3 groups: identity files, sudoers, clock and host name changes, module loading, login and session records, MAC policy, commands run as another user, setuid programs, refused file access, permission changes, mounts, deletions, ACL and usermod use.")
            .risk("the access, delete and perm_mod rules add audit log volume on busy multi-user machines")
            .refs(r("audit_rules_usergroup_modification_*, audit_rules_sysadmin_actions, audit_rules_time_*, audit_rules_kernel_module_loading_*, audit_rules_login_events_*, audit_rules_session_events", "6.2.3.1-6.2.3.13, 6.2.3.15-6.2.3.19", "UBTU-24-200280-200320, UBTU-24-900250, UBTU-24-900260, UBTU-24-900340, UBTU-24-900350, UBTU-24-500010", "6.2.3.1, 6.2.3.3-6.2.3.5, 6.2.3.8, 6.2.3.11, 6.2.3.12, 6.2.3.19", "6.3.3.1, 6.3.3.3-6.3.3.5, 6.3.3.8, 6.3.3.12, 6.3.3.14, 6.3.3.19", "RHEL-09-654225-654245, RHEL-09-654255, RHEL-09-654075, RHEL-09-654080")),
        Check::new("log-auditd-config", "auditd keeps logs and acts on a full disk; auditing from boot", C::Logging, High,
            Custom { detect: crate::security::pro::auditd_conf_detect, fix: Some(crate::security::pro::auditd_conf_fix) },
            "Audit records are evidence: auditd must not rotate them away or keep running blind when the disk fills, and processes started before auditd must be audited too.")
            .risk("keep_logs never deletes audit logs; when the disk is nearly full the machine drops to single-user mode")
            .single()
            .refs(r("auditd_data_retention_max_log_file_action, auditd_data_retention_space_left_action, auditd_data_retention_admin_space_left_action, auditd_data_disk_full_action, auditd_data_disk_error_action, grub2_audit_argument, grub2_audit_backlog_limit_argument", "6.2.1.3, 6.2.1.4, 6.2.2.1-6.2.2.4", "", "", "", "RHEL-09-212055, RHEL-09-653020-RHEL-09-653070, RHEL-09-653120")),
        Check::new("log-remote", "Logs are sent off the host", C::Logging, Medium,
            Custom { detect: crate::security::pro::log_remote_detect, fix: None },
            "An intruder with root clears local logs first (ATT&CK T1070.002); a copy on another machine keeps the evidence and lets a SIEM see this host.")
            .refs(r("", "", "", "", "", "").also("CIS: remote logging with rsyslog or systemd-journal-upload; NIST SP 800-92; ATT&CK T1070.002")),
        Check::new("log-journald-persistent", "Journal kept across reboots", C::Logging, Medium,
            Custom { detect: journald_storage_detect, fix: Some(journald_storage_fix) },
            "With volatile storage, the logs that explain a crash or an intrusion are gone after the next reboot.")
            .refs(r("journald_storage", "6.1.2.4", "", "6.1.2.4", "6.2.2.4", "")),
        Check::new("log-journald-compress", "Journal compression on", C::Logging, Low,
            Custom { detect: journald_compress_detect, fix: Some(journald_compress_fix) },
            "Compressed journals keep more history in the same disk space, so the size limit doesn't throw evidence away early.")
            .refs(r("journald_compress", "6.1.2.3", "", "6.1.2.3", "6.2.2.3", "")),
        Check::new("log-sudo-logfile", "sudo keeps its own log file", C::Logging, Low,
            Custom { detect: sudo_log_detect, fix: Some(sudo_log_fix) },
            "A dedicated log of every sudo command is easy to review and to watch with audit rules.")
            .refs(r("sudo_custom_logfile", "5.2.3", "", "5.2.3", "5.2.3", "")),
        // ------------------------------------------------------------------ accounts
        Check::new("acct-empty-passwords", "No accounts with empty passwords", C::Accounts, High,
            Custom { detect: empty_pw_detect, fix: Some(empty_pw_fix) },
            "An empty password lets anyone log in on the console, and over any service that allows it.")
            .refs(r("no_empty_passwords_etc_shadow", "7.2.2", "UBTU-24-300027", "7.2.2", "7.2.2", "RHEL-09-611155")),
        Check::new("acct-ldap-tls", "Directory lookups and logins use verified TLS", C::Accounts, High,
            Custom { detect: crate::security::extra::ldap_tls_detect, fix: None },
            "An LDAP client that talks to its server in the clear shows every user and group to anyone on the path, and nslcd sends passwords that way; one that doesn't check the server's certificate (ldap_tls_reqcert never or allow, nslcd's tls_reqcert never or allow) lets anyone on the path answer as the directory and grant logins. SSSD domains (id_provider ldap) need StartTLS (ldap_id_use_start_tls, true by default only from SSSD 2.10) or ldaps:// URIs; SSSD refuses password logins without TLS (sssd-ldap(5)).")
            .refs(r("", "", "", "", "", "").also("DISA STIG RHEL 7 RHEL-07-040180 (V-72227): ldap_id_use_start_tls = true; NIST SP 800-53 Rev. 5 AC-17(2); sssd-ldap(5)")),
        Check::new("acct-uid0", "Only root has UID 0", C::Accounts, High,
            Custom { detect: uid0_detect, fix: None },
            "Any account with UID 0 is root under another name, a common way to hide a backdoor.")
            .refs(r("accounts_no_uid_except_zero", "5.4.2.1", "", "5.4.2.1", "5.4.2.1", "RHEL-09-411100")),
        Check::new("acct-sudo-pty", "sudo runs commands in a pseudo-terminal", C::Accounts, Medium,
            Custom { detect: sudo_pty_detect, fix: Some(sudo_pty_fix) },
            "Without use_pty, a program started with sudo can keep running after the command ends and type into the user's terminal.")
            .refs(r("sudo_add_use_pty", "5.2.2", "", "5.2.2", "5.2.2", "")),
        Check::new("acct-pass-max-days", "Passwords expire within a year", C::Accounts, Medium,
            LoginDefs { key: "PASS_MAX_DAYS", want: Between(1, 365), set: "365" },
            "Limits how long a leaked password stays useful. CIS allows 365 days; the DISA STIGs require 60.")
            .risk("users are asked to change their password once a year")
            .refs(r("accounts_maximum_age_login_defs", "5.4.1.1", "UBTU-24-400310", "5.4.1.1", "5.4.1.1", "RHEL-09-411010")),
        Check::new("acct-pass-min-days", "Passwords can't be changed again immediately", C::Accounts, Medium,
            LoginDefs { key: "PASS_MIN_DAYS", want: Ge(1), set: "1" },
            "Stops users cycling through the password history in one sitting to get back to an old password.")
            .refs(r("accounts_minimum_age_login_defs", "5.4.1.2", "UBTU-24-400300", "5.4.1.2", "5.4.1.2", "RHEL-09-611075")),
        Check::new("acct-pass-warn-age", "Users are warned 7 days before a password expires", C::Accounts, Low,
            LoginDefs { key: "PASS_WARN_AGE", want: Ge(7), set: "7" },
            "Gives people time to choose a good new password instead of being locked out.")
            .refs(r("accounts_password_warn_age_login_defs", "5.4.1.3", "", "5.4.1.3", "5.4.1.3", "")),
        Check::new("acct-umask", "Default umask 027", C::Accounts, Medium,
            LoginDefs { key: "UMASK", want: UmaskAtLeast(0o027), set: "027" },
            "New files aren't readable by every user on the system by default. CIS allows 027; the DISA STIGs require 077.")
            .risk("files users create are no longer world-readable; shared directories need group permissions instead")
            .refs(r("accounts_umask_etc_login_defs", "5.4.3.3", "UBTU-24-300030", "5.4.3.3", "5.4.3.3", "RHEL-09-412065")),
        Check::new("acct-faillock", "Failed logins lock the account (pam_faillock)", C::Accounts, High,
            Custom { detect: crate::security::pro::faillock_detect, fix: Some(crate::security::pro::faillock_fix) },
            "Without a lockout, a password can be guessed at the speed of the login service; a few failures should lock the account for a while.")
            .risk("someone who mistypes their password several times is locked out for 15 minutes; `faillock --user NAME --reset` unlocks")
            .single()
            .refs(r("accounts_passwords_pam_faillock_deny, accounts_passwords_pam_faillock_unlock_time, accounts_passwords_pam_faillock_deny_root", "5.3.2.2, 5.3.3.1.1-5.3.3.1.3", "UBTU-24-200610", "", "", "RHEL-09-411075, RHEL-09-411080, RHEL-09-411085, RHEL-09-411090")),
        Check::new("acct-pwquality", "Password quality, history, no empty passwords", C::Accounts, High,
            Custom { detect: crate::security::pro::pwquality_detect, fix: Some(crate::security::pro::pwquality_fix) },
            "Length is what makes a password hard to guess; quality rules keep people from choosing a dictionary word or reusing the last one.")
            .risk("new passwords must have 14 characters; existing passwords keep working until changed")
            .refs(r("accounts_password_pam_minlen, accounts_password_pam_difok, accounts_password_pam_maxrepeat, accounts_password_pam_dictcheck, accounts_password_pam_enforce_root, accounts_password_pam_unix_remember, no_empty_passwords", "5.3.3.2.x, 5.3.3.3.x, 5.3.3.4.1", "", "", "", "RHEL-09-611010-RHEL-09-611130")),
        Check::new("sudo-auth-required", "sudo always asks for a password", C::Accounts, High,
            Custom { detect: crate::security::pro::sudo_auth_detect, fix: None },
            "A NOPASSWD rule makes the account's session as good as root: malware running as that user escalates with no prompt.")
            .refs(r("sudo_require_authentication (CIS Ubuntu, Debian), sudo_remove_nopasswd (CIS RHEL 9), sudo_remove_no_authenticate", "5.2.4, 5.2.5", "UBTU-24-300020, UBTU-24-300021", "5.2.4, 5.2.5", "5.2.4, 5.2.5", "RHEL-09-611085").also("ATT&CK T1548.003; sudoers(5); sudo-rs reads /etc/sudoers-rs instead when it exists")),
        Check::new("sudo-timeout", "sudo asks again after 15 minutes", C::Accounts, Low,
            Custom { detect: crate::security::pro::sudo_timeout_detect, fix: Some(crate::security::pro::sudo_timeout_fix) },
            "A long or endless sudo timestamp lets anything that reaches the terminal later run commands as root without a password.")
            .refs(r("sudo_require_reauthentication", "5.2.6", "", "5.2.6", "5.2.6", "").also("ATT&CK T1548.003")),
        Check::new("su-restricted", "su only for root (pam_wheel and an empty group)", C::Accounts, Medium,
            Custom { detect: crate::security::pro::su_detect, fix: Some(crate::security::pro::su_fix) },
            "su with someone else's password leaves no record of who did what; limited to an empty group, people use sudo, which logs each command.")
            .risk("only root can use su; everyone else switches users with sudo")
            .single()
            .refs(r("use_pam_wheel_group_for_su", "5.2.7", "", "", "", "")),
        Check::new("acct-tmout", "Idle shells time out after 15 minutes", C::Accounts, Medium,
            Custom { detect: tmout_detect, fix: Some(tmout_fix) },
            "An unattended root shell is an open door; TMOUT closes idle interactive shells.")
            .risk("idle shells, including ones inside tmux or screen, exit after 15 minutes")
            .single()
            .refs(r("accounts_tmout", "5.4.3.2", "UBTU-24-200060", "5.4.3.2", "5.4.3.2", "RHEL-09-412035")),
        Check::new("acct-system-shells", "System accounts can't log in", C::Accounts, Medium,
            Custom { detect: sys_shells_detect, fix: Some(sys_shells_fix) },
            "Service accounts with a real shell can be used for interactive logins if their credentials leak.")
            .risk("`su - ACCOUNT` stops working for those accounts")
            .single()
            .refs(r("no_shelllogin_for_systemaccounts", "5.4.2.7", "", "5.4.2.7", "5.4.2.7", "RHEL-09-411035")),
        // ------------------------------------------------------------------ mounts
        Check::new("mnt-tmp", "/tmp is a separate nodev,nosuid,noexec mount", C::Mounts, Medium,
            Custom { detect: tmp_detect, fix: None },
            "A separate /tmp can't fill the root filesystem, and the mount options stop device files, setuid programs and executables planted there.")
            .refs(r("partition_for_tmp, mount_option_tmp_nodev, mount_option_tmp_nosuid, mount_option_tmp_noexec", "1.1.2.1.1-1.1.2.1.4", "", "1.1.2.1.1-1.1.2.1.4", "1.1.2.1.1-1.1.2.1.4", "RHEL-09-231015, RHEL-09-231125, RHEL-09-231135, RHEL-09-231130")),
        Check::new("mnt-dev-shm", "/dev/shm mounted nodev,nosuid,noexec", C::Mounts, Medium,
            Custom { detect: shm_detect, fix: Some(shm_fix) },
            "Shared memory is world-writable; without these options it's a place to stage executables and setuid binaries.")
            .risk("software that executes code from shared memory can fail with noexec")
            .single()
            .refs(r("mount_option_dev_shm_nodev, mount_option_dev_shm_nosuid, mount_option_dev_shm_noexec", "1.1.2.2.2-1.1.2.2.4", "", "1.1.2.2.2-1.1.2.2.4", "1.1.2.2.2-1.1.2.2.4", "RHEL-09-231110, RHEL-09-231120, RHEL-09-231115")),
        Check::new("mnt-var-tmp", "/var/tmp mounted nodev,nosuid,noexec", C::Mounts, Medium,
            Custom { detect: crate::security::pro::var_tmp_detect, fix: Some(crate::security::pro::var_tmp_fix) },
            "/var/tmp is world-writable and survives reboots: a place to stage tools and setuid binaries unless its mount forbids them.")
            .risk("installers and build tools that run scripts from /var/tmp fail with noexec")
            .single()
            .refs(r("partition_for_var_tmp, mount_option_var_tmp_nodev, mount_option_var_tmp_nosuid, mount_option_var_tmp_noexec", "1.1.2.5.1-1.1.2.5.4", "", "1.1.2.5.1-1.1.2.5.4", "1.1.2.5.1-1.1.2.5.4", "RHEL-09-231045-RHEL-09-231185")),
        Check::new("mnt-home", "/home mounted nodev,nosuid", C::Mounts, Medium,
            Custom { detect: crate::security::pro::home_detect, fix: Some(crate::security::pro::home_fix) },
            "Users can write to /home, so device files and setuid programs there must be ignored.")
            .refs(r("partition_for_home, mount_option_home_nodev, mount_option_home_nosuid", "1.1.2.3", "", "", "", "RHEL-09-231045-RHEL-09-231185")),
        Check::new("mnt-var-log", "/var, /var/log and /var/log/audit with restrictive options", C::Mounts, Low,
            Custom { detect: crate::security::pro::var_log_detect, fix: Some(crate::security::pro::var_log_fix) },
            "Separate log file systems keep a log flood from filling the root disk, and nodev,nosuid (noexec for logs) stop them being used to run code.")
            .refs(r("mount_option_var_nodev, mount_option_var_nosuid, mount_option_var_log_*, mount_option_var_log_audit_*", "1.1.2.4.2-1.1.2.4.3, 1.1.2.6.2-1.1.2.6.4, 1.1.2.7.2-1.1.2.7.4", "", "1.1.2.4.2-1.1.2.4.3, 1.1.2.6.2-1.1.2.6.4, 1.1.2.7.2-1.1.2.7.4", "1.1.2.4.2-1.1.2.4.3, 1.1.2.6.2-1.1.2.6.4, 1.1.2.7.2-1.1.2.7.4", "RHEL-09-231045-RHEL-09-231185")),
        // ------------------------------------------------------------------ software RAID
        Check::new("stor-md-health", "Software RAID arrays have all their members", C::Mounts, High,
            Custom { detect: crate::security::extra::md_health_detect, fix: None },
            "A degraded md array keeps running on what is left: one more failed disk and its data is gone. A rebuild or resync has no redundancy until it finishes; a check that finds copies that differ means one of them is wrong. Storage › RAID shows each array and member, takes a failed disk out and adds a new one.")
            .refs(r("", "", "", "", "", "").also("md(4) and the kernel's Documentation/admin-guide/md.rst (degraded, sync_action, mismatch_cnt, dev-*/state); mdadm(8) --detail --test")),
        Check::new("stor-md-monitor", "Something watches the RAID arrays", C::Mounts, Medium,
            Custom { detect: crate::security::extra::md_monitor_detect, fix: Some(crate::security::extra::md_monitor_fix) },
            "mdadm's monitor (mdmonitor.service) reports a failed disk, a degraded array and a finished rebuild. Without it a disk can fail unnoticed until the next one does. On the RHEL family its unit starts only once /etc/mdadm.conf exists, which the package doesn't create; Debian's runs without --syslog and needs MAILADDR or PROGRAM. The fix writes what the unit needs and starts it.")
            .single()
            .refs(r("", "", "", "", "", "").also("mdadm(8) MONITOR MODE (no mail address or alert command: not monitoring); mdadm.conf(5) MAILADDR, PROGRAM; mdmonitor.service ConditionPathExists=/etc/mdadm.conf (Fedora, RHEL family)")),
        Check::new("stor-md-conf", "mdadm.conf names every RAID array", C::Mounts, Low,
            Custom { detect: crate::security::extra::md_conf_detect, fix: Some(crate::security::extra::md_conf_fix) },
            "An array mdadm.conf doesn't name is assembled at boot under whatever name is free (often md127), which breaks what refers to it by name. mdadm --create doesn't add it. The fix appends its ARRAY line (from mdadm --detail --scan); on Debian's family the initramfs carries a copy of the file, so it is rebuilt too.")
            .single()
            .refs(r("", "", "", "", "", "").also("mdadm.conf(5) ARRAY; Debian's mdadm initramfs-tools hook copies mdadm.conf into the initramfs")),
        Check::new("stor-md-scrub", "RAID arrays are checked on a schedule", C::Mounts, Low,
            Custom { detect: crate::security::extra::md_scrub_detect, fix: Some(crate::security::extra::md_scrub_fix) },
            "A periodic check reads every copy of every block, finding a disk's unreadable blocks while the other copies can still rewrite them. Debian's mdadm runs checkarray the first Sunday of the month (unless AUTOCHECK=false), Debian 13 mdcheck timers, the RHEL family raid-check.timer each Sunday (ENABLED=yes in /etc/sysconfig/raid-check).")
            .single()
            .refs(r("", "", "", "", "", "").also("md.rst sync_action check; Debian /etc/cron.d/mdadm (checkarray), mdcheck_start.timer; RHEL family raid-check.timer")),
        // ------------------------------------------------------------------ btrfs
        Check::new("stor-btrfs-errors", "Btrfs devices have no recorded errors", C::Mounts, High,
            Custom { detect: crate::security::extra::btrfs_errors_detect, fix: None },
            "Btrfs counts each device's read, write and flush errors (the disk failing) and the corrupted blocks it found by checksum, and keeps the counts across mounts. A missing device or errors a scrub couldn't repair mean data at risk. Storage › Btrfs shows them by device; once the cause is dealt with (a disk replaced, a scrub that repaired everything), z resets them so that new errors show.")
            .refs(r("", "", "", "", "", "").also("btrfs-device(8) DEVICE STATS; /sys/fs/btrfs/UUID/devinfo/DEVID/error_stats (5.14); btrfs-scrub(8) exit status 3")),
        Check::new("stor-btrfs-space", "Btrfs file systems have room for new chunks", C::Mounts, Medium,
            Custom { detect: crate::security::extra::btrfs_space_detect, fix: None },
            "Btrfs allocates space to data and metadata in chunks. With metadata nearly full and nothing left unallocated, writes fail with \"No space left on device\" while df still shows space; a balance needs unallocated space to work in. Rules of thumb: metadata 90% or data 95% used with under 1 GiB (or a tenth of a small file system) unallocated; on 16 GiB and more, half-empty data chunks with little unallocated.")
            .refs(r("", "", "", "", "", "").also("btrfs-progs troubleshooting index: ENOSPC; btrfs-balance(8) usage filters; btrfs-filesystem(8) usage")),
        Check::new("stor-btrfs-scrub", "Btrfs file systems are scrubbed monthly", C::Mounts, Low,
            Custom { detect: crate::security::extra::btrfs_scrub_detect, fix: Some(crate::security::extra::btrfs_scrub_fix) },
            "A scrub reads every block and checks its checksum, repairing a bad copy from a good one where the profile keeps two. Bad blocks are otherwise found only when read, possibly after the other copy is gone. btrfs-scrub(8): the recommended period is a month. The fix starts a scrub now on each file system that is due.")
            .single()
            .refs(r("", "", "", "", "", "").also("btrfs-scrub(8)")),
        // ------------------------------------------------------------------ backups
        Check::new("stor-backup-jobs", "A scheduled job backs this machine up elsewhere", C::Mounts, Medium,
            Custom { detect: crate::security::extra::backup_jobs_detect, fix: None },
            "A backup is a copy that outlives the machine: on another machine or a network share, or on a disk that is taken elsewhere. Snapshots (snapper, timeshift, btrfs or LVM) live on the disk they protect. Looked for: systemd services and timers and cron entries that run restic, borg, borgmatic, rsnapshot, duplicity, rdiff-backup, backupninja, rclone sync, kopia, btrbk, syncoid or proxmox-backup-client, or that are named backup; and the bacula, bareos, UrBackup and Veeam agents a backup server drives. A machine backed up from outside (a hypervisor's backups, a server that pulls over SSH) has none of these: accept the finding there.")
            .refs(r("", "", "", "", "", "").also("NIST SP 800-53 Rev. 5 CP-9 (System Backup), CP-9(3) (Separate Storage for Critical Information)")),
        Check::new("stor-backup-health", "Backup jobs succeed and run on time", C::Mounts, High,
            Custom { detect: crate::security::extra::backup_health_detect, fix: None },
            "A backup job that fails (a changed password, a full or unreachable repository, a stale lock) or stops running fails silently until a restore is needed. A systemd job's last success and failure come from the journal (systemd's UNIT_SUCCESS and UNIT_FAILURE_RESULT messages); overdue is no success for two runs' time. Cron keeps no result, so a cron job counts as overdue only when cron's log shows no start for that long. Jobs that do nothing for want of configuration count too.")
            .refs(r("", "", "", "", "", "").also("NIST SP 800-53 Rev. 5 CP-9, CP-9(1) (Testing for Reliability and Integrity); systemd sd-messages.h")),
        // ------------------------------------------------------------------ boot
        Check::new("boot-grub-password", "Boot loader password", C::Boot, High,
            Custom { detect: grub_pw_detect, fix: None },
            "Without it, anyone at the console can add init=/bin/sh to the kernel command line and get a root shell.")
            .refs(r("grub2_password, grub2_uefi_password", "1.4.1", "UBTU-24-102000", "1.4.1", "1.4.1", "RHEL-09-212010")),
        Check::new("boot-grub-perms", "grub.cfg readable by root only", C::Boot, Medium,
            Files { paths: &["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"], max: 0o600, groups: &["root"] },
            "The boot configuration can contain the boot loader password hash and reveals the kernel command line.")
            .risk("grub-mkconfig may reset the mode when it regenerates the file; re-run the audit after kernel updates")
            .refs(r("file_permissions_grub2_cfg", "1.4.2", "", "1.4.2", "1.4.2", "")),
        // ------------------------------------------------------------------ updates
        Check::new("upd-auto", "Security updates install automatically", C::Updates, Medium,
            Custom { detect: auto_updates_detect, fix: Some(auto_updates_fix) },
            "Most compromises use known, already-fixed vulnerabilities; automatic security updates close that window without waiting for someone to log in.")
            .refs(r("dnf-automatic_apply_updates, timer_dnf-automatic_enabled", "", "", "", "", "")),
        Check::new("upd-pending-security", "No pending security updates", C::Updates, High,
            Custom { detect: pending_sec_detect, fix: Some(pending_sec_fix) },
            "A published security fix that isn't installed is a documented way in.")
            .risk("package upgrades can restart services and aren't rolled back automatically"),
        Check::new("upd-crypto-policy", "System-wide crypto policy isn't LEGACY", C::Updates, Medium,
            Custom { detect: crypto_policy_detect, fix: Some(crypto_policy_fix) },
            "On the RHEL family, one policy sets the allowed algorithms for SSH, TLS, Kerberos and more; LEGACY re-enables SHA-1 and small keys.")
            .risk("old clients and servers that only speak SHA-1 or small keys can no longer connect")
            .only(RHEL)
            .refs(r("configure_custom_crypto_policy_cis", "", "", "", "1.6.1", "")),
        // ------------------------------------------------------------------ from the CIS and STIG gap analysis (security::extra)
        Check::new("upd-pkg-signatures", "Packages are checked against their signing keys", C::Updates, High,
            Custom { detect: crate::security::extra::pkg_signatures_detect, fix: None },
            "A repository or setting that accepts unsigned packages (dnf gpgcheck=0, apt [trusted=yes] or AllowUnauthenticated, pacman SigLevel Never or Optional) lets anyone on the path, or a compromised mirror, install code as root.")
            .refs(r("ensure_gpgcheck_globally_activated, ensure_gpgcheck_never_disabled, enable_gpgcheck_for_all_repositories, ensure_gpgcheck_local_packages, apt_conf_disallow_unauthenticated", "", "UBTU-24-300001", "", "1.2.1.2", "RHEL-09-214015, RHEL-09-214020, RHEL-09-214025").also("ATT&CK T1195.002; dnf.conf(5); sources.list(5); apt.conf(5); pacman.conf(5)")),
        Check::new("upd-repo-keys", "Repository signing keys are current and limited to their repository", C::Updates, Medium,
            Custom { detect: crate::security::extra::repo_keys_detect, fix: Some(crate::security::extra::repo_keys_fix) },
            "A repository whose keys have all expired stops getting updates, security fixes included, and apt or dnf only says so on refresh. On apt, a third-party key in the global keyring (trusted.gpg, trusted.gpg.d, apt-key) or an entry without Signed-By lets that key sign for any repository, the distribution's archive included. Also flags dnf keys fetched over plain HTTP, and keys rpm trusts that no repository names: rpm checks every package against all its keys, so a key left behind by a repository removed by hand still vouches for any package. Packages › Catalog refreshes the keys of the repositories it set up. The fix, on apt, finds which key signs each such repository from the signed index apt keeps of it, copies that key to /etc/apt/keyrings, adds Signed-By, and removes the global key file once nothing else needs it; on dnf it takes the unnamed keys out of rpm's trust (imported again on rollback).")
            .risk("a repository signed by a key the fix didn't find stops verifying (apt-get update says so; the rollback puts everything back)")
            .single()
            .refs(r("ensure_redhat_gpgkey_installed", "1.2.1.1", "", "1.2.1.1", "1.2.1.1", "RHEL-09-214010").also("ATT&CK T1195.002; sources.list(5) Signed-By; apt-key(8) (deprecated; /etc/apt/keyrings since APT 2.4); dnf.conf(5) gpgkey")),
        Check::new("ssh-keys-audit", "No SSH keys on system or no-login accounts", C::Ssh, High,
            Custom { detect: crate::security::extra::ssh_keys_detect, fix: None },
            "A key on a system account or one with nologin still opens tunnels (ssh -N) unless restrict or a forced command limits it; intruders plant keys where nobody looks (Outlaw/Dota3 adds its own). Also flags authorized_keys2, environment= options, an AuthorizedKeysCommand or AuthorizedPrincipalsCommand others can replace, and, for review, every CA whose certificates let people in without a key on file.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1098.004 (Kaspersky, Elastic: Outlaw); sshd_config(5) AuthorizedKeysFile, AuthorizedKeysCommand, TrustedUserCAKeys; sshd(8) AUTHORIZED_KEYS FILE FORMAT")),
        Check::new("acct-root-path", "root's PATH holds only root's directories", C::Accounts, High,
            Custom { detect: crate::security::extra::root_path_detect, fix: None },
            "A directory in root's PATH that another user can write (or the current directory, an empty entry) lets them plant a program root runs by name.")
            .refs(r("accounts_root_path_dirs_no_write, root_path_no_dot, root_path_all_dirs", "5.4.2.5", "", "5.4.2.5", "5.4.2.5", "").also("ATT&CK T1574.007")),
        Check::new("acct-password-hashes", "Password hashes strong and only in /etc/shadow", C::Accounts, High,
            Custom { detect: crate::security::extra::password_hashes_detect, fix: None },
            "A hash in /etc/passwd is readable by every user; MD5 and DES crypt hashes fall to a GPU quickly. New passwords should get yescrypt or SHA-512 (ENCRYPT_METHOD).")
            .refs(r("accounts_password_all_shadowed, set_password_hashing_algorithm_logindefs, accounts_password_all_shadowed_sha512", "7.2.1, 5.4.1.4", "UBTU-24-400400", "7.2.1, 5.4.1.4", "7.2.1, 5.4.1.4", "RHEL-09-671015, RHEL-09-611140").also("ATT&CK T1003.008, T1110.002; crypt(5)")),
        Check::new("acct-trust-files", "No .rhosts, .shosts, hosts.equiv or piped .forward", C::Accounts, Medium,
            Custom { detect: crate::security::extra::trust_files_detect, fix: None },
            "The rsh-era trust files let hosts in without a password wherever rsh or host-based SSH is on; a .netrc keeps passwords in a file; a .forward with a pipe runs a program on every mail.")
            .refs(r("no_rsh_trust_files, no_forward_files, no_netrc_files, no_host_based_files, no_user_host_based_files", "7.2.10", "", "7.2.10", "7.2.9", "RHEL-09-252070, RHEL-09-252075").also("ATT&CK T1552.001")),
        Check::new("acct-unique-ids", "Every UID, GID and name used once; GID 0 only root's", C::Accounts, Medium,
            Custom { detect: crate::security::extra::unique_ids_detect, fix: None },
            "Two accounts with one UID are the same user to the kernel (a second UID 0 is a second root); a group with GID 0 or an account whose primary group is 0 shares root's group files.")
            .refs(r("account_unique_id, group_unique_id, account_unique_name, group_unique_name, accounts_root_gid_zero, groups_no_zero_gid_except_root", "5.4.2.2-5.4.2.3, 7.2.5-7.2.8", "", "5.4.2.2-5.4.2.3, 7.2.5-7.2.8", "5.4.2.2-5.4.2.3, 7.2.4-7.2.7", "RHEL-09-411030, RHEL-09-411110").also("ATT&CK T1136.001")),
        Check::new("ctr-api-exposed", "Container engine APIs are root's only", C::Services, High,
            Custom { detect: crate::security::extra::container_api_detect, fix: None },
            "Docker's API on TCP without TLS verification is root on the host for anyone who reaches the port: Kinsing, TeamTNT, WatchDog and Commando Cat scan for it. A Docker, containerd or Podman socket others can write is the same for local users.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1610, T1611, T1133; dockerd(8) --tlsverify; CrowdStrike, Trend Micro (Commando Cat), Akamai")),
        Check::new("kernel-userns", "Unprivileged user namespaces restricted", C::Kernel, Medium,
            Custom { detect: crate::security::extra::userns_detect, fix: None },
            "User namespaces give any user CAP_NET_ADMIN and friends inside them, which opens kernel code such as nf_tables: CVE-2024-1086 (in CISA's KEV, used by ransomware) needs exactly that. Restricting them breaks rootless containers, Flatpak and browser sandboxes, so it is a warning to decide on.")
            .refs(r("sysctl_user_max_user_namespaces_no_remediation", "", "", "", "", "RHEL-09-213105").also("KSPP; ATT&CK T1068; Ubuntu apparmor_restrict_unprivileged_userns")),
        Check::new("kernel-cpu-mitigations", "CPU vulnerabilities mitigated, none turned off", C::Kernel, Medium,
            Custom { detect: crate::security::extra::cpu_mitigations_detect, fix: None },
            "The kernel lists every CPU flaw it knows in /sys/devices/system/cpu/vulnerabilities with its state; \"Vulnerable\" means no mitigation is active, and mitigations=off or nopti on the command line turn them off on purpose.")
            .refs(r("grub2_pti_argument", "", "", "", "", "RHEL-09-212050").also("KSPP; Documentation/admin-guide/hw-vuln")),
        Check::new("kernel-usermode-helpers", "The programs the kernel runs as root are root's", C::Kernel, High,
            Custom { detect: crate::security::extra::usermode_helpers_detect, fix: None },
            "The kernel runs core_pattern's pipe target on every crash, the hotplug helper on every device event and poweroff_cmd at shutdown, as root. One that another user can replace, or that doesn't exist where they could create it, is root for them; a hotplug helper is a leftover where systemd-udevd handles events.")
            .refs(r("sysctl_kernel_core_pattern", "", "", "", "", "RHEL-09-213040").also("ATT&CK T1611; core(5); Documentation/admin-guide/sysctl/kernel.rst")),
        Check::new("boot-secure-boot", "Secure Boot on (UEFI)", C::Boot, Medium,
            Custom { detect: crate::security::extra::secure_boot_detect, fix: None },
            "With Secure Boot off, code that runs before the kernel (a bootkit such as ESET's Bootkitty, a patched kernel or initramfs) is never checked; shim's --disable-validation turns the check off while the firmware still says on.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1542.003; UEFI spec (SecureBoot variable); mokutil(1)")),
        Check::new("boot-rescue-auth", "Rescue modes ask for root's password; no debug shell", C::Boot, Medium,
            Custom { detect: crate::security::extra::rescue_auth_detect, fix: None },
            "Emergency and rescue modes are a root shell: they must go through sulogin. debug-shell.service, systemd.debug_shell or init=/bin/sh give one with no password at all; Ctrl-Alt-Del on a server's console reboots it.")
            .refs(r("require_emergency_target_auth, require_singleuser_auth, service_debug-shell_disabled, disable_ctrlaltdel_reboot", "", "UBTU-24-300026", "", "", "RHEL-09-611195, RHEL-09-611200, RHEL-09-211055, RHEL-09-211050").also("systemd-sulogin-shell(8); systemd-debug-generator(8)")),
        // ------------------------------------------------------------------ baselines, second pass (security::baseline)
        Check::new("upd-os-supported", "The release still gets security updates", C::Updates, High,
            Custom { detect: crate::security::baseline::os_supported_detect, fix: None },
            "A release past its end of support gets no more security updates, while the package manager goes on reporting nothing to install. Dates come from os-release's SUPPORT_END (Fedora, AlmaLinux, Rocky), distro-info (Debian, Ubuntu; Debian LTS and Ubuntu Pro ESM count) or Red Hat's life cycle (RHEL); warns 180 days ahead.")
            .refs(r("installed_OS_is_vendor_supported", "", "", "", "", "RHEL-09-211010").also("DISA STIG Ubuntu 22.04 UBTU-22-211000; os-release(5) SUPPORT_END; distro-info-data; access.redhat.com product life cycles")),
        Check::new("upd-reboot-pending", "Installed kernel and library fixes are running", C::Updates, Medium,
            Custom { detect: crate::security::baseline::reboot_detect, fix: None },
            "An updated kernel or C library protects nothing until the machine restarts into it: /run/reboot-required (Debian, Ubuntu), dnf needs-restarting -r (RHEL family), or a running kernel whose modules were removed. Power › Reboot schedules one.")
            .refs(r("", "", "", "", "", "").also("Lynis KRNL-5830; needs-restarting(1)")),
        Check::new("files-system-binaries", "Only root can change system commands and libraries", C::Files, High,
            Custom { detect: crate::security::baseline::sysbin_detect, fix: Some(crate::security::baseline::sysbin_fix) },
            "A command or library in /usr/bin, /usr/sbin, /usr/libexec, /usr/local/bin or the library directories that a group or another account can change is a way to run code as root the next time root uses it. The fix takes group and other write off; ownership is left to you.")
            .risk("a group that installs into these directories on purpose (staff in /usr/local on older Debian) can no longer")
            .single()
            .refs(r("file_permissions_binary_dirs, file_ownership_binary_dirs, file_permissions_library_dirs, file_ownership_library_dirs", "", "", "", "", "RHEL-09-232010, RHEL-09-232015, RHEL-09-232020, RHEL-09-232190, RHEL-09-232200").also("DISA STIG Ubuntu 22.04 UBTU-22-232015, UBTU-22-232020, UBTU-22-232050, UBTU-22-232070")),
        Check::new("acct-home-dotfiles", "Homes and dot files are their owner's alone", C::Accounts, Medium,
            Custom { detect: crate::security::baseline::homes_detect, fix: Some(crate::security::baseline::homes_fix) },
            "A home others can read leaks keys and history; a .bashrc or .profile others can change runs their commands as the owner at the next login. Homes 0750 or tighter and owned by their account, dot files not writable by others, history and .netrc readable by the owner only.")
            .risk("a web server serving ~/public_html, or people reading each other's shared files, lose access")
            .single()
            .refs(r("file_permissions_home_directories, file_permission_user_init_files, accounts_user_dot_user_ownership", "7.2.9, 7.2.10", "", "", "7.2.8, 7.2.9", "RHEL-09-232050")),
        Check::new("acct-inactive", "Dormant passwords lock the account", C::Accounts, Medium,
            Custom { detect: crate::security::baseline::inactive_detect, fix: Some(crate::security::baseline::inactive_fix) },
            "An account whose password expired but never locks stays open to whoever guesses or reuses that password. CIS wants the account locked 45 days or fewer after expiry (the STIGs 35), for new accounts (useradd -D) and existing ones (chage --inactive); the fix sets 35, skipping accounts it would lock at once.")
            .risk("someone whose password expired over 35 days ago is locked out until an admin resets it")
            .single()
            .refs(r("account_disable_post_pw_expiration, accounts_set_post_pw_existing", "5.4.1.5", "", "", "5.4.1.5", "RHEL-09-411050").also("DISA STIG Ubuntu 22.04 UBTU-22-411035")),
        Check::new("acct-shadow-group", "The shadow group is empty; every account's group exists", C::Accounts, Medium,
            Custom { detect: crate::security::baseline::shadow_group_detect, fix: None },
            "Members of the shadow group (Debian family) read every password hash in /etc/shadow, ready for offline cracking. An account whose primary group doesn't exist gets whatever group is created with that number later.")
            .refs(r("ensure_shadow_group_empty, gid_passwd_group_same", "7.2.3, 7.2.4", "", "", "7.2.3", "RHEL-09-411045")),
        Check::new("files-opasswd", "/etc/security/opasswd readable by root only", C::Files, Medium,
            Files { paths: &["/etc/security/opasswd", "/etc/security/opasswd.old"], max: 0o600, groups: &["root"] },
            "pam_pwhistory keeps hashes of old passwords there: people reuse them elsewhere.")
            .refs(r("file_owner_etc_security_opasswd, file_groupowner_etc_security_opasswd, file_permissions_etc_security_opasswd", "7.1.10", "", "", "", "")),
        Check::new("files-shells", "/etc/shells writable by root only", C::Files, Low,
            Files { paths: &["/etc/shells"], max: 0o644, groups: &["root"] },
            "chsh and some FTP and mail servers allow only the shells listed there: whoever can add one decides what counts as a login shell.")
            .refs(r("file_permissions_etc_shells", "7.1.9", "", "", "7.1.9", "")),
        Check::new("svc-mta-local", "The mail server listens on loopback only", C::Services, Medium,
            Custom { detect: crate::security::baseline::mta_detect, fix: Some(crate::security::baseline::mta_fix) },
            "A mail transfer agent that listens on the network (port 25, 465 or 587 beyond 127.0.0.1) can be probed, attacked or misused as a relay; one for local mail needs only loopback, and still sends mail out. The fix sets Postfix's inet_interfaces to loopback-only.")
            .risk("a real mail server stops receiving mail from the network")
            .single()
            .refs(r("postfix_network_listening_disabled, has_nonlocal_mta", "2.1.21", "", "", "2.1.21", "")),
        Check::new("log-audit-immutable", "Audit rules locked until reboot; login UIDs immutable", C::Logging, Medium,
            Custom { detect: crate::security::baseline::audit_immutable_detect, fix: Some(crate::security::baseline::audit_immutable_fix) },
            "Without -e 2 anyone with root can delete the audit rules or stop auditing and leave no trace of it; without --loginuid-immutable a root process can change the login UID the audit trail ties actions to. The fix adds both in a rules.d file for the next boot.")
            .risk("audit rules can then only change with a reboot; containers that run login or sshd inside can't set their login UID")
            .single()
            .refs(r("audit_rules_immutable, audit_rules_immutable_login_uids", "6.2.3.20", "", "", "6.3.3.20", "RHEL-09-654270, RHEL-09-654275")),
        Check::new("kernel-module-lockdown", "Only signed kernel modules load", C::Kernel, Medium,
            Custom { detect: crate::security::baseline::lockdown_detect, fix: None },
            "Kernel rootkits such as Reptile and PUMAKIT arrive as unsigned modules; the rootkit checks see them only once they're in. Lockdown (integrity or confidentiality, often on with Secure Boot), module.sig_enforce=1 or kernel.modules_disabled=1 keeps unsigned ones out.")
            .refs(r("", "", "", "", "", "").also("KSPP (MODULE_SIG_FORCE, the lockdown LSM); kernel-parameters: lockdown=, module.sig_enforce=")),
        Check::new("kernel-io-uring", "io_uring limited to privileged processes", C::Kernel, Low,
            Sysctl { keys: &["kernel.io_uring_disabled"], want: Ge(1), set: "1" },
            "io_uring has been a frequent source of kernel privilege escalations, and a rootkit can work through it without the system calls security tools watch (ARMO's Curing). At 1 only privileged processes and the io_uring_group may use it (kernel 6.6+).")
            .risk("unprivileged programs that use io_uring (some databases, rootless containers, QEMU as a user) fall back or fail")
            .single()
            .refs(r("", "", "", "", "", "").also("Documentation/admin-guide/sysctl/kernel.rst (io_uring_disabled); ARMO, 2025")),
        // ------------------------------------------------------------------ persistence and tampering from real intrusions (security::persist)
        Check::new("auth-pam-stack", "PAM loads only packaged modules and never lets anyone in", C::Integrity, High,
            Custom { detect: crate::security::persist::pam_stack_detect, fix: None },
            "A PAM module is the classic Linux credential backdoor: Plague (2025) and UNC3886's MEDUSA log passwords and accept a master one. A stack can also be opened without any module: with its pam_deny line taken out or jumped over, or pam_permit put first, it accepts any password, so the auth stacks of logins, su and sudo are run through as libpam does. Every module PAM loads must come from a package and from the module directories; pam_exec must run packaged programs.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1556.003; Nextron (Plague, 2025); Mandiant (UNC3886); ESET (Ebury)")),
        Check::new("persist-udev-run", "udev rules run only packaged programs", C::Integrity, High,
            Custom { detect: crate::security::persist::udev_run_detect, fix: None },
            "A udev rule runs as root at every matching device event: sedexp's rule fires on /dev/random at every boot. Rules that run something no package installed, from a temporary or hidden place, through at, or as a background job are flagged.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1546.017; Aon (sedexp, 2024); CISA countermeasure CM0138")),
        Check::new("persist-systemd-units", "Units and generators run only packaged or admin programs", C::Integrity, High,
            Custom { detect: crate::security::persist::units_detect, fix: None },
            "RotaJakiro and UNC3886 persist as systemd services running a binary planted in a system directory. A unit, drop-in or generator, the system's or a user's own, that runs a program in a package directory that no package installed, or anything from a temporary or hidden place, is flagged; an admin's own programs in /usr/local or /opt are fine.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1543.002; 360 Netlab (RotaJakiro); Mandiant (UNC3886)")),
        Check::new("persist-suspicious", "Nothing that starts by itself looks like an intruder's", C::Integrity, High,
            Custom { detect: crate::security::persist::suspicious_detect, fix: None },
            "Cron and at jobs, anacron, periodic scripts, profile.d, the shells' start files of the system and each account, motd scripts, desktop autostart, rc.local, network hooks (ifupdown, NetworkManager, DHCP clients, pppd) and udev in /etc, each shell script read as a shell reads it, to its last line: what runs from a temporary or hidden place, runs what it downloads or decodes, or gives a shell to the network (Kinsing, Rocke, GoldMax). What leaves little doubt fails; what an installer or an administrator does as well, such as running a vendor's script fetched over HTTPS, is for review, with its line.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1053.002, T1053.003, T1546, T1546.004, T1547.013, T1037, T1105, T1059.004")),
        Check::new("log-shell-history", "Shell history is kept", C::Logging, Medium,
            Custom { detect: crate::security::persist::history_detect, fix: None },
            "Intruders turn history off so their commands leave no trail: Plague sets HISTFILE=/dev/null. A history file linked to /dev/null, or HISTFILE, HISTSIZE or HISTFILESIZE emptied in a shell start file, is flagged.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1562.003; Nextron (Plague, 2025)")),
        Check::new("priv-file-caps", "No program has capabilities that amount to root", C::Files, High,
            Custom { detect: crate::security::persist::caps_detect, fix: None },
            "A file capability such as cap_setuid on python is a setuid root shell that the setuid inventory doesn't show. Dangerous capabilities on an interpreter or shell, in a temporary or home directory, or on a file no package installed are flagged; the rest are listed.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1548; capabilities(7); Elastic rule 'Setcap setuid/setgid capability set'")),
        // ------------------------------------------------------------------ integrity
        Check::new("int-aide", "File integrity checking (AIDE)", C::Integrity, High,
            Custom { detect: crate::security::pro::aide_detect, fix: Some(crate::security::pro::aide_fix) },
            "AIDE keeps a database of system file hashes and reports what changed: replaced binaries, new setuid files, edited configuration.")
            .risk("building the first database reads every system file (minutes); after updates run `aide --update`")
            .single()
            .refs(r("package_aide_installed, aide_build_database, aide_periodic_cron_checking", "6.3.1-6.3.3", "", "", "", "RHEL-09-651010-RHEL-09-651035").also("ANSSI-BP-028 R76; Lynis FINT-4350")),
        Check::new("preload-file", "No system-wide preload library (/etc/ld.so.preload)", C::Integrity, High,
            Custom { detect: preload_file_detect, fix: Some(preload_file_fix) },
            "glibc loads every library in /etc/ld.so.preload into every program, setuid ones included. It is the classic userland rootkit spot (TeamTNT, Rocke, Hildegard, HiddenWasp); legitimate uses are rare.")
            .risk("a security agent or memory allocator that relies on the file stops loading into programs started from now on")
            .single()
            .refs(r("", "", "", "", "", "").also("ATT&CK T1574.006; ld.so(8); glibc elf/rtld.c; Elastic rule Modification of Dynamic Linker Preload Shared Object")),
        Check::new("preload-env", "No LD_PRELOAD or LD_AUDIT in login, shell or service settings", C::Integrity, Medium,
            Custom { detect: preload_env_detect, fix: None },
            "A preload set in /etc/environment, a shell startup file, a systemd unit, systemd's manager environment or a user's dotfiles loads into everything started that way. Allocators (jemalloc, tcmalloc) and profilers do this legitimately; a library in a writable place is a hijack.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1574.006 (APT41, Ebury); ld.so(8); systemd.exec(5); pam_env.conf(5)")),
        Check::new("preload-running", "Running programs started with a preload library (inventory)", C::Integrity, Low,
            Custom { detect: preload_running_detect, fix: None },
            "Each process's starting environment (/proc/PID/environ) shows LD_PRELOAD and LD_AUDIT whatever set them, and its memory map shows code running from temporary directories. Needs root to see other users' processes.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1574.006 analytic AN1209; proc_pid_environ(5); proc_pid_maps(5)")),
        Check::new("sudo-ld-env", "sudo doesn't pass LD_PRELOAD to the commands it runs", C::Integrity, High,
            Custom { detect: sudo_env_detect, fix: None },
            "sudo removes loader variables by default. env_keep naming them, Defaults setenv, or a SETENV tag on a rule for specific commands lets a sudo user run their own library as root.")
            .refs(r("", "", "", "", "", "").also("sudoers(5) env_keep, setenv, SETENV; ATT&CK T1574.006, T1548.003")),
        Check::new("ld-search-path", "Only root can add libraries to the search path", C::Integrity, Medium,
            Custom { detect: lib_path_detect, fix: None },
            "ldconfig caches libraries from every directory in /etc/ld.so.conf and its includes. A directory or file there that another user can write lets them replace a library root's programs load.")
            .refs(r("", "", "", "", "", "").also("ldconfig(8); ATT&CK T1574.006; Elastic rule Dynamic Linker Modification (ld.so.conf)")),
        Check::new("hidden-processes", "No processes hidden from /proc listings", C::Integrity, High,
            Custom { detect: hidden_procs_detect, fix: None },
            "A preloaded library that hooks readdir() hides processes from ps and top. This reads /proc twice, through libc and with direct system calls, and also checks for a preloaded library in this program itself.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014, T1574.006 (libprocesshider used by TeamTNT)")),
        // ------------------------------------------------------------------ rootkit scan (sys::rootscan)
        Check::new("rk-proc-mounts", "Nothing is mounted over a process's /proc directory", C::Integrity, High,
            Custom { detect: rk_proc_mounts_detect, fix: None },
            "Mounting an empty directory over /proc/PID hides that process from ps, top and every tool that reads /proc: a hiding trick that needs no kernel module.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1564.013; proc(5)")),
        Check::new("rk-hidden-sockets", "/proc/net and netlink agree on the open sockets", C::Integrity, High,
            Custom { detect: rk_sockets_detect, fix: None },
            "netstat and /proc/net read the kernel's seq_show functions; ss asks over netlink. Reptile, Syslogk and LinkPro hook tcp4_seq_show to hide their port, which then shows in ss and not in /proc/net.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014; AhnLab ASEC (Reptile); Avast (Syslogk); Synacktiv (LinkPro)")),
        Check::new("rk-packet-filters", "No packet socket waits for a magic packet", C::Integrity, High,
            Custom { detect: rk_packet_filters_detect, fix: None },
            "BPFDoor opens a raw packet socket and attaches a classic BPF filter that wakes it on a packet carrying a magic value: no listening port, nothing in netstat. ss -0pb shows the filter's instructions.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1205.002; Trend Micro (BPFDoor filters, 2023); Sandfly; Elastic Security Labs")),
        Check::new("rk-ebpf", "No eBPF program hides from the kernel's list", C::Integrity, High,
            Custom { detect: rk_ebpf_detect, fix: None },
            "LinkPro hooks the bpf system call so its programs drop out of bpftool's list, while the process holding them still shows them in /proc/PID/fdinfo. Also flags its map names and the kernel's warning about bpf_probe_write_user, and lists the programs that trace or steer (security agents load these too).")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014; Synacktiv (LinkPro); Elastic Security Labs; include/uapi/linux/bpf.h")),
        Check::new("rk-ftrace", "No ftrace hook can redirect a system call or listing function", C::Integrity, High,
            Custom { detect: rk_ftrace_detect, fix: None },
            "PUMAKIT, KoviD and Caraxes hook system calls and directory listing through ftrace with IPMODIFY, which the kernel lists in enabled_functions with an I flag. Tracers that only watch are listed for review.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014; Documentation/trace/ftrace.rst; Elastic Security Labs (PUMAKIT)")),
        Check::new("rk-known-files", "No files of known Linux rootkits, no hidden directory entries", C::Integrity, High,
            Custom { detect: rk_files_detect, fix: None },
            "Looks for the paths public reports tie to Reptile, Symbiote, BPFDoor, Syslogk, Mélofée, PUMAKIT, LinkPro, Skidmap and Diamorphine, and compares each system directory's link count with the subdirectories its listing shows: a filldir hook hides names from listings, not from the count.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014, T1564.001; the vendors' reports cited in sys::rootscan")),
        Check::new("rk-taint", "No module was forced into the kernel, none left only a taint message, no taint cleared", C::Integrity, Medium,
            Custom { detect: rk_taint_detect, fix: None },
            "A force-loaded module (taint F) skipped its version and signature checks. A module named in the kernel's taint messages that is no longer loaded was removed, or is hiding from both module lists. A taint letter the kernel log printed and /proc/sys/kernel/tainted lacks was cleared by kernel code: writing the file can only add bits.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1547.006, T1014; admin-guide/tainted-kernels.rst; kernel/module/main.c; proc_taint() (kernel/sysctl.c, kernel/panic.c from 6.17); Singularity reset_tainted.c")),
        Check::new("rk-kernel-log", "The kernel log hasn't been cleared since boot", C::Integrity, Medium,
            Custom { detect: rk_kernel_log_detect, fix: None },
            "dmesg -C moves where dmesg starts reading; the records stay in the ring buffer, and /dev/kmsg read from its start still has them. A log cleared after a module tainted the kernel is an installer covering its tracks.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1070.002; kernel/printk/printk.c (devkmsg_open, SEEK_DATA); util-linux dmesg")),
        Check::new("rk-ebpf-helpers", "No eBPF program can write into a process's memory", C::Integrity, High,
            Custom { detect: rk_ebpf_helpers_detect, fix: None },
            "Reads each loaded eBPF program's instructions and names the helpers it calls: bpf_probe_write_user lets it rewrite what programs read (TripleCross, ebpfkit, boopkit); bpf_override_return and bpf_send_signal block and kill, which enforcing security agents use too. Kernels from 6.14 no longer log a warning for the first.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014; kernel/bpf/syscall.c bpf_insn_prepare_dump(); Datadog Security Labs (eBPF rootkit detection primitives); kernel commit b28573ebfabe")),
        Check::new("rk-kprobes", "No kprobe watches a system call or listing function", C::Integrity, Medium,
            Custom { detect: rk_kprobes_detect, fix: None },
            "Lists the kprobes on system calls, directory listing and /proc functions, and on kallsyms_lookup_name, which modules probe to find unexported functions since kernel 5.7. Tracers and security agents put kprobes on these too: each is for review.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014; kernel/kprobes.c; Documentation/trace/kprobes.rst")),
        Check::new("rk-hidden-modules", "Every module with code in the kernel is in the module list", C::Integrity, High,
            Custom { detect: rk_hidden_modules_detect, fix: None },
            "ftrace names the module each traceable function belongs to by the kernel's module tree; lsmod and /proc/modules walk the module list. A module that unlinked itself from the list (Diamorphine, Reptile) still shows in ftrace's.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014; kernel/trace/ftrace.c; kernel/module/tree_lookup.c")),
        Check::new("rk-mount-ns", "No mount hides a process or replaces a program, in any namespace", C::Integrity, High,
            Custom { detect: rk_mount_ns_detect, fix: None },
            "Reads the mounts of every mount namespace: a mount over /proc/PID hides that process there, and a file mounted over ps, ss or a library replaces it while its package's file stays intact.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1564.013, T1036.005; proc_pid_mountinfo(5)")),
        Check::new("rk-loader", "The dynamic loader isn't patched, and core programs use it", C::Integrity, High,
            Custom { detect: rk_loader_detect, fix: None },
            "OrBit patches glibc's loader so it reads its preload list from the attacker's file instead of /etc/ld.so.preload, where no preload check looks. Also checks that the shell and the tools an investigator runs start with the same loader.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1574.006; Intezer and Stormshield (OrBit); elf(5) PT_INTERP")),
        Check::new("rk-login-records", "Login records aren't blanked or cut", C::Integrity, Medium,
            Custom { detect: rk_login_records_detect, fix: None },
            "wtmp and btmp are written a whole 384-byte record at a time: a blank record between real ones, a file that isn't whole records, or a login dated in the future is a log cleaner's or forger's work (or a wrong clock).")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1070.002, T1070.006; utmp(5); glibc bits/utmp.h")),
        Check::new("rk-netns-sockets", "Every network namespace's /proc/net agrees with netlink", C::Integrity, High,
            Custom { detect: rk_netns_sockets_detect, fix: None },
            "The hidden-socket comparison, inside each other network namespace (containers): /proc/PID/net read directly against ss run in that namespace with nsenter. A seq_show hook hides a container's socket from both the container's tools and the host's.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014; proc(5) /proc/PID/net; nsenter(1)")),
        Check::new("rk-nf-hooks", "Every netfilter hook belongs to a listed module", C::Integrity, High,
            Custom { detect: rk_nf_hooks_detect, fix: None },
            "nft list hooks names the function at each netfilter hook and the module it is in. A module that took itself off the module list but still hooks packets is how kernel backdoors wait for a magic packet.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1014, T1205; nft(8) list hooks")),
        Check::new("rk-io-uring", "Programs using io_uring are packaged ones", C::Integrity, Low,
            Custom { detect: rk_io_uring_detect, fix: None },
            "System calls made through io_uring skip the hooks many syscall-watching tools rely on (ARMO's Curing). Lists the programs holding an io_uring instance; one no package installed is for review.")
            .refs(r("", "", "", "", "", "").also("ARMO (Curing, 2025); io_uring(7)")),
        Check::new("rk-nss", "Every NSS module is a package's", C::Integrity, High,
            Custom { detect: rk_nss_detect, fix: None },
            "Programs load the NSS modules nsswitch.conf names for every user, group and host lookup: sshd, sudo and login among them, as root. A module no package installed is a credential hook and a backdoor.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1556; nsswitch.conf(5); glibc nss/nss_module.c; no public in-the-wild report: a threat-model check")),
        Check::new("rk-polkit", "No polkit rule lets anyone act as root without a password", C::Integrity, High,
            Custom { detect: rk_polkit_detect, fix: None },
            "A rules.d file no package installed that returns polkit.Result.YES with no condition on the user, or a .pkla saying yes for unix-user:*, lets anyone manage services, mount disks or run pkexec without authenticating. Grants to some users in such files are for review; a package's own rules are its vendor's policy.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1548; polkit(8); pklocalauthority(8); Elastic Security Labs, The Grand Finale on Linux Persistence")),
        Check::new("rk-dbus", "Every D-Bus system service and NetworkManager dispatcher script is a package's", C::Integrity, Medium,
            Custom { detect: rk_dbus_detect, fix: None },
            "D-Bus starts a system service as root (or its User=) on the first message to its name; NetworkManager runs its dispatcher scripts as root on every network change. A file no package installed, or a service that starts a program from a temporary or hidden directory, is persistence that fires on its own.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1543, T1546; D-Bus specification (system services); Elastic Security Labs, The Grand Finale on Linux Persistence")),
        Check::new("rk-boot-chain", "The kernel starts the usual first program; boot hooks are packages'", C::Integrity, High,
            Custom { detect: rk_boot_chain_detect, fix: None },
            "init= or rdinit= on the kernel command line or in GRUB's defaults pointing elsewhere than the system's init runs that program first, as root, every boot. grub.d scripts, initramfs-tools hooks and scripts and dracut modules no package installed run as root when the boot files are built, and in the initramfs.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1542, T1037; kernel-parameters.txt (init=, rdinit=); init/main.c; Elastic Security Labs, The Grand Finale on Linux Persistence (GRUB, dracut)")),
        Check::new("rk-unpackaged", "Every program in the system's directories is a package's", C::Integrity, Medium,
            Custom { detect: rk_unpackaged_detect, fix: None },
            "Regular files in /usr/bin, /usr/sbin, /bin and /sbin that no package installed are for review; one that is set-user-ID, or whose modification time was set back before it was created (statx birth time), is an alert.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1036.005, T1070.006, T1548.001; statx(2)")),
        Check::new("rk-hooks", "Hooks that run on their own are packages'", C::Integrity, Medium,
            Custom { detect: rk_hooks_detect, fix: None },
            "Package managers, logrotate, sleep and shutdown, every start of Python (.pth import lines, sitecustomize) and sudo's plugins run code as root without a cron job or a unit. A command there with the shape of an intruder's, or one that runs a program no package installed from a package directory, is an alert; a hook no package or pip brought is for review.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1546.016, T1546.018, T1556; apt.conf(5), dpkg(1), alpm-hooks(5), logrotate(8), sudo.conf(5)")),
        Check::new("rk-masquerade", "No process disguises what it runs", C::Integrity, High,
            Custom { detect: rk_masquerade_detect, fix: None },
            "A process named like a kernel thread, one of BPFDoor's ten disguises, an argv[0] that names another file than the one running, a program run from memory, a temporary or dotted directory or a deleted file, or started through the loader directly.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1036.004, T1036.005, T1620, T1564.001; Sandfly Security (BPFDoor); Elastic Security Labs")),
        Check::new("rk-immutable", "Persistence files aren't locked with chattr", C::Integrity, Low,
            Custom { detect: rk_immutable_detect, fix: None },
            "An immutable or append-only cron job, key file or startup script can't be changed or removed, by root either, until the flag is cleared: miners and TeamTNT lock their persistence this way.")
            .refs(r("", "", "", "", "", "").also("ATT&CK T1222.002; chattr(1)")),
    ]
}

/// The catalog's own invariants.
#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    /// Ids are unique, lower-case words with hyphens (they are typed on the command line), every
    /// check says why it matters, and nothing was lost by accident (at least 80 checks).
    #[test]
    fn ids_are_unique_and_documented() {
        let all = super::all();
        let mut ids = HashSet::new();
        for c in &all {
            assert!(ids.insert(c.id), "duplicate id {}", c.id);
            assert!(!c.why.is_empty(), "{} has no rationale", c.id);
            assert!(c.id.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-'), "{}", c.id);
        }
        assert!(all.len() >= 80, "catalog has {} checks", all.len());
    }
}
