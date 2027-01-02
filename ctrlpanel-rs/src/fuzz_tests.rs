// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Randomized input tests: every parser and every reader of system files gets text built from
//! the fragments real files contain plus the ones that break naive code (multi-byte characters
//! at the end of a line, unterminated quotes, CRLF, NUL, escape sequences, empty fields). None of
//! them may panic. The generator is seeded, so a failure names the seed that reproduces it.

use crate::distro::Family;
use crate::fsys::Root;
use crate::sys::startup as st;

/// CTRLPANEL_FUZZ_SCALE=20 cargo test fuzz runs twenty times as many cases.
pub(crate) fn scale() -> u64 {
    std::env::var("CTRLPANEL_FUZZ_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1).max(1)
}

/// A small, seeded pseudo-random generator: the same seed always gives the same cases, with
/// no dependency on a crate.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    /// The next 64 random bits (Vigna's xorshift64*). A zero state would stay zero, which is why
    /// every seed is made odd.
    pub(crate) fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// A number below `n` (n must not be 0; the modulo bias doesn't matter here).
    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    /// One of the fragments.
    fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[self.below(v.len())]
    }
}

/// The building blocks of random text: keys and markers from the files the parsers read, and
/// the characters that trip up naive code.
const FRAGMENTS: &[&str] = &[
    "GRUB_DEFAULT=", "GRUB_CMDLINE_LINUX_DEFAULT=", "GRUB_TIMEOUT=", "saved_entry=", "menuentry ", "submenu ", "$menuentry_id_option ",
    "PASS_MAX_DAYS", "UMASK", "Port ", "PermitRootLogin ", "Include ", "Match ", "Defaults ", "@includedir ", "kernel.", "net.ipv4.",
    "[Unit]", "[Install]", "[Service]", "[Container]", "[Desktop Entry]", "WantedBy=", "Description=", "ServiceName=", "DefaultInstance=",
    "Hidden=", "Exec=", "Name=", "OnlyShowIn=", "X-GNOME-Autostart-enabled=", "lxc.start.auto", "lxc.group", "lxc.start.order", "onboot:",
    "startup:", "name:", "hostname:", "vm:", "ct:", "state ", "<name>", "</name>", "@reboot", "*/5", "* * * * *", "run-parts", "@monthly",
    "@ yearly", "#ctrlpanel-off# ", "#", "=", " = ", ":", ",", ";", "{", "}", ">", "'", "\"", "`", "$", "\\", "\t", " ", "  ", "\n", "\r\n",
    "\r", "\0", "\x1b[31m", "é", "日本", "🙂", "\u{200b}", "\u{202e}", "a", "Z", "0", "1", "9", "-1", "99999999999999999999", "0x10", ".", "..",
    "/", "/etc/x", "~", "%i", "ssh.service", "foo@bar.service", "a0000101b2c3d4", "{", "}", "export ", "if ", "fi", "<<", "marcinDELIMITER",
    // Punctuation the fragments above lack, and pieces of /proc, auth logs, passwd/shadow,
    // mountinfo, journal JSON and shell init files.
    "(", ")", "[", "]", "!", "?", "&", "|", "+", "*", "%", "@", "^", "<", "Failed password for ", "invalid user ", "Invalid user ",
    "authentication failure", " from ", "TMOUT=", "readonly ", "root:x:0:0:", ":/bin/bash", "$6$", "$y$", "!!", " - ", "\\040", "\\0",
    "shared:1", "master:2", "{\"", "\":", "[{", "}]", "true", "false", "null", "1 (", ") S ", "Cap", "0000003fffffffff", "MESSAGE",
    // netplan YAML, .network files, interfaces(5) stanzas, nmcli terse output
    "network:", "  ethernets:", "    eth0:", "      addresses:", "      - ", "- to: default", "  via: ", "dhcp4: true", "[Network]", "[Match]",
    "Address=", "Gateway=", "DNS=", "DHCP=", "MTUBytes=", "iface ", "auto ", "allow-hotplug ", "inet ", "static", "dhcp", "    address ",
    "    netmask 255.255.255.0", "gateway ", "source ", "source-directory ", "192.0.2.10/24", "10.0.0.1", "2001:db8::1/64", "\\:",
];

/// Up to `max` random fragments joined together.
fn text(r: &mut Rng, max: usize) -> String {
    let n = r.below(max);
    (0..n).map(|_| r.pick(FRAGMENTS)).collect()
}

/// Every parser, on 4000 random texts (times CTRLPANEL_FUZZ_SCALE).
#[test]
fn parsers_never_panic() {
    for seed in 1..=4000 * scale() {
        // spread the seeds over the state space (the golden-ratio constant), made odd
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        // cargo test shows a failing test's output: the last seed printed is the one to reproduce
        eprintln!("seed {seed}");
        let t = text(&mut r, 40);
        let k = text(&mut r, 3);
        let _ = crate::util::sanitize(&t);
        let _ = crate::util::sanitize_lines(&t);
        let _ = crate::util::ellipsize(&t, r.below(20));
        let _ = crate::distro::parse(&t);
        let _ = crate::sys::systemd::parse_entry(&t);
        let _ = crate::sys::storage::parse_mountinfo(&t, seed % 2 == 0);
        let _ = crate::sys::proc::parse_stat(&t);
        let _ = crate::sys::proc::unix_sockets(&t);
        let _ = crate::sys::proc::decode_caps(&t);
        let _ = crate::sys::users::parse_passwd(&t);
        let _ = crate::sys::users::parse_failed(&t);
        let _ = crate::sys::users::password_state(&t);
        for f in [Family::Debian, Family::Rhel, Family::Arch, Family::Other] {
            let _ = crate::sys::packages::parse_installed(f, &t);
        }
        let _ = crate::sys::packages::parse_apt_upgradable(&t);
        let _ = crate::cleanup::parse_size(&t);
        let _ = crate::cleanup::is_rotated(&t);
        let _ = crate::security::parse_num(&t);
        let _ = crate::security::glob_match(&k, &t);
        let _ = crate::engine::diff(&t, &text(&mut r, 40));
        let _ = st::shell_var(&t, &k);
        let _ = st::set_shell_var(&t, "GRUB_CMDLINE_LINUX_DEFAULT", &k, seed % 2 == 0);
        let _ = st::grubenv_value(&t, "saved_entry");
        let _ = st::parse_grubby_info(&t);
        let _ = st::parse_pbt_kernels(&t);
        let menu = st::grub_menu(&t);
        let _ = st::grub_default_index(&t, &k);
        let _ = st::grub_default_index(&t, &r.below(menu.len() + 2).to_string());
        let _ = st::valid_param(&k);
        let _ = st::edit_params(&t, &k, seed % 2 == 0);
        let _ = st::parse_anacrontab(&t);
        let _ = st::parse_at_name(&k);
        let _ = st::at_commands(&t);
        let _ = st::parse_desktop(&t);
        let _ = st::set_desktop_enabled(&t, seed % 2 == 0);
        let _ = st::parse_modules(&t);
        for c in st::parse_crontab(&t, seed % 2 == 0, "root") {
            let _ = st::toggle_cron_line(&t, &c.hash, !c.enabled);
        }
        let _ = st::describe_schedule(&t);
        let _ = st::toggle_cron_line(&t, &k, seed % 2 == 0);
        let _ = st::install_keys(&t);
        let _ = st::expected_links(&k, &st::install_keys(&t));
        let _ = st::parse_unit_files(&t);
        let _ = st::unit_description(&t);
        let _ = st::parse_duration(&t);
        let _ = st::parse_blame(&t);
        let _ = st::parse_chain(&t);
        let _ = st::boot_risk(&k);
        let _ = st::pve_config(&t);
        let _ = st::pve_ha_resources(&t);
        let _ = st::valid_startup_spec(&k);
        let _ = st::lxc_key(&t, "lxc.start.auto");
        let _ = st::set_lxc_key(&t, "lxc.start.auto", &k);
        let _ = st::lxc_keys(&t, "lxc.group");
        let _ = st::domain_name(&t);
        let _ = st::quadlet_service(&k);
        let _ = st::quadlet_install(&t);
        let _ = st::set_quadlet_enabled(&t, seed % 2 == 0);
        let _ = st::run_parts_name(&k);
        let _ = st::run_parts_lsb_name(&k);
        let _ = st::key_bool(&k);
        let _ = crate::sys::systemd::valid_unit(&k);
        let _ = crate::sys::systemd::valid_hostname(&k);
        for kind in [st::GuestKind::Incus, st::GuestKind::Lxd] {
            let _ = st::parse_incus(&t, kind);
        }
        for kind in [st::GuestKind::Docker, st::GuestKind::Podman] {
            let _ = st::parse_container_inspect(&t, kind, st::PodmanBoot::ShouldStartOnBoot);
        }
        let _ = crate::sys::preload::parse_preload(&t);
        let _ = crate::sys::preload::ld_var(&t);
        let _ = crate::sys::preload::secure_exec(t.as_bytes());
        for l in t.lines() {
            let _ = crate::sys::preload::map_line(l);
        }
        let _ = crate::sys::modules::classify(&t);
        let _ = crate::sys::modules::cmdline_blocks(&t);
        let _ = crate::sys::modules::parse_modinfo(&t);
        let _ = crate::sys::apps::parse_exec(&t);
        let _ = crate::sys::apps::secret(&k);
        use crate::sys::manage as mg;
        let _ = mg::fstab(&t, &Default::default());
        let _ = mg::ufw_rules(&t);
        let _ = mg::firewalld_rules(&k, &k, &t);
        for tool in ["ufw", "firewalld"] {
            let f: Vec<String> = (0..4).map(|_| text(&mut r, 3)).collect();
            if let Ok(rule) = mg::fw_rule(tool, &f[0], &f[1], &f[2], &f[3]) {
                let _ = crate::sys::firewall::ufw_change(&crate::security::Ctx::fake(Root::default(), Family::Debian, &[]), &mg::ufw_rules(&t), std::slice::from_ref(&rule), std::slice::from_ref(&rule), seed % 2 == 0);
            }
        }
        let _ = mg::valid_name(&k);
        let _ = mg::valid_package(&k);
        use crate::sys::ifaces as nf;
        let y = nf::yaml(&t);
        let _ = y.flow();
        let _ = nf::terse(&t);
        let c = nf::nd_cfg(&t);
        let _ = nf::nd_rewrite(&t, &c);
        let _ = nf::cidr4(&k);
        let fields: Vec<String> = (0..5).map(|_| text(&mut r, 4)).collect();
        if let Ok(c2) = nf::Cfg::parse(&fields[0], &fields[1], &fields[2], &fields[3], &fields[4]) {
            let _ = nf::gateway_outside(&c2);
            let _ = nf::nd_rewrite(&t, &c2);
        }
    }
}

/// The container and the unit in a cgroup path: real lines cut at every length, and lines made of what the engines'
/// paths are made of. A cut ID is no container, and a name that comes out can be printed.
#[test]
fn cgroup_paths_never_panic() {
    use crate::sys::who::{container_of, unit_of};
    let id = "3f2a91c04b7e".repeat(5) + "3f2a";
    let pod = "0f8b9d6e_1c2d_4e5f_8a9b_001122334455";
    let real = [
        format!("0::/system.slice/docker-{id}.scope"),
        format!("12:cpu,cpuacct:/docker/{id}"),
        format!("0::/machine.slice/libpod-{id}.scope/container"),
        format!("11:devices:/system.slice/containerd.service/kubepods-besteffort-pod{pod}.slice:cri-containerd:{id}"),
        format!("0::/kubepods.slice/kubepods-pod{pod}.slice/crio-{id}.scope (deleted)"),
        "0::/lxc.payload.wéb/init.scope".to_string(),
        r"0::/machine.slice/machine-lxc\x2d12345\x2ddemo.scope".to_string(),
        r"0::/machine.slice/systemd-nspawn@deb\x2d13.service/payload".to_string(),
    ];
    for l in &real {
        assert!(container_of(l).is_some(), "{l}");
        for n in (0..l.len()).filter(|n| l.is_char_boundary(*n)) {
            for part in [&l[..n], &l[n..]] {
                unit_of(part);
                if let Some((engine, i)) = container_of(part) {
                    assert!(matches!(engine, "lxc" | "nspawn" | "kubernetes") || i == id, "{part}: {engine} {i}");
                }
            }
        }
    }
    let words = [
        "0::", "1:name=systemd:", "99999999999999999999:", ":", "::", "/", "//", "/../", "\n", "docker", "docker-", "libpod-", "libpod-payload-", "libpod-conmon-", "cri-containerd-", ":cri-containerd:", "crio-", "crio-conmon-", "nerdctl-",
        "kubepods", "kubepods.slice", "kubepods-burstable-pod", "pod", "lxc", "lxc.payload", "lxc.payload.", "lxc.monitor.", "machine.slice/", "machine-", "systemd-nspawn@", ".service", ".scope", ".slice", ".libvirt-lxc", "lxc-1-", "qemu-1-", "payload", "supervisor",
        "\\x2d", "\\x", "\\xg1", "\\xff", "\\x1b", "user@1000.service", "user@99999999999.service", " (deleted)", "é", "日", "\0", "\x1b[2J", "\u{202e}", "-", "@", "a", &id, &id[1..], pod,
    ];
    for seed in 1..=4000 * scale() {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        eprintln!("seed {seed}");
        let l: String = (0..r.below(12)).map(|_| if r.below(4) == 0 { "/" } else { r.pick(&words) }).collect();
        for t in [l, text(&mut r, 20)] {
            let unit = unit_of(&t);
            assert_eq!(crate::util::sanitize(&unit), unit, "{t:?}");
            if let Some((engine, i)) = container_of(&t) {
                assert!(["docker", "podman", "containerd", "cri-o", "lxc", "nspawn", "kubernetes"].contains(&engine) && !i.is_empty(), "{t:?}");
                assert_eq!(crate::util::sanitize(&i), i, "{t:?}");
            }
        }
    }
}

/// JSON shaped like the real output, with random values in every field.
#[test]
fn container_json_never_panics() {
    let vals = ["null", "true", "false", "0", "-1", "1.5", "\"\"", "\"x\"", "\"é🙂\"", "[]", "{}", "\"0001-01-01T00:00:00Z\"", "18446744073709551616"];
    for seed in 1..=2000 * scale() {
        let mut r = Rng(seed | 1);
        let mut v = || vals[r.below(vals.len())];
        let docker = format!(
            r#"[{{"Name":{},"Id":{},"State":{{"Status":{},"Running":{},"Restarting":{},"StartedAt":{},"StoppedByUser":{}}},"Config":{{"Image":{}}},"HostConfig":{{"RestartPolicy":{{"Name":{},"MaximumRetryCount":{}}}}}}}]"#,
            v(), v(), v(), v(), v(), v(), v(), v(), v(), v()
        );
        let incus = format!(r#"[{{"name":{},"project":{},"status":{},"config":{{"boot.autostart":{},"boot.autostart.priority":{}}}}}]"#, v(), v(), v(), v(), v());
        for kind in [st::GuestKind::Docker, st::GuestKind::Podman] {
            for g in st::parse_container_inspect(&docker, kind, st::PodmanBoot::AlwaysOnly) {
                let _ = st::guest_plan(&Root::default(), &g, true);
                let _ = st::guest_plan(&Root::default(), &g, false);
            }
        }
        for g in st::parse_incus(&incus, st::GuestKind::Incus) {
            let _ = st::guest_plan(&Root::default(), &g, !g.autostart);
        }
    }
}

/// Every file the readers look at, filled with random text in the tree test.
const FILES: &[&str] = &[
    "/etc/os-release", "/etc/default/grub", "/etc/default/grub.d/50-x.cfg", "/boot/grub/grub.cfg", "/boot/grub/grubenv", "/boot/grub2/grub.cfg",
    "/etc/kernel/cmdline", "/etc/crontab", "/etc/cron.d/x", "/var/spool/cron/crontabs/root", "/etc/anacrontab", "/etc/modules-load.d/x.conf",
    "/etc/modules", "/etc/xdg/autostart/x.desktop", "/etc/profile.d/x.sh", "/etc/rc.local", "/etc/ssh/sshrc", "/etc/udev/rules.d/90-x.rules",
    "/etc/ld.so.preload", "/etc/update-motd.d/50-x", "/etc/network/if-up.d/x", "/etc/network/interfaces", "/etc/network/interfaces.d/x",
    "/etc/network/interfaces.new", "/etc/systemd/network/50-x.network", "/etc/netplan/50-x.yaml", "/etc/pve/qemu-server/100.conf", "/etc/pve/lxc/101.conf",
    "/etc/pve/ha/resources.cfg", "/var/lib/lxc/c1/config", "/etc/lxc/lxc.conf", "/etc/default/lxc", "/etc/libvirt/qemu/vm.xml",
    "/etc/containers/systemd/x.container", "/etc/containers/systemd/x.container.d/10.conf", "/etc/systemd/system/x.service",
    "/etc/systemd/system/multi-user.target.wants/x.service", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/login.defs", "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d/10.conf", "/etc/sudoers", "/etc/sudoers-rs", "/etc/sudoers.d/x", "/etc/sudo.conf", "/etc/doas.conf", "/etc/pam.d/sshd", "/etc/pam.d/common-auth", "/etc/logrotate.d/x", "/etc/sysctl.conf", "/etc/sysctl.d/90-x.conf", "/etc/fstab",
    "/etc/systemd/journald.conf", "/etc/security/limits.conf", "/etc/audit/rules.d/x.rules", "/etc/modprobe.d/x.conf", "/etc/default/libvirt-guests",
    "/var/spool/cron/atjobs/a0000101b2c3d4", "/var/lib/systemd/linger/alice", "/etc/systemd/user/default.target.wants/x.service",
    // loader and module readers
    "/etc/environment", "/etc/security/pam_env.conf", "/etc/ld.so.conf", "/etc/ld.so.conf.d/x.conf", "/etc/systemd/system.conf",
    "/usr/lib/systemd/system/y.service", "/etc/systemd/system/y.service.d/override.conf", "/root/.bashrc", "/home/u/.profile",
    "/proc/1/environ", "/proc/1/maps", "/proc/1/status", "/proc/1/comm", "/proc/1/auxv", "/proc/modules", "/proc/cmdline",
    "/proc/sys/kernel/modprobe", "/proc/sys/kernel/tainted", "/sys/module/x/initstate", "/sys/module/x/taint",
    "/lib/modules/k/modules.dep", "/lib/modules/k/modules.builtin", "/usr/lib/modprobe.d/y.conf",
];

/// Whole readers and plan builders against file trees full of random content.
#[test]
fn readers_and_plans_never_panic_on_random_trees() {
    let catalog = crate::security::catalog::all();
    for seed in 1..=120 * scale() {
        // another odd constant, so these trees don't repeat the texts of the first test
        let mut r = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        eprintln!("tree seed {seed}");
        let mut files: Vec<(&str, String)> = Vec::new();
        for f in FILES {
            // each file is there three times in four, so missing files get exercised too
            if r.below(4) != 0 {
                files.push((f, text(&mut r, 60)));
            }
        }
        let refs: Vec<(&str, &str)> = files.iter().map(|(f, c)| (*f, c.as_str())).collect();
        let root = crate::sys::startup::testutil::tree(&format!("fuzz{seed}"), &refs);
        for fam in [Family::Debian, Family::Rhel, Family::Arch, Family::Other] {
            let items: Vec<st::Item> = st::autostart_items(&root, fam).into_iter().chain(st::scheduled_items(&root, fam)).collect();
            for it in &items {
                let _ = st::toggle_plan(&root, it, !it.enabled);
            }
            let (guests, _) = st::guests(&root);
            for g in &guests {
                let _ = st::guest_plan(&root, g, !g.autostart);
                let _ = st::order_plan(&root, g, "3");
            }
            let b = st::boot_info(&root, fam);
            let e = st::boot_entries(&root, fam, &b);
            let _ = st::default_entry_plan(&root, fam, &e, &b, "1");
            let _ = st::param_plan(&root, fam, &b, "quiet", seed % 2 == 0);
            let _ = st::timeout_plan(&root, fam, &b, "3");
            let ctx = crate::security::Ctx::fake(root.clone(), fam, &[]);
            let _ = crate::security::audit(&ctx, &catalog);
        }
        let env = text(&mut r, 20);
        let _ = crate::sys::preload::scan(&root, Some(&env));
        // a release that names the random module tree half the time
        if seed % 2 == 0 {
            let _ = std::fs::write(root.p("/proc/sys/kernel/osrelease"), "k\n");
        }
        let _ = crate::sys::modules::inventory(&root);
        // interface discovery and every plan, on the random tree (ifupdown files, .network files)
        let ctx = crate::security::Ctx::fake(root.clone(), Family::Debian, &[("ifquery --state", 0, "eth0=eth0\n"), ("ifup", 0, ""), ("systemd-run", 0, "")]);
        let net = crate::sys::ifaces::discover(&ctx, &["eth0".to_string(), "lo".to_string(), "x".to_string()]);
        for i in &net.ifaces {
            let c = crate::sys::ifaces::Cfg { dhcp: seed % 2 == 0, addrs: if seed % 2 == 0 { vec![] } else { vec!["192.0.2.9/24".into()] }, ..Default::default() };
            let _ = crate::sys::ifaces::set_plan(&ctx, &net, i, &c, Some("eth0"));
            let _ = crate::sys::ifaces::add_plan(&ctx, &net, i, &c, None);
            let _ = crate::sys::ifaces::remove_plan(&ctx, &net, i, None);
            let _ = crate::sys::ifaces::edit_target(&ctx, i);
            let _ = crate::sys::ifaces::edit_plan(&ctx, &net, i, "/etc/network/interfaces", &text(&mut r, 10), true, None);
            let _ = crate::sys::ifaces::updown_plan(&net, i, seed % 3 == 0, None);
        }
        // account, fstab and package plans on the random tree
        let ctx = crate::security::Ctx::fake(root.clone(), Family::Debian, &[("findmnt --verify", 1, &text(&mut r, 8)), ("apt-get", 0, ""), ("systemctl", 0, "")]);
        use crate::sys::manage as mg;
        let name = text(&mut r, 3);
        let _ = mg::add_user(&ctx, &name, &text(&mut r, 3), "/bin/sh", &text(&mut r, 3), seed % 2 == 0);
        let _ = mg::delete_user(&ctx, &name);
        let _ = mg::set_groups(&ctx, &name, &text(&mut r, 3));
        let _ = mg::set_shell(&ctx, &name, &text(&mut r, 2));
        let _ = mg::delete_group(&ctx, &name);
        let fs = ctx.file("/etc/fstab").unwrap_or_default();
        for e in mg::fstab(&fs, &Default::default()) {
            let _ = mg::fstab_remove(&ctx, &e);
            let _ = mg::mount_toggle(&e);
        }
        let _ = mg::fstab_add(&ctx, &text(&mut r, 2), &text(&mut r, 2), &text(&mut r, 2), &text(&mut r, 2), true);
        let _ = mg::install(&ctx, &name);
        let _ = std::fs::remove_dir_all(&root.0);
    }
}

/// Packets: the capture decoders, the link layers of capture files, the filter parser and the
/// pcap and pcapng readers get valid packets with bytes flipped, cut short or grown, and plain
/// noise. Bytes from the network are chosen by whoever sent them. A process without rights reads them, and
/// still nothing may panic, loop or allocate what a length field claims.
#[test]
fn packets_and_capture_files() {
    use crate::sys::decode::{Packet, decode, from_link, head, hexdump, is_arp};
    use crate::sys::{capwire, netcap as nc};
    // the head of a packet says what its decoding does
    use crate::sys::decode::tests::agree;
    let ip = |proto: u8, l4: Vec<u8>| -> Vec<u8> {
        let t = (20 + l4.len()) as u16;
        [vec![0x45, 0, (t >> 8) as u8, t as u8, 0, 1, 0x40, 0, 64, proto, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1], l4].concat()
    };
    let udp = |sp: u16, dp: u16, p: &[u8]| [sp.to_be_bytes().to_vec(), dp.to_be_bytes().to_vec(), ((8 + p.len()) as u16).to_be_bytes().to_vec(), vec![0, 0], p.to_vec()].concat();
    let tcp = |sp: u16, dp: u16, p: &[u8]| [sp.to_be_bytes().to_vec(), dp.to_be_bytes().to_vec(), vec![0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0], p.to_vec()].concat();
    let dns = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 16, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];
    let mut bootp = vec![0u8; 240];
    bootp[0] = 1;
    bootp[2] = 6;
    bootp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    bootp.extend_from_slice(&[53, 1, 1, 12, 3, b'a', b'b', b'c', 255]);
    let hello = {
        let sni = [vec![0, 0, 12, 0, 10, 0, 0, 7], b"x.local".to_vec()].concat();
        let exts = [sni, vec![0, 16, 0, 5, 0, 3, 2, b'h', b'2'], vec![0, 43, 0, 3, 2, 3, 4]].concat();
        let body = [vec![3, 3], vec![1; 32], vec![0, 0, 2, 0x13, 1, 1, 0], (exts.len() as u16).to_be_bytes().to_vec(), exts].concat();
        let hs = [vec![1, 0], (body.len() as u16).to_be_bytes().to_vec(), body].concat();
        [vec![22, 3, 1], (hs.len() as u16).to_be_bytes().to_vec(), hs].concat()
    };
    let seeds: Vec<(u16, Vec<u8>)> = vec![
        (0x0800, ip(17, udp(53, 4000, &dns))),
        (0x0800, ip(6, tcp(53, 4000, &[(dns.len() >> 8) as u8, dns.len() as u8].iter().copied().chain(dns.iter().copied()).collect::<Vec<u8>>()))),
        (0x0800, ip(17, udp(68, 67, &bootp))),
        (0x0800, ip(6, tcp(5000, 443, &hello))),
        (0x0800, ip(6, tcp(5000, 80, b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: b\r\n\r\n"))),
        (0x0800, ip(6, tcp(22, 5000, b"SSH-2.0-x\r\n"))),
        (0x0800, ip(17, udp(5000, 443, &[0xc0, 0, 0, 0, 1, 8, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0]))),
        (0x0800, ip(17, udp(123, 123, &[0x24; 48]))),
        (0x0800, ip(1, vec![3, 3, 0, 0, 0, 0, 0, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 0, 1, 0, 53])),
        (0x0806, vec![0, 1, 8, 0, 6, 4, 0, 1, 1, 2, 3, 4, 5, 6, 10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1]),
        (0x86dd, [vec![0x60, 0, 0, 0, 0, 16, 0, 64], vec![0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], vec![0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], vec![58, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 0, 1, 0, 1]].concat()),
        (0x8100, vec![0, 5, 8, 0, 0x45, 0, 0, 20, 0, 0, 0, 0, 1, 6, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2]),
    ];
    let filters = ["tcp port 443", "not (dns or http) and host 10.0.0.1", "src net 10.0.0.0/8 || dst port 53", "udp portrange 1-1024", "arp or icmp or icmp6 or quic or dhcp or tls or ssh or ntp or mdns or ip6"];
    // and through all of a capture: filter, rows, sums, boxes, and the frames that say them
    let looks = ["", "quic or dns", "not tls and port 443", "http or host 10.0.0.1"].map(|f| {
        let mut l = (crate::sys::caplook::PARTS.look)();
        l.begin(&capwire::Setup { filter: f.into(), capture: true, ..Default::default() }).unwrap();
        l
    });
    let mut looks = looks;
    let mut frames = Vec::new();
    let mut told = 0;
    let parsed: Vec<nc::Filter> = filters.iter().map(|f| nc::parse_filter(f).unwrap().unwrap()).collect();
    for seed in 0..(400 * scale()) {
        let mut r = Rng(seed * 2 + 1);
        let (proto, base) = &seeds[r.below(seeds.len())];
        let mut b = base.clone();
        // flip, cut, grow, or noise
        match r.below(4) {
            0 => {
                for _ in 0..1 + r.below(6) {
                    let i = r.below(b.len());
                    b[i] = r.next() as u8;
                }
            }
            1 => b.truncate(r.below(b.len() + 1)),
            2 => b.extend((0..r.below(64)).map(|_| r.next() as u8)),
            _ => b = (0..r.below(300)).map(|_| r.next() as u8).collect(),
        }
        let proto = if r.below(8) == 0 { r.next() as u16 } else { *proto };
        let p = Packet { proto, len: b.len() as u32, data: b.clone(), pkttype: r.below(6) as u8, ..Default::default() };
        let d = decode(&p);
        let facts = nc::Facts { head: head(&p), arp: is_arp(&p), app: Some(d.app) };
        agree(&p);
        for f in &parsed {
            let _ = nc::judge(f, &facts);
        }
        let _ = hexdump(&b, 512);
        for l in &mut looks {
            let Some(line) = l.packet(&p, r.below(2) == 0) else { continue };
            let _ = l.line(&p, &line.mark);
            let a = l.show(&p, &line.mark, r.below(2) == 0);
            assert!(a.hidden as usize <= b.len());
            if r.below(20) == 0 {
                l.tick();
                for mut f in l.fresh().into_iter().chain(l.changed()) {
                    assert!(capwire::encode(&mut f, &mut frames), "too long for a frame: {f:?}");
                    told += 1;
                }
                frames.clear();
            }
        }
        for link in [0, 1, 101, 108, 113, 228, 229, 276, r.next() as u32] {
            agree(&from_link(link, &b, b.len() as u32));
        }
        // filters made of the words a filter knows, in any order
        let words = ["host", "src", "dst", "net", "port", "portrange", "and", "or", "not", "(", ")", "tcp", "dns", "10.0.0.1", "10.0.0.0/8", "::1", "53", "1-9", "&&", "!", "||", "x"];
        let f: Vec<&str> = (0..r.below(12)).map(|_| r.pick(&words)).collect();
        if let Ok(Some(f)) = nc::parse_filter(&f.join(" ")) {
            let _ = nc::judge(&f, &facts);
        }
    }
    for l in &mut looks {
        told += l.finish().len();
    }
    assert!(told > 100, "{told}");
    // capture files: one written, then damaged, read back to its end
    let dir = std::env::temp_dir().join(format!("ctrlpanel-fuzz-pcap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let good = dir.join("good.pcap");
    let mut w = crate::sys::pcapfile::Writer::create(&good, 65535, 1 << 20).unwrap();
    for (proto, data) in &seeds {
        w.write(&Packet { proto: *proto, len: data.len() as u32, data: data.clone(), ..Default::default() }).unwrap();
    }
    w.flush().unwrap();
    let good = std::fs::read(&good).unwrap();
    let le32 = |v: u32| v.to_le_bytes().to_vec();
    let mut ng = [le32(0x0a0d_0d0a), le32(28), le32(0x1a2b_3c4d), vec![1, 0, 0, 0], vec![0xff; 8], le32(28), le32(1), le32(20), vec![1, 0, 0, 0], le32(0), le32(20)].concat();
    for (_, data) in &seeds {
        let frame = [vec![0xff; 6], vec![2; 6], vec![8, 0], data.clone()].concat();
        let pad = (4 - frame.len() % 4) % 4;
        let l = (32 + frame.len() + pad) as u32;
        ng.extend([le32(6), le32(l), le32(0), le32(0), le32(1), le32(frame.len() as u32), le32(frame.len() as u32), frame, vec![0; pad], le32(l)].concat());
    }
    for seed in 0..(300 * scale()) {
        let mut r = Rng(seed * 2 + 1);
        let mut f = if seed % 2 == 0 { good.clone() } else { ng.clone() };
        for _ in 0..1 + r.below(8) {
            let i = r.below(f.len());
            f[i] = r.next() as u8;
        }
        if r.below(3) == 0 {
            f.truncate(r.below(f.len() + 1));
        }
        let path = dir.join(format!("f{seed}"));
        std::fs::write(&path, &f).unwrap();
        if let Ok(mut rd) = crate::sys::pcapfile::Reader::open(&path) {
            let mut n = 0;
            while let Some(p) = rd.next_packet() {
                agree(&p);
                n += 1;
                assert!(n < 10_000, "seed {seed}: reading doesn't end");
            }
        }
        let _ = std::fs::remove_file(&path);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// GeoIP databases and registry answers: a MaxMind DB file and an RDAP answer both come from
/// elsewhere (a download, a registry). A damaged or hostile one must make a lookup fail, never
/// panic, loop or allocate what a size field claims; strings in an answer come out escaped.
#[test]
fn geoip_databases_and_rdap_answers() {
    use crate::sys::mmdb::{Db, Value, writer};
    use std::net::IpAddr;
    let place = |iso: &str| Value::Map(vec![("country".into(), Value::Map(vec![("iso_code".into(), Value::Str(iso.into()))])), ("autonomous_system_number".into(), Value::Uint(64_500)), ("n".into(), Value::Array(vec![Value::Double(1.0), Value::Bool(true), Value::Int(-1), Value::Float(0.5), Value::Bytes(vec![1, 2])]))]);
    let nets: Vec<(IpAddr, u8, Value)> = vec![("8.8.8.0".parse().unwrap(), 24, place("US")), ("1.0.0.0".parse().unwrap(), 8, place("AU")), ("2001:4860::".parse().unwrap(), 32, place("CA")), ("193.0.0.0".parse().unwrap(), 21, place("NL"))];
    let bases: Vec<Vec<u8>> = [24u16, 28, 32].iter().flat_map(|rs| [writer::build(&nets, *rs, 6, "Fuzz-Country"), writer::build(&nets[..2], *rs, 4, "Fuzz-v4")]).collect();
    let probes: Vec<IpAddr> = ["8.8.8.8", "1.2.3.4", "2001:4860::1", "193.0.6.139", "0.0.0.0", "255.255.255.255", "::", "ffff::1"].iter().map(|a| a.parse().unwrap()).collect();
    let mut opened = 0;
    for seed in 0..(300 * scale()) {
        let mut r = Rng(seed * 2 + 7);
        let mut b = bases[r.below(bases.len())].clone();
        match r.below(5) {
            0 => {
                for _ in 0..1 + r.below(8) {
                    let i = r.below(b.len());
                    b[i] = r.next() as u8;
                }
            }
            1 => b.truncate(r.below(b.len() + 1)),
            // the metadata or the data section, where the sizes and pointers are
            2 => {
                let n = b.len();
                for _ in 0..1 + r.below(4) {
                    let i = n - 1 - r.below(n.min(200));
                    b[i] = r.next() as u8;
                }
            }
            3 => {
                let at = r.below(b.len());
                b.splice(at..at, (0..r.below(40)).map(|_| r.next() as u8));
            }
            _ => b = [(0..r.below(400)).map(|_| r.next() as u8).collect::<Vec<u8>>(), b"\xab\xcd\xefMaxMind.com".to_vec(), (0..r.below(80)).map(|_| r.next() as u8).collect()].concat(),
        }
        if let Ok(db) = Db::from_bytes(b) {
            opened += 1;
            for ip in &probes {
                let _ = db.lookup(*ip);
            }
            let _ = db.lookup(IpAddr::from((r.next() as u128).to_be_bytes()));
            let _ = db.lookup(IpAddr::from((r.next() as u32).to_be_bytes()));
        }
    }
    // most damaged files still open: their lookups are what is tested
    assert!(opened > 300 * scale() / 5, "only {opened} damaged files opened");
    // RDAP answers: a real answer's shape with members swapped for other types, cut short or
    // filled with control characters and deep nesting
    let base = r#"{"objectClassName":"ip network","handle":"H","name":"N","startAddress":"8.8.8.0","endAddress":"8.8.8.255","cidr0_cidrs":[{"v4prefix":"8.8.8.0","length":24}],"events":[{"eventAction":"registration","eventDate":"2020"}],"notices":[{"title":"Terms of Use","links":[{"href":"https://x/"}]}],"remarks":[{"title":"t","description":["d"]}],"entities":[{"roles":["abuse"],"handle":"A","vcardArray":["vcard",[["fn",{},"text","F"],["email",{},"text","a@b"],["adr",{"label":"L1\nL2"},"text",["","","","","","",""]],["tel",{},"uri","tel:1"]]],"entities":[{"roles":["technical"]}]}],"nameservers":[{"ldhName":"ns"}],"startAutnum":1,"endAutnum":2}"#;
    let junk = [r#"null"#, r#"1"#, r#""x\u001b[2J""#, r#"[]"#, r#"{}"#, r#"[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]"#, r#"{"roles":null}"#, r#"-1e400"#, r#"18446744073709551616"#];
    for seed in 0..(300 * scale()) {
        let mut r = Rng(seed * 2 + 11);
        let mut v: serde_json::Value = serde_json::from_str(base).unwrap();
        // replace a few values anywhere in the tree with junk
        fn walk(v: &mut serde_json::Value, r: &mut Rng, junk: &[&str]) {
            if r.below(6) == 0 {
                *v = serde_json::from_str(junk[r.below(junk.len())]).unwrap_or(serde_json::Value::Null);
                return;
            }
            match v {
                serde_json::Value::Object(m) => m.values_mut().for_each(|x| walk(x, r, junk)),
                serde_json::Value::Array(a) => a.iter_mut().for_each(|x| walk(x, r, junk)),
                _ => {}
            }
        }
        walk(&mut v, &mut r, &junk);
        let a = crate::sys::rdap::read("q", "https://x/", &v);
        for (k, val) in a.rows() {
            assert!(!k.chars().chain(val.chars()).any(|c| c.is_control()), "control characters: {k} {val}");
        }
        // and as text cut short: answers of the registries' kind are refused, not trusted
        let t = v.to_string();
        let cut = &t[..t.char_indices().map(|(i, _)| i).nth(r.below(t.chars().count() + 1)).unwrap_or(t.len())];
        let _ = crate::sys::rdap::parse(cut);
        if let Ok(j) = serde_json::from_str::<serde_json::Value>(cut) {
            let _ = crate::sys::rdap::read("q", "", &j);
        }
    }
}

/// What the Apps, Packages and Network sections read of others' text: the apps' own tools and
/// status pages (a mail queue holds addresses anyone may write to), apt's and dnf's files (a comment
/// can look like an entry), ss (a process picks its own name).
#[test]
fn app_repository_and_socket_readers_never_panic() {
    use crate::sys::appstats::{db, mail, net, php, prom, proxy, svc, web};
    use crate::sys::{netegress, repocat, repos};
    const PARTS: &[&str] = &[
        // exim -bp, postqueue, lpstat, smbstatus
        "12m ", "25h  2.1K 1xcZW2-0003eW-0C <> ", "<a@b.example>", "\n          ", "D ", "*** frozen ***", "josé@exampleé", "lab-1 ", "printer ", "---\n", " (", ")", "ipv4:1.2.3.4:5 ",
        // apt, dnf, pacman
        "deb ", "deb-src ", "# deb ", "[", "]", "[arch=amd64 signed-by=/k.asc", "https://x.example/debian ", "noble ", "main ", "Types: deb\n", "URIs: ", "Suites: ", "Enabled: ", "no", "[a]\n", "enabled=0", "enabled_metadata=1", "enabled", "baseurl=", "Server = ",
        // ss
        "tcp ESTAB 0 0 10.0.0.2:5 1.2.3.4:443 ", "users:((\"", "x", "\",pid=", "\",pid=7,fd=3)", ",(\"", "))", " cgroup:", " ino:5", "LISTEN 0 4 [::]:80 *:* ", "\n\t bytes_acked:",
        // access logs, status pages, Prometheus, RESP
        "1.2.3.4 - ", "host:80 ", " [13/Dec/2026:01:13:11 +0000] ", "\"GET /a?b HTTP/1.1\" ", "502 ", "Active connections: ", "requests ", "# TYPE a counter\n", "a{b=\"c\\\"", "} 5 ", "Total Accesses: ", "listen 80;", "stub_status;", "server {", "location ", "+OK", "$5\r\n", "$-1", "*2\r\n", ":1\r\n", "1\r\n", "ffffffffffffffff\r\n",
        "PL\t1\t", "A\u{1f}5\u{1f}", "= ", ": ", ":", "=", ",", "%", "\"", "'", "\\", "\t", " ", "\n", "\r\n", "\0", "\x1b[2J", "é", "…", "🙂", "\u{a0}", "0", "9", "-1", "99999999999999999999", "",
    ];
    for seed in 1..=4000 * scale() {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        eprintln!("seed {seed}");
        let n = r.below(30);
        let t: String = (0..n).map(|_| r.pick(PARTS)).collect();
        for add in [true, false] {
            for (list, deb822) in [(repos::parse_list("/x.list", &t), false), (repos::parse_deb822("/x.sources", &t), true), (repos::parse_repo("/x.repo", &t), false)] {
                for e in &list {
                    let _ = repos::toggled(&t, e, add);
                }
                let _ = repocat::apt_src_edit_skip(&t, deb822, add, "noble", &[]);
            }
            let _ = repos::pacman_ignore(&t, "x", add);
            let _ = repocat::pacman_set(&t, "a", add, "/etc/x", &["b"]);
        }
        let _ = repos::parse_pacman(&t);
        let _ = repos::parse_holds(Family::Rhel, &t);
        for l in t.lines() {
            let _ = netegress::holder(l);
            let _ = web::parse_line(l);
        }
        let _ = netegress::outbound(&netegress::parse_ss(&t));
        let _ = (mail::parse_exim_bp(&t), mail::parse_postqueue(&t), mail::parse_eq(&t), mail::parse_rndc(&t));
        let _ = (db::parse_mysql(&t), db::parse_replica(&t), db::parse_pg(&t), db::parse_info(&t), db::parse_stats(&t));
        let _ = db::parse_redis_conf(&t, &|_| t.clone(), 0);
        let _ = (web::nginx_conf(&t), web::parse_stub(&t), web::parse_auto(&t), php::parse_pools("/x", &t), prom::parse(&t).http_requests());
        let _ = (proxy::socket_of(&t), proxy::parse_stat(&t), proxy::parse_backends(&t), proxy::parse_counters(&t), proxy::parse_varnishstat(&t));
        let _ = (svc::parse_smbstatus_text(&t, &t), svc::parse_lpstat_o(&t), svc::parse_lpstat_p(&t, &t), svc::parse_queues("/", &t));
        // as bytes, some cut inside a character
        let b = &t.as_bytes()[..r.below(t.len() + 1)];
        assert!(net::dechunk(b).len() <= b.len());
        let _ = net::read_resp(&mut std::io::Cursor::new(b), 0);
    }
}

/// What the audit reads word by word: sudoers rules, PAM stacks that include each other, udev
/// rules, logrotate scripts, command lines of anybody's making, and ss's users. A stack is judged
/// in no more time than its rules take, however its files include each other.
#[test]
fn audit_readers_never_panic() {
    use crate::security::{pamstack, persist, script, sudoers, Ctx};
    use crate::sys::{footholds, rootscan, suspect};
    const PARTS: &[&str] = &[
        "alice", "%wheel", "#0", "#-1", "ALL", "ALL=", "(ALL)", "(ALL", ":ALL)", "NOPASSWD:", "PASSWD :", "ROLE=x", "CHROOT", "!", "!!", "^", "$", "/bin/x", "/usr/", "Defaults", "Defaults:", "Defaults!", "authenticate", "User_Alias",
        "auth", "-auth", "include", "@include", "substack", "sshd", "sub", "[success=", "default=1", "done", "ok", "reset", "=", "]", "pam_permit.so", "pam_deny.so", "sufficient", "required", "account",
        "RUN+=", "PROGRAM=", "IMPORT{program}==", "e\"", "i", "\"", "\\x4", "\\u00e9", "\\1", "\\\"", "postrotate", "endscript", "{", "}",
        "curl", "wget", "-o", "-O/a", "-P", "http://a/b", "> /b", ">", "|", "||", "&&", ";", "&", "$(", "`", "<(", "sh", "bash -c", "-i", "nc", "-e", "socat", "exec:", "openssl", "-d", "base64", "find", "-exec", "env", "timeout", "cd", "/tmp", "./x", "xxd -r",
        "users:((\"", "\",pid=", "7", ",fd=3)", ",(\"", "))", "#", ",", ":", "'", "\\", "\n", "\\\n", " ", "  ", "\t", "\0", "\u{e9}", "\u{1f642}", "\u{a0}", "0", "99999999999999999999", "",
    ];
    for seed in 1..=3000 * scale() {
        let mut r = Rng(seed.wrapping_mul(0xA24B_AED4_963E_E407) | 1);
        eprintln!("seed {seed}");
        let mut some = |n: usize| -> String { (0..r.below(n)).map(|_| format!("{}{}", r.pick(PARTS), r.pick(&["", " ", " ", "\n"]))).collect() };
        let (a, b) = (some(40), some(20));
        for t in a.lines() {
            let l = sudoers::Line { file: "f".into(), no: 1, text: t.into() };
            let _ = (l.defaults(), l.root_rule(true), l.tag("NOPASSWD"));
            let _ = rootscan::ss_users(t);
        }
        let _ = (persist::exec_signs(&a), suspect::programs(&a), script::judge(&a, true), suspect::startup_signs(&a), persist::udev_programs(&a), footholds::logrotate_scripts(&a), persist::unit_execs(&a));
        if seed % 8 == 0 {
            let root = crate::sys::startup::testutil::tree(&format!("fuzzaudit{seed}"), &[("/etc/pam.d/sshd", &a), ("/etc/pam.d/sub", &b), ("/etc/sudoers", &a), ("/etc/sudoers.d/x", &b)]);
            let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
            let from = crate::sys::conns::worked();
            let _ = (pamstack::judge(&ctx, "sshd"), pamstack::files(&ctx), sudoers::Sudoers::of(&ctx));
            assert!((crate::sys::conns::worked() - from).as_secs() < 20, "{a}\n--\n{b}");
            let _ = std::fs::remove_dir_all(&root.0);
        }
    }
}

/// The script reader on nothing but shell structure, opened, closed and left open in any order, with
/// characters of several bytes in every place: root reads files with it that any user may write.
#[test]
fn scripts_never_panic() {
    use crate::security::script;
    const PARTS: &[&str] = &[
        "if", "then", "elif", "else", "fi", "for x in", "for ((", "select", "while", "until", "do", "done", "case", "case x in", "esac", ";;", ";;&", ";&", "function f", "f()", "f ()", "{", "}", "(", ")", "((", "))", "[[", "]]", "[", "]", "!", "time", "coproc",
        "$", "$(", "$((", "${", "${x:-", "${x//a/b}", "${#", "${!x}", "}", "$'", "$'\\x4", "$'\\u00e9'", "$\"", "`", "\\`", "\"", "'", "\\", "\\\n", "\n", "\r\n", "\t", " ", " ", " ", ";", "&", "&&", "|", "||", "|&", "#", "#!", "a=(", "a+=(", "a[1]=", "x=$y", "declare -A",
        "<", ">", ">>", "2>&1", ">&", "&>", "<&3", "3<>", "{fd}>", "<(", ">(", "<<E", "<<-'E'", "<<\"E\"", "<<<", "E", "\nE\n", "\tE\n", "/tmp/a", "./x", "cd /tmp", "eval", "exec", "source", ".", "sh -c", "bash", "alias a=", "trap", "return", "$@", "$1", "$?",
        "\u{e9}", "\u{65e5}\u{672c}", "\u{1f642}", "\u{a0}", "\u{202e}", "\0", "\u{1b}[31m", "", "a", "=", ",", "*", "?", "~", "-", "/",
    ];
    for seed in 1..=6000 * scale() {
        let mut r = Rng(seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) | 1);
        eprintln!("seed {seed}");
        let n = r.below(60);
        let text: String = (0..n).map(|_| format!("{}{}", r.pick(PARTS), r.pick(&["", "", " ", "\n"]))).collect();
        let lines = text.lines().count() + 1;
        for s in script::judge(&text, seed % 2 == 0) {
            assert!((1..=lines).contains(&s.line), "a line that isn't there, {}: {text:?}", s.line);
        }
    }
}

/// A vendor's signing key comes from its server: damaged or made up, binary or armored, it is
/// refused or written as the keys that were checked, and never anything else.
#[test]
fn key_files_never_panic() {
    use crate::sys::pgp;
    let real: [&[u8]; 3] = [include_bytes!("../tests/fixtures/keys/docker-ce-deb.asc"), include_bytes!("../tests/fixtures/keys/subkey-renewed-2030.asc"), pgp::tests_key().as_bytes()];
    let bins: Vec<Vec<u8>> = real.iter().map(|k| pgp::transferable(k).unwrap().concat()).collect();
    let mut taken = 0;
    for seed in 0..(2000 * scale()) {
        let mut r = Rng(seed * 2 + 13);
        let i = r.below(3);
        let mut b = if r.below(2) == 0 { bins[i].clone() } else { real[i].to_vec() };
        match r.below(4) {
            0 => (0..1 + r.below(4)).for_each(|_| {
                let at = r.below(b.len());
                b[at] = r.next() as u8;
            }),
            1 => b.truncate(r.below(b.len() + 1)),
            2 => {
                let at = r.below(b.len());
                b.splice(at..at, (0..r.below(12)).map(|_| r.next() as u8));
            }
            // whole files run together: a second key, in this form or the other
            _ => b.extend(if r.below(2) == 0 { &bins[r.below(3)][..] } else { real[r.below(3)] }),
        }
        let _ = (pgp::certificates(&b), pgp::expiries(&b), pgp::signers(&b));
        let pins = pgp::primary_fingerprints(real[i]).unwrap();
        let pins: Vec<&str> = pins.iter().map(String::as_str).collect();
        if let Ok(p) = pgp::check_pinned(&b, &pins) {
            taken += 1;
            let written = pgp::primary_fingerprints(p.armored.as_bytes()).unwrap();
            assert!(written == p.fingerprints && written.iter().all(|f| pins.contains(&f.as_str())), "seed {seed}");
            assert!(pgp::transferable(p.armored.as_bytes()).is_ok(), "seed {seed}");
        }
    }
    assert!(taken > 0, "some of them still hold the key alone");
}

/// The readers of Investigate, of the references and of System settings. They read what somebody hostile
/// may have made: a program with a broken header, login records cut in half, a shell history of bytes,
/// an archive changed by hand, a web page. Real ones with bytes changed, and text of the fragments.
#[test]
fn evidence_never_panics() {
    use crate::sys::forensics::{elf, evidence, file, history, indicators, timeline};
    let dir = std::env::temp_dir().join(format!("ctrlpanel-fuzz-ev-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // a real program, small enough to be read whole each time
    let prog = ["/usr/bin/true", "/bin/true", "/usr/bin/env"].iter().filter_map(|p| std::fs::read(p).ok()).find(|b| b.starts_with(b"\x7fELF")).unwrap_or_else(|| b"\x7fELF\x02\x01\x01".to_vec());
    // a real archive, as another tar writes one
    std::fs::write(dir.join("case.txt"), "Case 1\n").unwrap();
    std::fs::create_dir_all(dir.join("top/files")).unwrap();
    std::fs::write(dir.join("top/files/a"), vec![b'a'; 700]).unwrap();
    std::fs::write(dir.join("top/manifest.sha256"), format!("{}  files/a\n", "0".repeat(64))).unwrap();
    let tar = std::process::Command::new("tar").args(["-cf", "-", "-C"]).arg(&dir).arg("top").output().map(|o| o.stdout).unwrap_or_default();
    let changed = |r: &mut Rng, b: &[u8]| {
        let mut v = b.to_vec();
        for _ in 0..1 + r.below(12) {
            if v.is_empty() {
                break;
            }
            // the header is where the offsets and the counts are
            let at = if r.below(3) > 0 { r.below(v.len().min(1024)) } else { r.below(v.len()) };
            v[at] = [0, 1, 0x7f, 0x80, 0xff, r.below(256) as u8][r.below(6)];
        }
        if r.below(4) == 0 {
            v.truncate(r.below(v.len() + 1));
        }
        v
    };
    for seed in 1..=600 * scale() {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        eprintln!("seed {seed}");
        let t = text(&mut r, 60);
        let k = text(&mut r, 3);
        let bytes: Vec<u8> = (0..r.below(900)).map(|_| r.below(256) as u8).collect();
        let p = changed(&mut r, &prog);
        let _ = elf::parse(&p);
        let _ = elf::parse(&bytes);
        for b in [&p[..], &bytes, t.as_bytes()] {
            let _ = file::magic(b);
            let _ = file::telling(b);
        }
        for f in ["wtmp", "btmp"] {
            // records of the size utmp's have, with anything in them
            let rec: Vec<u8> = (0..384 * (1 + r.below(3)) - r.below(5)).map(|_| if r.below(3) == 0 { r.below(256) as u8 } else { 0 }).collect();
            let _ = timeline::wtmp_events(&rec, f);
            let _ = timeline::btmp_events(&rec, f, 0, i64::MAX, &["root".into()]);
        }
        let _ = timeline::moment(&k, 1_798_137_971);
        let _ = timeline::moment(&t, i64::MIN);
        let _ = timeline::stamp(r.next() as i64);
        let _ = timeline::syslog_events(&t, "x", 1_798_137_971);
        let _ = timeline::wtmpdb_events(&t, 1_798_137_971);
        for l in [bytes.len() as u64, r.next()] {
            let entry = [format!("__REALTIME_TIMESTAMP={k}\nSYSLOG_IDENTIFIER=sshd\nMESSAGE\n").as_bytes(), &l.to_le_bytes(), &bytes, b"\n\n", t.as_bytes(), b"\n\n"].concat();
            let _ = timeline::journal_events(timeline::Source::Login, &mut &entry[..]);
        }
        for f in [Family::Debian, Family::Rhel, Family::Arch] {
            let _ = timeline::package_events(f, &t, "x", 1_798_137_971);
        }
        for prog in ["sshd", "sudo", "su", "useradd", "kernel", "CRON", "systemd"] {
            let _ = timeline::message(r.next() as i64, prog, &t, "x");
        }
        for kind in ["bash", "zsh", "fish", "mysql", "x"] {
            for (_, _, c) in history::parse(kind, &t) {
                let _ = history::judge(&c);
            }
        }
        let want = indicators::parse(&t);
        for w in want.list.iter().map(|i| &i.value).chain(want.ordinary.keys()) {
            assert!(!w.is_empty() && !w.chars().any(char::is_control), "{w:?}");
        }
        let a = dir.join("x.tar");
        std::fs::write(&a, changed(&mut r, &tar)).unwrap();
        // whatever was changed, it is never called whole: its manifest names another checksum
        assert!(!evidence::verify(&a.to_string_lossy()).is_ok_and(|c| c.whole()));
        // references lead only to the sites on the list, whatever the text says
        for l in crate::refs::find(&t, true) {
            assert!(crate::refs::trusted(&l.path), "{}", l.path);
        }
        let _ = crate::refs::page_lines(&format!("<html><h1>{t}</h1><pre>{k}</pre><a href=\"{k}\">{t}"), &k);
        for i in crate::sys::sysset::ITEMS {
            // what is accepted goes into a file as one line of it, and into a command as one word
            if let Ok(v) = crate::sys::sysset::accept(i, &t).or_else(|_| crate::sys::sysset::accept(i, &k)) {
                assert!(!v.is_empty() && !v.contains(['\n', '\r', '\0', '"', '\\', '\'', '$', '`', ';']), "{}: {v:?}", i.key);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The kernel's messages about sockets: every recorded one cut at every length and with bytes changed,
/// alone and as datagrams of several with lengths that lie. Nothing may panic, loop or read a number
/// that isn't there: a message that is cut says less, never something else.
#[test]
fn socket_messages_never_panic() {
    use crate::sys::sockdiag::{self as sd, Sock};
    let recorded = sd::recorded::all();
    let datagram = |ms: &[&[u8]]| {
        let mut b = Vec::new();
        for m in ms {
            b.extend((16 + m.len() as u32).to_ne_bytes());
            b.extend([20u16.to_ne_bytes(), 2u16.to_ne_bytes()].concat());
            b.extend([1u32.to_ne_bytes(), [0; 4]].concat());
            b.extend_from_slice(m);
            b.resize(b.len().next_multiple_of(4), 0);
        }
        b
    };
    // a socket takes a header and an inet_diag_msg: more than fit in were read twice
    let read = |b: &[u8]| {
        let mut n = (0, 0);
        let _ = sd::read_dump(b, 1, sd::TCP, &mut |_| n.0 += 1);
        sd::read_closes(b, &mut |s| n.1 += usize::from([sd::TCP, sd::UDP].contains(&s.l4)));
        assert!(n.0 <= b.len() / 88 && n.1 <= b.len() / 88, "{n:?} sockets in {} bytes", b.len());
        n
    };
    for (name, l4, closed, m) in &recorded {
        let whole = sd::parse(*l4, m, *closed).unwrap();
        for n in 0..=m.len() {
            match sd::parse(*l4, &m[..n], *closed) {
                None => assert!(n < 72, "{name} cut at {n}"),
                Some(s) => {
                    assert!(n >= 72, "{name} cut at {n}");
                    assert!(s.tcp.is_none() || s.tcp == whole.tcp, "{name} cut at {n}: {s:?}");
                    assert_eq!(Sock { tcp: whole.tcp, ..s }, whole, "{name} cut at {n}");
                }
            }
        }
        // the header promises more than came: nothing is taken from it
        let d = datagram(&[m]);
        for n in 0..16 + m.len() {
            assert_eq!(read(&d[..n]), (0, 0), "{name} cut at {n}");
        }
    }
    let all: Vec<&[u8]> = recorded.iter().map(|m| m.3.as_slice()).collect();
    let all = datagram(&all);
    assert_eq!(read(&all), (20, 11));
    for n in 0..all.len() {
        read(&all[..n]);
    }
    for seed in 1..=4000 * scale() {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        eprintln!("seed {seed}");
        let (_, l4, closed, m) = &recorded[r.below(recorded.len())];
        let (mut one, mut many) = (m.clone(), all.clone());
        for b in [&mut one, &mut many] {
            for _ in 0..1 + r.below(12) {
                let at = r.below(b.len());
                b[at] = r.next() as u8;
            }
            // two or four bytes at once, as lengths are: none, all, just under a header
            let (at, v) = (r.below(b.len() / 4 - 1) * 4, [0u32, 1, 3, 15, 16, 17, 0xffff, 0xffff_fffd, u32::MAX][r.below(9)]);
            let wide = 2 + 2 * r.below(2);
            b[at..at + wide].copy_from_slice(&v.to_ne_bytes()[..wide]);
            b.truncate(r.below(b.len() + 1));
        }
        let _ = sd::parse(*l4, &one, *closed);
        read(&datagram(&[&one, m]));
        read(&many);
        let noise: Vec<u8> = (0..r.below(400)).map(|_| r.next() as u8).collect();
        let _ = sd::parse(*l4, &noise, *closed);
        read(&noise);
    }
}
