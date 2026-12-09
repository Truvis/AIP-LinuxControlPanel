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
fn scale() -> u64 {
    std::env::var("CTRLPANEL_FUZZ_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1).max(1)
}

/// A small, seeded pseudo-random generator: the same seed always gives the same cases, with
/// no dependency on a crate.
struct Rng(u64);

impl Rng {
    /// The next 64 random bits (Vigna's xorshift64*). A zero state would stay zero, which is why
    /// every seed is made odd.
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// A number below `n` (n must not be 0; the modulo bias doesn't matter here).
    fn below(&mut self, n: usize) -> usize {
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
                let _ = mg::fw_plan(&rule, seed % 2 == 0, true);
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
    "/etc/ssh/sshd_config.d/10.conf", "/etc/sudoers", "/etc/sudoers.d/x", "/etc/sysctl.conf", "/etc/sysctl.d/90-x.conf", "/etc/fstab",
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
