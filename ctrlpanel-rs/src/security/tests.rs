// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Checks run against a temporary root directory with scripted command output.

use super::*;
use crate::engine::Engine;

/// A temporary root holding these files (mode 0644), unique to this test and process.
fn tree(tag: &str, files: &[(&str, &str)]) -> Root {
    let dir = std::env::temp_dir().join(format!("ctrlpanel-sec-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let root = Root(dir);
    for (p, c) in files {
        root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
    }
    root
}

/// The catalog entry with this id.
fn check(id: &str) -> Check {
    catalog::all().into_iter().find(|c| c.id == id).unwrap_or_else(|| panic!("no check {id}"))
}

/// `sshd -T` output for the scripted tests: a stock server with some weak settings (X11
/// forwarding on) and weak algorithms (aes128-cbc, umac-64, a SHA-1 key exchange).
const SSHD_T: &str = "port 22\npermitrootlogin without-password\npermitemptypasswords no\nx11forwarding yes\nmaxauthtries 6\nlogingracetime 120\nclientaliveinterval 0\nclientalivecountmax 3\nloglevel INFO\nmaxstartups 10:30:100\nmaxsessions 10\npasswordauthentication yes\nciphers chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com,aes128-cbc\nmacs umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1\n";

/// Each kind of Want accepts and refuses what it should, sshd time values and both forms of
/// MaxStartups included.
#[test]
fn want_comparisons() {
    assert!(Want::Ge(1).ok("2") && !Want::Ge(1).ok("0") && !Want::Ge(1).ok("x"));
    assert!(Want::Between(1, 60).ok("1m") && !Want::Between(1, 60).ok("2m") && Want::Between(1, 600).ok("300"));
    assert!(Want::UmaskAtLeast(0o027).ok("027") && Want::UmaskAtLeast(0o027).ok("077") && !Want::UmaskAtLeast(0o027).ok("022"));
    assert!(Want::MaxStartups(10, 30, 60).ok("10:30:60") && Want::MaxStartups(10, 30, 60).ok("5:50:20") && !Want::MaxStartups(10, 30, 60).ok("10:30:100"));
    assert!(Want::MaxStartups(10, 30, 60).ok("8") && !Want::MaxStartups(10, 30, 60).ok("20"));
    assert!(Want::OneOf(&["VERBOSE", "INFO"]).ok("verbose"));
    assert_eq!(parse_num("1m30s"), Some(90));
}

/// `*` matches within one path component only.
#[test]
fn globbing() {
    assert!(glob_match("ssh_host_*_key", "ssh_host_ed25519_key"));
    assert!(!glob_match("ssh_host_*_key", "ssh_host_ed25519_key.pub"));
    assert!(glob_match("net/ipv4/conf/*/rp_filter", "net/ipv4/conf/all/rp_filter"));
    assert!(!glob_match("net/ipv4/conf/*/rp_filter", "net/ipv4/conf/a/b/rp_filter"));
}

/// The boot value follows sysctl.d(5): a same-named file in /etc hides the one in /usr/lib,
/// the slash and dot forms are one key, explicit assignments beat globs, a -key line keeps a
/// glob off that key, and the last file wins.
#[test]
fn sysctl_boot_value_follows_systemd_rules() {
    let root = tree(
        "sysctl-order",
        &[
            // same file name in /etc and /usr/lib: the /usr/lib file is ignored entirely
            ("/usr/lib/sysctl.d/50-default.conf", "kernel.kptr_restrict = 1\nnet.ipv4.conf.eth9.rp_filter = 1\n"),
            ("/etc/sysctl.d/50-default.conf", "kernel.kptr_restrict = 0\n"),
            ("/usr/lib/sysctl.d/60-glob.conf", "net.ipv4.conf.default.rp_filter = 2\nnet.ipv4.conf.*.rp_filter = 2\n-net.ipv4.conf.all.rp_filter\n"),
            ("/etc/sysctl.d/10-network-security.conf", "net/ipv4/conf/all/rp_filter=2\nnet.ipv4.conf.eth1.rp_filter = 0\n"),
            ("/etc/sysctl.d/99-zzz-local.conf", "net.ipv4.conf.lo.rp_filter = 0\n"),
        ],
    );
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    assert_eq!(sysctl_persisted(&ctx, "kernel.kptr_restrict"), Some(("0".into(), "/etc/sysctl.d/50-default.conf".into())));
    assert_eq!(sysctl_persisted(&ctx, "net.ipv4.conf.eth9.rp_filter"), Some(("2".into(), "/usr/lib/sysctl.d/60-glob.conf".into())), "shadowed file isn't read");
    // slash form is the same key; explicit beats the glob applied later
    assert_eq!(sysctl_persisted(&ctx, "net.ipv4.conf.all.rp_filter"), Some(("2".into(), "/etc/sysctl.d/10-network-security.conf".into())));
    assert_eq!(sysctl_persisted(&ctx, "net.ipv4.conf.eth1.rp_filter"), Some(("0".into(), "/etc/sysctl.d/10-network-security.conf".into())));
    // glob applies to keys nobody sets explicitly
    assert_eq!(sysctl_persisted(&ctx, "net.ipv4.conf.eth0.rp_filter"), Some(("2".into(), "/usr/lib/sysctl.d/60-glob.conf".into())));
    assert_eq!(sysctl_persisted(&ctx, "net.ipv4.conf.lo.rp_filter").unwrap().0, "0");
    // read once for many keys, the same answers
    let all = SysctlBoot::read(&ctx, false);
    for k in ["kernel.kptr_restrict", "net.ipv4.conf.eth9.rp_filter", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.eth1.rp_filter", "net.ipv4.conf.eth0.rp_filter", "net.ipv4.conf.lo.rp_filter", "vm.swappiness"] {
        assert_eq!(all.get(k), sysctl_persisted(&ctx, k), "{k}");
    }
    // the distribution's defaults alone: its own 50-default.conf, though /etc overrides it
    let vendor = SysctlBoot::read(&ctx, true);
    assert_eq!(vendor.get("kernel.kptr_restrict"), Some(("1".into(), "/usr/lib/sysctl.d/50-default.conf".into())));
    assert_eq!(vendor.get("net.ipv4.conf.eth1.rp_filter").unwrap().0, "2", "the glob; /etc's explicit value isn't a default");
    assert_eq!(vendor.get("net.ipv4.conf.all.rp_filter"), None, "-key keeps the glob off");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Fail, warn and N/A are told apart; three sysctl fixes merge into one file write, only wrong
/// running values are changed, the checks pass afterwards, and a rollback restores both.
#[test]
fn sysctl_detect_and_fix_round_trip() {
    let root = tree(
        "sysctl-fix",
        &[
            ("/proc/sys/kernel/kptr_restrict", "0\n"),
            ("/proc/sys/fs/protected_symlinks", "1\n"),
            ("/proc/sys/fs/protected_hardlinks", "0\n"),
            ("/proc/sys/kernel/dmesg_restrict", "1\n"),
            ("/usr/lib/sysctl.d/10-x.conf", "kernel.dmesg_restrict = 0\n"),
        ],
    );
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    assert_eq!(evaluate(&ctx, &check("kernel-kptr-restrict")).status, Status::Fail);
    let links = evaluate(&ctx, &check("kernel-protected-links"));
    assert_eq!(links.status, Status::Fail, "{links:?}");
    assert_eq!(links.detail, "1 of 2 settings need attention");
    // runtime fine, boot value wrong
    assert_eq!(evaluate(&ctx, &check("kernel-dmesg-restrict")).status, Status::Warn);
    assert_eq!(evaluate(&ctx, &check("kernel-tiocsti")).status, Status::Na);

    let (a, b, c) = (check("kernel-kptr-restrict"), check("kernel-protected-links"), check("kernel-dmesg-restrict"));
    let plan = plan_fix(&ctx, &[&a, &b, &c]).unwrap();
    let writes: Vec<&Step> = plan.steps.iter().filter(|s| matches!(s, Step::Write { .. })).collect();
    assert_eq!(writes.len(), 1, "one merged sysctl.d write: {:?}", plan.steps);
    let Step::Write { content, .. } = writes[0] else { unreachable!() };
    assert!(content.contains("kernel.kptr_restrict = 1") && content.contains("fs.protected_hardlinks = 1") && content.contains("kernel.dmesg_restrict = 1"));
    assert!(!content.contains("fs.protected_symlinks"), "settings that are already right aren't pinned");
    let sysctls: Vec<&Step> = plan.steps.iter().filter(|s| matches!(s, Step::Sysctl { .. })).collect();
    assert_eq!(sysctls.len(), 2, "only wrong runtime values are changed");

    let e = Engine::new(root.clone(), false);
    let rec = e.apply(&plan).unwrap();
    let after = Ctx::fake(root.clone(), Family::Debian, &[]);
    for id in ["kernel-kptr-restrict", "kernel-protected-links", "kernel-dmesg-restrict"] {
        assert_eq!(evaluate(&after, &check(id)).status, Status::Pass, "{id}");
    }
    e.rollback(&rec.id).unwrap();
    assert_eq!(root.read_string("/proc/sys/kernel/kptr_restrict").unwrap().trim(), "0");
    assert!(!root.exists(SYSCTL_FILE));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// A setting the kernel can't switch back is set with sysctl -w and makes the plan
/// irreversible.
#[test]
fn one_way_sysctls_are_marked_irreversible() {
    let root = tree("sysctl-oneway", &[("/proc/sys/kernel/kexec_load_disabled", "0\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let plan = plan_fix(&ctx, &[&check("kernel-kexec")]).unwrap();
    assert!(!plan.reversible());
    assert!(plan.steps.iter().any(|s| matches!(s, Step::Run { argv, undo: None } if argv.last().unwrap() == "kernel.kexec_load_disabled=1")));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// A key as ssh-keygen writes it, whose private half nobody kept.
const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtoPc3KLUyV5uFre+GfimIZkgQbX22KmBUHmGRywx5Y";

/// alice's authorized_keys, hers as the file of a real account is.
fn alices_keys(root: &Root, text: &str) {
    let hers = crate::util::is_root().then_some((1000, 1000));
    root.write_atomic("/home/alice/.ssh/authorized_keys", text.as_bytes(), 0o600, hers).unwrap();
}

/// An sshd setup: the main file includes sshd_config.d (or doesn't, and permits root logins),
/// a cloud-init drop-in, and one sudo user, alice, with a locked password and no key yet.
fn ssh_root(tag: &str, include: bool) -> Root {
    let main = if include { "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nX11Forwarding yes\n" } else { "PermitRootLogin yes\nX11Forwarding yes\n" };
    let root = tree(
        tag,
        &[
            ("/bin/bash", ""),
            ("/etc/ssh/sshd_config", main),
            ("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n"),
            ("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"),
            ("/etc/group", "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\n"),
            ("/etc/shadow", "root:$y$j9T$x:19000::::::\nalice:!:19000::::::\n"),
            ("/etc/sudoers", "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"),
            ("/usr/bin/sudo", ""),
            ("/usr/bin/doas", ""),
        ],
    );
    root.chmod("/bin/bash", 0o755).unwrap();
    // whatever the umask of whoever runs the tests
    std::fs::create_dir_all(root.p("/home/alice/.ssh")).unwrap();
    for (d, mode) in [("/", 0o755), ("/home", 0o755), ("/home/alice", 0o755), ("/home/alice/.ssh", 0o755)] {
        std::fs::set_permissions(root.p(d), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    }
    root
}

/// With sshd_config.d included, three sshd fixes become one 0600 drop-in: weak algorithms go,
/// the post-quantum hybrid stays, sshd -t runs once, each setting is verified, sshd reloads.
#[test]
fn sshd_checks_and_dropin_fix() {
    let root = ssh_root("sshd-dropin", true);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T), ("systemctl show -p LoadState --value ssh.service", 0, "loaded\n")]);
    assert_eq!(evaluate(&ctx, &check("ssh-x11")).status, Status::Fail);
    assert_eq!(evaluate(&ctx, &check("ssh-empty-passwords")).status, Status::Pass);
    assert_eq!(evaluate(&ctx, &check("ssh-loglevel")).status, Status::Pass);
    let ciphers = evaluate(&ctx, &check("ssh-ciphers"));
    assert_eq!((ciphers.status, ciphers.items.clone()), (Status::Fail, vec!["aes128-cbc".to_string()]));
    assert_eq!(evaluate(&ctx, &check("ssh-ciphers")).status, Status::Fail);

    let (x11, kex, grace) = (check("ssh-x11"), check("ssh-kex"), check("ssh-login-grace"));
    let plan = plan_fix(&ctx, &[&x11, &kex, &grace]).unwrap();
    let writes: Vec<&Step> = plan.steps.iter().filter(|s| matches!(s, Step::Write { .. })).collect();
    assert_eq!(writes.len(), 1);
    let Step::Write { path, content, mode } = writes[0] else { unreachable!() };
    assert_eq!((path.as_str(), *mode), (SSHD_DROPIN, 0o600));
    assert!(content.contains("X11Forwarding no") && content.contains("LoginGraceTime 60"));
    assert!(content.contains("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"), "weak kex removed, PQ kept: {content}");
    assert_eq!(plan.steps.iter().filter(|s| matches!(s, Step::Check { .. })).count(), 1, "sshd -t once");
    assert_eq!(plan.steps.iter().filter(|s| matches!(s, Step::Verify { .. })).count(), 3);
    assert!(plan.steps.iter().any(|s| matches!(s, Step::Mkdir { path, .. } if path == "/run/sshd")));
    assert_eq!(plan.after, vec![owned(&["systemctl", "try-reload-or-restart", "ssh.service"])]);
    // with ssh.socket listening, a reload would take sshd down: it is restarted instead
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T), ("systemctl show -p LoadState --value ssh.service", 0, "loaded\n"), ("systemctl is-active -- ssh.socket", 0, "active\n")]);
    let plan = plan_fix(&ctx, &[&check("ssh-x11")]).unwrap();
    assert_eq!(plan.after, vec![owned(&["systemctl", "try-restart", "ssh.service"])]);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Without the include, the settings go into a marked block at the very top of sshd_config,
/// ahead of the lines they override.
#[test]
fn sshd_block_at_top_without_include() {
    let root = ssh_root("sshd-block", false);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T)]);
    let plan = plan_fix(&ctx, &[&check("ssh-x11")]).unwrap();
    let Some(Step::Write { path, content, .. }) = plan.steps.iter().find(|s| matches!(s, Step::Write { .. })) else { panic!() };
    assert_eq!(path, "/etc/ssh/sshd_config");
    assert!(content.starts_with(BLOCK_BEGIN), "{content}");
    assert!(content.contains("X11Forwarding no\n# END ctrlpanel-hardening\nPermitRootLogin yes\nX11Forwarding yes\n"));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Turning root logins off is refused until another admin can log in (alice gets a key).
#[test]
fn root_login_fix_needs_another_admin() {
    let root = ssh_root("sshd-guard", true);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T)]);
    let err = plan_fix(&ctx, &[&check("ssh-root-login")]).unwrap_err();
    assert!(err.contains("lock you out"), "{err}");
    alices_keys(&root, &format!("{KEY} alice@laptop\n"));
    // she can log in now, but sudo asks for a password and hers is locked
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T)]);
    let err = plan_fix(&ctx, &[&check("ssh-root-login")]).unwrap_err();
    assert!(err.contains("lock you out") && err.contains("alice: sudo asks for a password"), "{err}");
    root.write_atomic("/etc/shadow", b"root:$y$j9T$x:19000::::::\nalice:$y$j9T$x:19000::::::\n", 0o640, None).unwrap();
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T)]);
    assert!(plan_fix(&ctx, &[&check("ssh-root-login")]).is_ok());
    // Arch: alice is in wheel, but sudoers ships the %wheel line commented out, so wheel grants
    // nothing and she couldn't become root
    root.write_atomic("/etc/group", b"root:x:0:\nwheel:x:998:alice\nalice:x:1000:\n", 0o644, None).unwrap();
    root.write_atomic("/etc/sudoers", b"root ALL=(ALL:ALL) ALL\n## Uncomment to allow members of group wheel to execute any command\n# %wheel ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440, None).unwrap();
    let ctx = Ctx::fake(root.clone(), Family::Arch, &[("sshd -T", 0, SSHD_T)]);
    let err = plan_fix(&ctx, &[&check("ssh-root-login")]).unwrap_err();
    assert!(err.contains("lock you out") && err.contains("commented out") && err.contains("-G wheel"), "{err}");
    // the same line in a sudoers.d drop-in grants it; a dotted drop-in name is skipped by sudo
    root.write_atomic("/etc/sudoers.d/wheel.conf", b"%wheel ALL=(ALL:ALL) ALL\n", 0o440, None).unwrap();
    assert!(plan_fix(&Ctx::fake(root.clone(), Family::Arch, &[("sshd -T", 0, SSHD_T)]), &[&check("ssh-root-login")]).is_err());
    root.write_atomic("/etc/sudoers.d/wheel", b"%wheel ALL=(ALL:ALL) ALL\n", 0o440, None).unwrap();
    assert!(plan_fix(&Ctx::fake(root.clone(), Family::Arch, &[("sshd -T", 0, SSHD_T)]), &[&check("ssh-root-login")]).is_ok());
    // doas instead of sudo
    std::fs::remove_file(root.p("/etc/sudoers.d/wheel")).unwrap();
    root.write_atomic("/etc/doas.conf", b"permit persist setenv { PATH=/bin } :wheel\n", 0o400, None).unwrap();
    assert!(plan_fix(&Ctx::fake(root.clone(), Family::Arch, &[("sshd -T", 0, SSHD_T)]), &[&check("ssh-root-login")]).is_ok());
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Password logins go only when somebody is certain to get in with a key and to be root then. A robot's
/// account with a key and no password counted, though sudo asks it for one; and root's key counted where a
/// Match block lets root in from one network only.
#[test]
fn password_logins_go_only_with_a_key_that_leads_to_root() {
    let root = ssh_root("keys-guard", true);
    let try_it = |sudoers: &str, roots_key: &str, conf: &str| {
        root.write_atomic("/etc/sudoers", format!("root ALL=(ALL:ALL) ALL\n{sudoers}\n").as_bytes(), 0o440, None).unwrap();
        root.write_atomic("/root/.ssh/authorized_keys", roots_key.as_bytes(), 0o600, None).unwrap();
        root.write_atomic("/etc/ssh/sshd_config", format!("Include /etc/ssh/sshd_config.d/*.conf\n{conf}\n").as_bytes(), 0o600, None).unwrap();
        keys_guard(&Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T)]))
    };
    let key = &format!("{KEY} me\n");
    alices_keys(&root, key);
    let e = try_it("%sudo ALL=(ALL:ALL) ALL", "", "").unwrap_err();
    assert!(e.contains("alice: sudo asks for a password, and it has none that works"), "{e}");
    assert_eq!(try_it("alice ALL=(ALL:ALL) NOPASSWD: ALL", "", ""), Ok(()));
    assert_eq!(try_it("", key, ""), Ok(()));
    let only = |v: &str| format!("Match Address *,!10.0.0.0/8\n  PermitRootLogin {v}");
    let e = try_it("", key, &only("no")).unwrap_err();
    assert!(e.contains("root: /etc/ssh/sshd_config:3: a Match block sets PermitRootLogin no"), "{e}");
    assert!(try_it("", key, &only("forced-commands-only")).is_err() && try_it("", key, &only("without-password")).is_ok());
    // alice's logins aren't root's
    assert_eq!(try_it("alice ALL=(ALL:ALL) NOPASSWD: ALL", "", &only("no")), Ok(()));
    // the last rule about her decides, and one by an alias may bring the password back: that sudo knows
    assert!(try_it("alice ALL=(ALL) NOPASSWD: ALL\nUser_Alias ADMINS = alice\nADMINS ALL=(ALL) ALL", "", "").is_err());
    for (last, ok) in [("(ALL) ALL", false), ("(ALL) NOPASSWD: ALL", true)] {
        let says = format!("User alice may run the following commands on web01:\n    (ALL) NOPASSWD: ALL\n    {last}\n");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T), ("sudo -l -U alice", 0, &says)]);
        assert_eq!((keys_guard(&ctx).is_ok(), super::admins::guard(&ctx).is_ok()), (ok, ok), "{last}");
    }
    let _ = std::fs::remove_dir_all(&root.0);
}

/// RHEL 8 gives sshd its algorithms on the unit's command line, which wins over every file. What was written
/// into one was checked without those options, and reported as applied.
#[test]
fn what_the_unit_s_options_win_over_is_refused() {
    let unit = "[Service]\nEnvironmentFile=-/etc/crypto.config\nExecStart=/usr/sbin/sshd -D $OPTIONS $CRYPTO_POLICY\n";
    let root = tree("unit-algos", &[("/etc/ssh/sshd_config", "Port 22\n"), ("/etc/crypto.config", "CRYPTO_POLICY='-oMACs=umac-64-etm@openssh.com,hmac-sha2-512'\n")]);
    let effective = "sshd -T -o MACs=umac-64-etm@openssh.com,hmac-sha2-512";
    let ctx = Ctx::fake(root.clone(), Family::Rhel, &[("sshd -T", 0, SSHD_T), (effective, 0, SSHD_T), ("systemctl cat -- sshd.service", 0, unit), ("systemctl show -p LoadState --value sshd.service", 0, "loaded\n")]);
    let e = fix_sshd(&ctx, &[("MACs", "hmac-sha2-512".into())]).unwrap_err();
    assert!(e.contains("sets MACs on its command line (systemctl cat sshd.service)"), "{e}");
    let plan = plan_fix(&ctx, &[&check("ssh-x11")]).unwrap();
    assert!(plan.steps.iter().any(|s| matches!(s, Step::Verify { argv, .. } if argv.join(" ") == effective)), "{:?}", plan.steps);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// UMASK 027 in /etc/login.defs is no pass where people get another one when they log in.
#[test]
fn a_umask_nobody_gets_is_no_pass() {
    let root = tree("umask-pass", &[("/etc/login.defs", "UMASK 027\n"), ("/etc/pam.d/postlogin", "session optional pam_umask.so silent\n")]);
    let run = || evaluate(&Ctx::fake(root.clone(), Family::Rhel, &[]), &check("acct-umask"));
    assert_eq!(run().status, Status::Pass);
    let profile = "if a; then\n    umask 002\nelse\n    umask 022\nfi\nfor i in /etc/profile.d/*.sh; do . \"$i\"; done\n";
    root.write_atomic("/etc/profile", profile.as_bytes(), 0o644, None).unwrap();
    let f = run();
    assert!(f.status == Status::Fail && f.detail.contains("people get 002 or 022") && f.items[0].contains("/etc/profile sets a umask of its own"), "{f:?}");
    let ctx = Ctx::fake(root.clone(), Family::Rhel, &[]);
    assert!(plan_fix(&ctx, &[&check("acct-umask")]).unwrap().steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == pro::UMASK_SHELLS && content.ends_with("umask 027\n"))));
    // the panel's file is there, and a line below the loop that reads it wins over it
    root.write_atomic(pro::UMASK_SHELLS, b"umask 027\n", 0o644, None).unwrap();
    assert_eq!(run().status, Status::Pass);
    root.write_atomic("/etc/profile", format!("{profile}umask 022\n").as_bytes(), 0o644, None).unwrap();
    let f = run();
    assert!(f.status == Status::Fail && f.detail.contains("people get 022") && f.items[0].starts_with("/etc/profile:7 sets"), "{f:?}");
    assert!(plan_fix(&Ctx::fake(root.clone(), Family::Rhel, &[]), &[&check("acct-umask")]).unwrap_err().contains("/etc/profile:7"));
    // root's own at the end is no pass for the others, whether the panel's file is there or not
    let run_with = |last: &str, own: Option<&str>| {
        root.write_atomic("/etc/profile", format!("{profile}{last}").as_bytes(), 0o644, None).unwrap();
        match own {
            Some(t) => root.write_atomic(pro::UMASK_SHELLS, t.as_bytes(), 0o644, None).unwrap(),
            None => drop(root.remove(pro::UMASK_SHELLS)),
        }
        run()
    };
    let roots = "if [ \"$(id -u)\" = 0 ]; then\n    umask 077\nfi\n";
    let f = run_with(roots, None);
    assert!(f.status == Status::Fail && f.detail.contains("people get 002 or 022 or 077") && f.items[0].contains("it depends: /etc/profile:8 sets 077"), "{f:?}");
    assert_eq!(run_with(&roots.replace("077", "022"), Some("umask 027\n")).status, Status::Fail);
    let refused = plan_fix(&Ctx::fake(root.clone(), Family::Rhel, &[]), &[&check("acct-umask")]).unwrap_err();
    assert!(refused.contains("it depends: /etc/profile:8 sets 022") && refused.ends_with("change it there"), "everybody else has it already: {refused}");
    assert_eq!(run_with(roots, Some("umask 027\n")).status, Status::Pass);
    // the panel's own file with an old value
    let f = run_with("", Some("umask 022\n"));
    assert!(f.status == Status::Fail && f.detail.contains("people get 022") && f.items[0].contains("the panel's own file"), "{f:?}");
    // an administrator's own file that is as strict isn't in the way of /etc/login.defs
    root.write_atomic("/etc/profile", format!("{profile}umask 077\n").as_bytes(), 0o644, None).unwrap();
    root.write_atomic("/etc/login.defs", b"UMASK 022\n", 0o644, None).unwrap();
    assert!(plan_fix(&Ctx::fake(root.clone(), Family::Rhel, &[]), &[&check("acct-umask")]).is_ok());
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Turning root logins off is refused unless an account is certain to become root after it: one
/// that sudo lets run any command as root, that has what sudo asks for, and that the SSH server
/// lets in.
#[test]
fn root_login_fix_is_certain_of_the_admin() {
    let root = ssh_root("sshd-guard-sure", true);
    root.write_atomic("/etc/group", b"root:x:0:\nsudo:x:27:\nssh:x:50:alice\nalice:x:1000:\n", 0o644, None).unwrap();
    let hash = "root:$y$j9T$x:19000::::::\nalice:$y$j9T$x:19000::::::\n";
    let locked = "root:$y$j9T$x:19000::::::\nalice:!:19000::::::\n";
    let keyed = &format!("{KEY} alice@laptop\n");
    let limited = &format!("command=\"/bin/backup x\",no-pty {KEY} b\nrestrict {KEY} b\n");
    // (sudoers rules, shadow, authorized_keys, lines before sshd -T's own, sshd_config's end)
    let try_it = |rules: &str, shadow: &str, keys: &str, t: &str, conf: &str| {
        root.write_atomic("/etc/sudoers", format!("root ALL=(ALL:ALL) ALL\n{rules}\n").as_bytes(), 0o440, None).unwrap();
        root.write_atomic("/etc/shadow", shadow.as_bytes(), 0o640, None).unwrap();
        alices_keys(&root, keys);
        root.write_atomic("/etc/ssh/sshd_config", format!("Include /etc/ssh/sshd_config.d/*.conf\n{conf}\n").as_bytes(), 0o600, None).unwrap();
        let own: String = SSHD_T.lines().filter(|l| !t.lines().any(|x| x.split(' ').next() == l.split(' ').next())).map(|l| format!("{l}\n")).collect();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, &format!("{t}{own}")), ("sudo -V", 0, "Sudo version 1.9.15p5\n")]);
        plan_fix(&ctx, &[&check("ssh-root-login")]).map(|_| ())
    };
    // what lets her stay root
    for rule in ["alice ALL=(ALL) ALL", "alice ALL=ALL", "alice\tALL = (root) NOPASSWD: ALL", "%ssh ALL=(ALL:ALL) ALL, !/usr/bin/su", "#1000 ALL=(#0) ALL", "bob, alice ALL=(www-data) /bin/ls, (ALL, !bob) ALL", "ALL ALL=(ALL) TYPE=sysadm_t ROLE=sysadm_r ALL", "alice web=/bin/ls : ALL=(ALL)ALL", "Defaults !lecture\nalice ALL=(ALL) !SHELLS, ALL"] {
        assert_eq!(try_it(rule, hash, keyed, "", ""), Ok(()), "{rule}");
    }
    // monitoring's one command, another user, other hosts, a rule taken back, and what isn't
    // resolved here
    for rule in [
        "alice ALL=(root) NOPASSWD: /usr/lib/nagios/plugins/check_raid",
        "alice ALL=(www-data) ALL",
        "alice ALL=(:adm) ALL",
        "alice ALL=(ALL, !root) ALL",
        "alice web=(ALL) ALL",
        "alice ALL=(ALL) ALL\nalice ALL=(ALL) !ALL",
        "alice ALL=(ALL) ALL, !SHELLS",
        "alice ALL=(ALL) ALL, !/usr/bin/*",
        "alice ALL=(ALL) ALL\n%ssh ALL = ALL, !ALL",
        "ALL, !alice ALL=(ALL) ALL",
        "alice ALL=(ALL) CHROOT=/srv ALL",
        "alice ALL=(ALL) NOEXEC: ALL",
        "Defaults runas_default=www-data\nalice ALL=ALL",
        "User_Alias ALICE = alice\nALICE ALL=/bin/ls",
        "alice ALL=(ALL) /bin/echo ALL",
    ] {
        let e = try_it(rule, hash, keyed, "", "").expect_err(rule);
        assert!(e.contains("lock you out"), "{e}");
    }
    let sudo = "alice ALL=(ALL) ALL";
    // a password sudo asks for: hers, unless it asks for none, or for root's
    for (rules, shadow, ok) in [
        (sudo, locked, false),
        ("alice ALL=(ALL) NOPASSWD: ALL", locked, true),
        ("alice ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL", locked, false),
        ("Defaults !authenticate\nalice ALL=(ALL) ALL", locked, true),
        ("Defaults !authenticate\nalice ALL=(ALL) PASSWD: ALL", locked, false),
        ("Defaults:alice !authenticate\nalice ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL", locked, false),
        ("Defaults targetpw\nalice ALL=(ALL) ALL", "root:!:1::::::\nalice:$y$j9T$x:1::::::\n", false),
        // expired long ago
        (sudo, "root:!:1::::::\nalice:$y$j9T$x:1:::::100:\n", false),
    ] {
        assert_eq!(try_it(rules, shadow, keyed, "", "").is_ok(), ok, "{rules} {shadow}");
    }
    // the SSH server: keys that only run one command, access lists, methods, Match blocks
    for (keys, t, conf, ok) in [
        ("", "", "", true),
        ("", "passwordauthentication no\n", "", false),
        (keyed, "passwordauthentication no\n", "", true),
        (limited, "passwordauthentication no\n", "", false),
        (keyed, "passwordauthentication no\npubkeyauthentication no\n", "", false),
        (keyed, "passwordauthentication no\nauthorizedkeysfile /etc/ssh/keys/%u\n", "", false),
        (keyed, "allowusers root\nallowusers bob\n", "", false),
        (keyed, "allowusers root\nallowusers al*\n", "", true),
        (keyed, "allowusers alice@10.0.0.*\n", "", false),
        (keyed, "allowusers root\nallowusers alice@*\n", "", true),
        (keyed, "denyusers alice\n", "", false),
        (keyed, "allowgroups ssh\n", "", true),
        (keyed, "allowgroups admins\n", "", false),
        (keyed, "denygroups ssh\n", "", false),
        (keyed, "authenticationmethods publickey,password\n", "", true),
        ("", "authenticationmethods publickey,password\n", "", false),
        (keyed, "authenticationmethods publickey,keyboard-interactive:pam publickey,hostbased\n", "", false),
        (keyed, "forcecommand internal-sftp\n", "", false),
        (keyed, "", "Match Group sftponly\n ForceCommand internal-sftp\nMatch User git,!alice\n PasswordAuthentication no\n PubkeyAuthentication no", true),
        (keyed, "", "Match User al*\n ForceCommand /bin/false", false),
        (keyed, "", "Match Address *,!10.0.0.0/8\n PasswordAuthentication no", true),
        ("", "", "Match Address *,!10.0.0.0/8\n PasswordAuthentication no", false),
        (keyed, "", "Match Group ssh\n DenyUsers alice", false),
    ] {
        assert_eq!(try_it(sudo, hash, keys, t, conf).is_ok(), ok, "{keys:?} {t:?} {conf:?}");
    }
    // sudo gone, its sudoers left behind; doas in its place
    std::fs::remove_file(root.p("/usr/bin/sudo")).unwrap();
    assert!(try_it(sudo, hash, keyed, "", "").is_err());
    for (conf, ok) in [("permit persist alice", true), ("permit nopass alice as root cmd reboot", false), ("permit alice as www-data", false), ("permit :ssh\ndeny alice", false), ("deny :ssh\npermit nopass setenv { A=b } alice", true), ("permit 1000 as root", true)] {
        root.write_atomic("/etc/doas.conf", format!("{conf}\n").as_bytes(), 0o400, None).unwrap();
        assert_eq!(try_it(sudo, hash, keyed, "", "").is_ok(), ok, "{conf}");
    }
    let _ = std::fs::remove_dir_all(&root.0);
}

/// An admin sshd or PAM turns away doesn't count as one who can get in, and the refusal says what
/// about which account isn't certain. Each of these was tried with a real sshd: with root logins
/// off as well, nobody got in.
#[test]
fn root_login_fix_wants_an_admin_sshd_lets_in() {
    let root = ssh_root("sshd-guard-in", true);
    let day = crate::util::now_epoch() / 86_400;
    root.write_atomic("/etc/sudoers", b"alice ALL=(ALL) NOPASSWD: ALL\n", 0o440, None).unwrap();
    let try_it = |t: &str| {
        let own: String = SSHD_T.lines().filter(|l| !t.lines().chain(["passwordauthentication no"]).any(|x| x.split(' ').next() == l.split(' ').next())).map(|l| format!("{l}\n")).collect();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, &format!("passwordauthentication no\n{t}{own}"))]);
        plan_fix(&ctx, &[&check("ssh-root-login")]).map(|_| ())
    };
    let shadow = |aging: &str| root.write_atomic("/etc/shadow", format!("root:$y$j9T$x:19000::::::\nalice:!:{aging}\n").as_bytes(), 0o640, None).unwrap();
    let keyed = format!("{KEY} alice@laptop\n");
    alices_keys(&root, &keyed);
    let no = |t: &str, why: &str| {
        let e = try_it(t).expect_err(why);
        assert!(e.contains("lock you out") && e.contains("(alice: ") && e.contains(why), "{why}: {e}");
    };
    // the age of the password (shadow(5)): the last change, the days it lasts, those after it
    for (aging, ok) in [
        (format!("{}:0:99999:7:::", day - 5000), true),
        (format!("{}:0:365:7:30::", day - 364), true),
        ("19000::::::".to_string(), true),
        ("::::::".to_string(), true),
        (format!("{}:0:365:7:30::", day - 400), false),
        (format!("{}:0:365:7:::", day - 366), false),
    ] {
        shadow(&aging);
        if ok { assert_eq!(try_it(""), Ok(()), "{aging}") } else { no("", "its password expired") }
    }
    shadow("0:0:99999:7:::");
    no("", "changed at the next login");
    shadow("19000::::::");
    // who may change the file and the folders above it, and whether she can read it herself
    let modes: &[(&str, u32, u32, &str)] = &[
        ("/home/alice/.ssh", 0o775, 0o755, "/home/alice/.ssh can be changed by others (mode 0775)"),
        ("/home/alice", 0o777, 0o755, "/home/alice can be changed by others"),
        ("/home/alice/.ssh/authorized_keys", 0o666, 0o600, "authorized_keys can be changed by others"),
        ("/home/alice/.ssh/authorized_keys", 0o000, 0o600, "can't be read by alice"),
    ];
    for (p, bad, good, why) in modes {
        let mode = |m: u32| std::fs::set_permissions(root.p(p), std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
        mode(*bad);
        // (whoever runs the tests can't read a file of mode 0 either, unless it is root)
        if *bad != 0 || crate::util::is_root() {
            no("", why);
        }
        mode(*good);
    }
    assert_eq!(try_it("strictmodes no\n"), Ok(()));
    if crate::util::is_root() {
        let owner = |p: &str, u: u32| std::os::unix::fs::chown(root.p(p), Some(u), Some(u)).unwrap();
        owner("/home/alice/.ssh", 1234);
        no("", "/home/alice/.ssh belongs to uid 1234");
        owner("/home/alice/.ssh", 1000);
        // left by root with a umask of 077
        owner("/home/alice/.ssh/authorized_keys", 0);
        no("", "can't be read by alice");
        owner("/home/alice/.ssh/authorized_keys", 1000);
    }
    // the key: its options, its kind and size, where sshd looks for it
    let rsa = |old: bool| format!("{} x\n", if old { "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCp/+9VVqHXnwOfR0+4qdIOGUgKH3oWlDojypUOzSGMesyjQPT4tMsaxe65RbqLZ/ws8OmUaMikO3WjkveIHB2UdWhKZDIlqJZlpSAapC6Ie3++zlzcmN/qndzRIsoGrFSxWLphjHDkKBexxrU/U8k8a6NXBS19OY9ZKEeXQq3DqQ==" } else { "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDFlp9/WfRfmjhe94REP3VHIG04+41rPozbkCSH9cggvE4+kg4YztWdFpJ7E4KyCJ6dSNItGO1381uH2wHU5YbJXiJUvOJ5tviRMasBTe2b0pIhVobbPDdSMB6ubYEF4m6ghACyXuyaFmXUMAr6eI1joALeS9F/XM7ltoe1Z2XosMCb+rFy1y5VHGa+zv3A/m2fl7vU57Rze+FPgkfhsK7O+20PFbBaphBlki4ums/W8J7a0EC28Gs3Je+k/caYli+i1rEmH0KYZuIHXxjxuxHgr2LxPe6gXW5astIZ6aMJgAV6uKckI4fVe4IHJkWWO2xXAdAGY826A2gAK0/e9JrFAoAq6qAaHZk5xLyRs97/sq53QNYxXnIGXjWOL2f7bUKezsFWw9GzjxDDGANbbHbwFn8qMhNCkRT1LwShK7JUuuETNmYupMRgRYfcU+nQPTy4oOTU7l5Na7L495Fc5APRKMOU5GgWeb3XREQz6SyyWDz6bMjUqrSrTRjJuUE73XM=" });
    for (keys, t, why) in [
        (format!("from=\"192.0.2.7\" {KEY}\n"), "", "is limited (from)"),
        (format!("environment=\"A=b, c\",expiry-time=\"20200101\" {KEY}\n"), "", "is limited (expiry-time)"),
        (format!("cert-authority {KEY}\n"), "", "is limited (cert-authority)"),
        ("ssh-ed25519 AAAAC3Nza cut short\n".into(), "", "it has no key"),
        (keyed.clone(), "authorizedkeysfile none\n", "AuthorizedKeysFile none"),
        (keyed.clone(), "pubkeyacceptedalgorithms rsa-sha2-512,ecdsa-sha2-nistp256\n", "of a kind sshd doesn't take here (ssh-ed25519)"),
        (keyed.clone(), "revokedkeys /etc/ssh/revoked\n", "RevokedKeys"),
        (rsa(true), "requiredrsasize 2048\n", "shorter than the 2048 bits"),
        // a code may be asked for, and whether she has one isn't known
        (keyed.clone(), "authenticationmethods publickey,keyboard-interactive\n", "asks it for keyboard-interactive as well (AuthenticationMethods publickey,keyboard-interactive)"),
    ] {
        alices_keys(&root, &keys);
        no(t, why);
    }
    for (keys, t) in [
        (format!("no-X11-forwarding,environment=\"A=b, from=c\" {KEY}\n"), ""),
        (format!("from=\"192.0.2.7\" {KEY}\n{KEY} again\n"), ""),
        (rsa(false), "requiredrsasize 2048\npubkeyacceptedalgorithms rsa-sha2-512,ssh-ed25519\n"),
        (keyed.clone(), "authenticationmethods publickey,keyboard-interactive publickey\n"),
    ] {
        alices_keys(&root, &keys);
        assert_eq!(try_it(t), Ok(()), "{keys} {t}");
    }
    alices_keys(&root, &keyed);
    // what PAM's account rules add, on Arch and with authselect's with-pamaccess among others
    let file = |p: &str, t: &str| root.write_atomic(p, t.as_bytes(), 0o644, None).unwrap();
    file("/etc/pam.d/sshd", "account include system-login\n");
    file("/etc/pam.d/system-login", "account required pam_access.so\naccount required pam_nologin.so\naccount sufficient pam_succeed_if.so uid < 1000 quiet\naccount required pam_unix.so\naccount required pam_time.so\n");
    file("/etc/security/access.conf", "# -:ALL EXCEPT root:tty1\n");
    assert_eq!(try_it(""), Ok(()));
    file("/etc/security/access.conf", "+:root:ALL\n-:ALL:ALL\n");
    no("", "/etc/security/access.conf has rules");
    file("/etc/pam.d/system-login", "account required pam_listfile.so item=user sense=allow file=/etc/ssh/allowed onerr=fail\naccount required pam_unix.so\n");
    no("", "pam_listfile.so in the account rules");
    file("/etc/pam.d/system-login", "account required pam_unix.so\n");
    assert_eq!(try_it(""), Ok(()));
    file("/etc/nologin", "maintenance\n");
    no("", "/etc/nologin");
    std::fs::remove_file(root.p("/etc/nologin")).unwrap();
    // a shell that isn't there
    root.write_atomic("/etc/passwd", b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/usr/bin/fish\n", 0o644, None).unwrap();
    no("", "its shell /usr/bin/fish");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// In a batch (fix --failed, several chosen in the panel, a profile), a fix that can't be made
/// here is left out and named in the preview while the rest go ahead; chosen alone, it is the
/// error; when none can be made, the reasons are the error.
#[test]
fn batch_leaves_out_what_cant_be_fixed() {
    let root = ssh_root("batch-leftout", true);
    root.chmod("/etc/shadow", 0o644).unwrap();
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T)]);
    let plan = plan_fix(&ctx, &[&check("ssh-root-login"), &check("files-shadow")]).unwrap();
    assert!(plan.notes[0].starts_with("left out, can't be fixed here: ssh-root-login: refusing to turn off root logins"), "{:?}", plan.notes);
    assert!(plan.steps.contains(&Step::Chmod { path: "/etc/shadow".into(), mode: 0o640 }));
    assert!(plan_fix(&ctx, &[&check("ssh-root-login")]).unwrap_err().starts_with("ssh-root-login: refusing"));
    root.chmod("/etc/shadow", 0o640).unwrap();
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, SSHD_T)]);
    let both = plan_fix(&ctx, &[&check("ssh-root-login"), &check("files-shadow")]);
    if root.stat("/etc/shadow").unwrap().uid == 0 {
        // shadow is right now: nothing in the batch can be made
        assert!(both.unwrap_err().starts_with("none of these can be fixed here: ssh-root-login"));
    } else {
        // run by a user other than root, the test's /etc/shadow is that user's, so giving it to
        // root is still to do, and the SSH change is still the one left out
        let plan = both.unwrap();
        assert_eq!(plan.steps, vec![Step::Chown { path: "/etc/shadow".into(), uid: 0, gid: 0 }]);
        assert!(plan.notes[0].starts_with("left out, can't be fixed here: ssh-root-login"), "{:?}", plan.notes);
    }
    let _ = std::fs::remove_dir_all(&root.0);
}

/// What sudoers and doas.conf grant, read roughly: users and %groups on lines with ALL;
/// doas permit rules with their options skipped.
#[test]
fn sudo_and_doas_grants() {
    let (u, g) = super::sudo_grants("# %wheel ALL=(ALL) ALL\nDefaults:alice !requiretty\nroot ALL=(ALL) ALL\n%admin ALL=(ALL) ALL\nbob host=(root) /usr/bin/systemctl\nUser_Alias OPS = carol\n%#27 ALL=(ALL) ALL\n");
    assert_eq!((u.into_iter().collect::<std::collections::BTreeSet<_>>(), g.into_iter().collect::<std::collections::BTreeSet<_>>()), (["root".to_string()].into(), ["admin".to_string()].into()));
    let (u, g) = super::admins::doas_grants("deny :guests\npermit nopass keepenv dave as root cmd reboot\npermit setenv { -ENV PS1=$DOAS_PS1 } :staff # admins\n");
    assert!(u.contains("dave") && g.contains("staff") && !g.contains("guests") && u.len() == 1 && g.len() == 1);
}

/// Without root (no sshd -T), values come from the files up to the first Match, defaults fill
/// the gaps, and the algorithm lists can't be judged.
#[test]
fn sshd_without_root_reads_files() {
    let root = ssh_root("sshd-files", true);
    root.write_atomic("/etc/ssh/sshd_config.d/10-x.conf", b"MaxAuthTries 3\nmatch user bob\nMaxAuthTries 9\n", 0o600, None).unwrap();
    let mut ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    ctx.is_root = false;
    let f = evaluate(&ctx, &check("ssh-max-auth-tries"));
    // 3 in the global section; bob's Match block allows 9
    assert_eq!(f.status, Status::Warn, "{f:?}");
    assert!(f.detail.starts_with("MaxAuthTries 3") && f.detail.contains("from the config files"), "{f:?}");
    assert_eq!(evaluate(&ctx, &check("ssh-root-login")).status, Status::Fail, "default prohibit-password isn't 'no'");
    assert_eq!(evaluate(&ctx, &check("ssh-macs")).status, Status::Error, "lists need sshd -T");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Modes that are too wide are reported and narrowed; a host key keeps group read only with the
/// ssh_keys group (not here, so 0600); a missing file is N/A.
#[test]
fn file_modes_and_ownership() {
    let root = tree("files", &[("/etc/passwd", "root:x:0:0::/root:/bin/bash\n"), ("/etc/group", "root:x:0:\nshadow:x:42:\n"), ("/etc/shadow", "root:*:1::::::\n"), ("/etc/ssh/ssh_host_ed25519_key", "k")]);
    root.chmod("/etc/shadow", 0o644).unwrap();
    root.chmod("/etc/ssh/ssh_host_ed25519_key", 0o640).unwrap();
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let f = evaluate(&ctx, &check("files-shadow"));
    assert_eq!(f.status, Status::Fail);
    assert!(f.items[0].contains("mode 0644 (max 0640)"), "{f:?}");
    // the test runs as root or as a user; either way the owner check depends on the uid
    let plan = plan_fix(&ctx, &[&check("files-shadow"), &check("ssh-hostkey-private")]).unwrap();
    assert!(plan.steps.contains(&Step::Chmod { path: "/etc/shadow".into(), mode: 0o640 }));
    assert!(plan.steps.contains(&Step::Chmod { path: "/etc/ssh/ssh_host_ed25519_key".into(), mode: 0o600 }));
    assert_eq!(evaluate(&ctx, &check("boot-grub-perms")).status, Status::Na);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Every state of a module (blocked, absent, loadable, built in, half-blocked); the fix blocks
/// only what it can and notes a module that stays loaded.
#[test]
fn module_states() {
    let root = tree("modules", &[("/proc/modules", "sctp 450560 2 - Live 0x0\n"), ("/bin/false", "")]);
    let ctx = Ctx::fake(
        root.clone(),
        Family::Debian,
        &[
            ("modprobe --showconfig", 0, "install cramfs /bin/false\nblacklist cramfs\ninstall usb_storage /bin/true\n"),
            ("modinfo -n cramfs", 0, "/lib/modules/6.8/kernel/fs/cramfs/cramfs.ko.zst\n"),
            ("modinfo -n freevxfs", 1, ""),
            ("modinfo -n hfs", 0, "/lib/modules/6.8/kernel/fs/hfs/hfs.ko.zst\n"),
            ("modinfo -n hfsplus", 0, "(builtin)\n"),
            ("modinfo -n jffs2", 1, ""),
            ("modinfo -n usb-storage", 0, "/lib/modules/x/usb-storage.ko\n"),
            ("modinfo -n sctp", 0, "/lib/modules/x/sctp.ko\n"),
        ],
    );
    let f = evaluate(&ctx, &check("mod-legacy-fs"));
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.items, vec!["cramfs: blocked", "freevxfs: not available in this kernel", "hfs: loadable on demand", "hfsplus: built into the kernel, so modprobe can't block it", "jffs2: not available in this kernel"]);
    assert_eq!(evaluate(&ctx, &check("mod-usb-storage")).items, vec!["usb-storage: install is blocked but it isn't blacklisted"]);
    let plan = plan_fix(&ctx, &[&check("mod-legacy-fs"), &check("mod-net-protocols")]).unwrap();
    let Some(Step::Write { content, .. }) = plan.steps.first() else { panic!() };
    assert!(content.contains("install hfs /bin/false\nblacklist hfs") && content.contains("install sctp /bin/false"));
    assert!(!content.contains("hfsplus"), "built-in modules can't be blocked");
    assert!(plan.notes.iter().any(|n| n.contains("sctp stays loaded")));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// An enabled socket is disabled with its inverse as the undo, units that aren't found are
/// skipped, removed packages (rc) don't count, and apt's simulation shows what else would go.
#[test]
fn services_and_packages() {
    let root = tree("svc", &[]);
    let show = "Id=cups.socket\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\nId=cups.path\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n\nId=cups.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n";
    let ctx = Ctx::fake(
        root.clone(),
        Family::Debian,
        &[
            ("systemctl show --property=Id,LoadState,UnitFileState,ActiveState cups.socket cups.path cups.service", 0, show),
            ("dpkg-query -W -f ${db:Status-Abbrev}\t${binary:Package}\t${Version}\n", 0, "ii \ttelnetd\t0.17\nii \tbash\t5.2\nrc \txinetd\t2.3\n"),
            ("apt-get -s remove telnetd", 0, "Remv telnetd [0.17]\nRemv openbsd-inetd [0.20]\n"),
        ],
    );
    let f = evaluate(&ctx, &check("svc-cups"));
    assert_eq!((f.status, f.items.clone()), (Status::Fail, vec!["cups.socket: enabled, active".to_string()]));
    let plan = plan_fix(&ctx, &[&check("svc-cups")]).unwrap();
    assert_eq!(plan.steps, vec![Step::run_undo(&["systemctl", "disable", "--now", "cups.socket"], &["systemctl", "enable", "--now", "cups.socket"])]);
    let p = evaluate(&ctx, &check("svc-legacy-servers"));
    assert_eq!((p.status, p.items.clone()), (Status::Fail, vec!["telnetd".to_string()]), "rc (removed) packages don't count");
    let plan = plan_fix(&ctx, &[&check("svc-legacy-servers")]).unwrap();
    assert!(plan.notes.iter().any(|n| n == "apt will remove: telnetd, openbsd-inetd"));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// login.defs keys change on the line that sets them, not in a comment that mentions them,
/// and an unset key is judged by its default.
#[test]
fn login_defs_edits_in_place() {
    let root = tree("logindefs", &[("/etc/login.defs", "# comment PASS_MAX_DAYS 1\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nUMASK\t\t022\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    assert_eq!(evaluate(&ctx, &check("acct-umask")).status, Status::Fail);
    // unset gives no warning at all (login.defs(5))
    assert_eq!(evaluate(&ctx, &check("acct-pass-warn-age")).status, Status::Fail);
    let plan = plan_fix(&ctx, &[&check("acct-pass-max-days"), &check("acct-umask"), &check("acct-pass-min-days")]).unwrap();
    let Some(Step::Write { content, .. }) = plan.steps.first() else { panic!() };
    assert_eq!(content, "# comment PASS_MAX_DAYS 1\nPASS_MAX_DAYS\t365\nPASS_MIN_DAYS\t1\nUMASK\t\t027\n", "with the blanks that were there");
    assert_eq!(plan.steps.len(), 1);
    // a key set twice: the last line counts, and the fix leaves one
    root.write_atomic("/etc/login.defs", b"PASS_MAX_DAYS 365\nUMASK 022\nPASS_MAX_DAYS 99999\n", 0o644, None).unwrap();
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    assert_eq!(evaluate(&ctx, &check("acct-pass-max-days")).status, Status::Fail);
    let plan = plan_fix(&ctx, &[&check("acct-pass-max-days")]).unwrap();
    let Some(Step::Write { content, .. }) = plan.steps.first() else { panic!() };
    assert_eq!(content, "PASS_MAX_DAYS 365\nUMASK 022\n");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// The boot loader password: a stock RHEL grub.cfg names superusers and password_pbkdf2 without
/// having either (01_users asks for user.cfg), so only the hash itself counts; commented lines
/// don't.
#[test]
fn grub_password_needs_a_hash() {
    let rhel = "### BEGIN /etc/grub.d/01_users ###\nif [ -f ${prefix}/user.cfg ]; then\n  source ${prefix}/user.cfg\n  if [ -n \"${GRUB2_PASSWORD}\" ]; then\n    set superusers=\"root\"\n    export superusers\n    password_pbkdf2 root ${GRUB2_PASSWORD}\n  fi\nfi\n### END /etc/grub.d/01_users ###\n";
    let own = "set superusers=\"admin\"\npassword_pbkdf2 admin grub.pbkdf2.sha512.10000.AB.CD\n";
    let run = |tag: &str, files: &[(&str, &str)]| {
        let root = tree(tag, files);
        let f = evaluate(&Ctx::fake(root.clone(), Family::Rhel, &[]), &check("boot-grub-password"));
        let _ = std::fs::remove_dir_all(&root.0);
        f.status
    };
    let hash = "GRUB2_PASSWORD=grub.pbkdf2.sha512.10000.AB.CD\n";
    assert_eq!(run("grub-rhel", &[("/boot/grub2/grub.cfg", rhel)]), Status::Fail);
    assert_eq!(run("grub-rhel-empty", &[("/boot/grub2/grub.cfg", rhel), ("/boot/grub2/user.cfg", "GRUB2_PASSWORD=\n")]), Status::Fail);
    assert_eq!(run("grub-rhel-set", &[("/boot/grub2/grub.cfg", rhel), ("/boot/grub2/user.cfg", hash)]), Status::Pass);
    assert_eq!(run("grub-rhel8-efi", &[("/boot/grub2/grub.cfg", rhel), ("/boot/efi/EFI/redhat/user.cfg", hash)]), Status::Pass);
    assert_eq!(run("grub-own", &[("/boot/grub/grub.cfg", own)]), Status::Pass);
    assert_eq!(run("grub-comment", &[("/boot/grub/grub.cfg", "#set superusers=\"admin\"\n# password_pbkdf2 admin grub.pbkdf2.sha512.1.A.B\n")]), Status::Fail);
    assert_eq!(run("grub-no-user", &[("/boot/grub/grub.cfg", "set superusers=\"\"\npassword_pbkdf2 admin grub.pbkdf2.sha512.1.A.B\n")]), Status::Fail);
}

/// Loaded rule keys are read in both spellings; the rules file watches only paths that exist
/// and covers both ABIs; in a container the kernel checks are N/A.
#[test]
fn audit_rules_and_containers() {
    let root = tree("audit", &[("/etc/passwd", ""), ("/etc/sudoers", ""), ("/etc/localtime", ""), ("/var/log/wtmp", ""), ("/etc/apparmor.d/x", "")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("auditctl -l", 0, "-w /etc/passwd -p wa -k identity\n-a always,exit -F arch=b64 -S adjtimex,settimeofday -F key=time-change\n"), ("auditctl -s", 0, "enabled 1\n"), ("augenrules --load", 0, "")]);
    let f = evaluate(&ctx, &check("log-audit-rules"));
    assert_eq!(f.status, Status::Fail);
    assert!(f.items.iter().any(|i| i.starts_with("scope")) && !f.items.iter().any(|i| i.starts_with("identity") || i.starts_with("time-change")));
    let content = audit_rules_content_for_test(&ctx);
    assert!(content.contains("-w /etc/passwd -p wa -k identity") && !content.contains("/etc/shadow"), "watches only paths that exist");
    assert!(content.contains("-a always,exit -F arch=b32 -S clock_settime -F a0=0x0 -k time-change"));
    assert!(content.contains("-w /etc/apparmor.d -p wa -k MAC-policy"));
    let in_container = Ctx::fake(root.clone(), Family::Debian, &[("systemd-detect-virt --container", 0, "systemd-nspawn\n")]);
    assert!(in_container.in_container);
    assert_eq!(evaluate(&in_container, &check("log-auditd")).status, Status::Na);
    assert_eq!(evaluate(&in_container, &check("mod-usb-storage")).status, Status::Na);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// The rules builder in checks.rs, reached from here.
fn audit_rules_content_for_test(ctx: &Ctx) -> String {
    checks::audit_rules_content(ctx)
}

/// sudo: use_pty unset on 1.9.15 warns, a drop-in with a dot in its name is ignored, and the
/// fix writes a 0440 drop-in that visudo checks. TMOUT without readonly warns. A vendor
/// journald drop-in with Storage=volatile fails.
#[test]
fn sudo_tmout_and_journald() {
    let root = tree(
        "sudo",
        &[
            ("/etc/sudoers", "Defaults\tenv_reset\nDefaults\tmail_badpass\n@includedir /etc/sudoers.d\n"),
            ("/etc/sudoers.d/README", "# comments only\n"),
            ("/etc/sudoers.d/local.conf", "Defaults logfile=/x\n"),
            ("/etc/sudoers.d/10-local", "Defaults:alice !lecture\n"),
            ("/etc/profile.d/tmout.sh", "TMOUT=600\nexport TMOUT\n"),
            ("/etc/systemd/journald.conf", "[Journal]\n#Storage=auto\n"),
            ("/usr/lib/systemd/journald.conf.d/10-x.conf", "[Journal]\nStorage=volatile\n"),
        ],
    );
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sudo -V", 0, "Sudo version 1.9.15p5\n")]);
    assert_eq!(evaluate(&ctx, &check("acct-sudo-pty")).status, Status::Warn, "default since 1.9.14, not explicit");
    assert_eq!(evaluate(&ctx, &check("log-sudo-logfile")).status, Status::Fail, "files with a dot are ignored by sudo");
    let plan = plan_fix(&ctx, &[&check("acct-sudo-pty"), &check("log-sudo-logfile")]).unwrap();
    let Some(Step::Write { content, mode, .. }) = plan.steps.first() else { panic!() };
    assert_eq!(*mode, 0o440);
    assert!(content.ends_with("Defaults use_pty\nDefaults logfile=\"/var/log/sudo.log\"\n"), "{content}");
    assert!(plan.steps.contains(&Step::check(&["visudo", "-c"])));
    assert_eq!(evaluate(&ctx, &check("acct-tmout")).status, Status::Warn, "not readonly");
    let j = evaluate(&ctx, &check("log-journald-persistent"));
    assert_eq!(j.status, Status::Fail, "{j:?}");
    assert!(j.detail.contains("volatile"));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Fixes that can lock someone out stay out of bulk; failing only the high-severity checks
/// gives a partial score; nothing scored gives no score.
#[test]
fn scoring_and_bulk_flags() {
    let cat = catalog::all();
    assert!(!check("ssh-root-login").bulk && !check("svc-firewall").bulk && check("ssh-x11").bulk);
    let findings: Vec<Finding> = cat.iter().map(|c| if c.severity == Severity::High { Finding::fail("x") } else { Finding::pass("x") }).collect();
    let s = score(&cat, &findings).unwrap();
    assert!(s > 50 && s < 100, "{s}");
    assert_eq!(score(&cat, &cat.iter().map(|_| Finding::na("x")).collect::<Vec<_>>()), None);
}

/// The firewall fix starts with the revert timer, allows the port sshd really uses, enables ufw
/// last, and waits 180 seconds for confirmation.
#[test]
fn firewall_plan_has_revert_timer_and_ssh_rule() {
    let root = tree("ufw", &[("/etc/default/ufw", "DEFAULT_INPUT_POLICY=\"DROP\"\n"), ("/etc/ssh/sshd_config", "")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("ufw status verbose", 0, "Status: inactive\n"), ("ufw show added", 0, "Added user rules (see 'ufw status' for running firewall):\n(None)\n"), ("sshd -T", 0, "port 2222\n")]);
    assert_eq!(evaluate(&ctx, &check("svc-firewall")).status, Status::Fail);
    let plan = plan_fix(&ctx, &[&check("svc-firewall")]).unwrap();
    assert!(matches!(&plan.steps[0], Step::Guard { argv } if argv[0] == "systemd-run" && argv.ends_with(&owned(&["ufw", "--force", "disable"]))));
    assert!(plan.steps.contains(&Step::run_undo(&["ufw", "allow", "2222/tcp", "comment", "ctrlpanel: keep SSH reachable"], &["ufw", "delete", "allow", "2222/tcp"])));
    assert_eq!(plan.steps.last(), Some(&Step::run_undo(&["ufw", "--force", "enable"], &["ufw", "--force", "disable"])));
    assert_eq!(plan.keep.as_ref().map(|k| k.secs), Some(180));
    assert!(plan.reversible());
    // Arch's package leaves ufw.service off, and `ufw enable` doesn't turn it on: without this the
    // firewall was gone after a restart, with nothing said
    let unit = |state: &str| {
        let ctx = Ctx::fake(root.clone(), Family::Arch, &[("ufw status verbose", 0, "Status: inactive\n"), ("ufw show added", 0, "(None)\n"), ("sshd -T", 0, "port 22\n"), ("systemctl is-enabled ufw.service", 0, state)]);
        plan_fix(&ctx, &[&check("svc-firewall")]).unwrap().steps.contains(&Step::run_undo(&["systemctl", "enable", "ufw.service"], &["systemctl", "disable", "ufw.service"]))
    };
    assert!(unit("disabled\n") && !unit("enabled\n") && !unit(""));
    // a deny of the administrator's on the SSH port: `ufw allow` would replace it (and rollback
    // lose it), or a narrower deny would stay ahead of the allow; refused either way
    for rule in ["ufw deny 2222/tcp", "ufw reject 2222", "ufw deny from 10.0.0.0/8 to any port 2222 proto tcp", "ufw deny in on eth0 to any port 2222"] {
        let added = format!("Added user rules (see 'ufw status' for running firewall):\n{rule}\n");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("ufw status verbose", 0, "Status: inactive\n"), ("ufw show added", 0, &added), ("sshd -T", 0, "port 2222\n")]);
        let err = plan_fix(&ctx, &[&check("svc-firewall")]).unwrap_err();
        assert!(err.contains(rule) && err.contains("won't override"), "{rule}: {err}");
    }
    // a rule for a port that only starts with the digits of SSH's, or for UDP, lets nobody in there
    for (rule, enough) in [("ufw limit 2222/tcp", false), ("ufw limit 22/udp", false), ("ufw allow 22/udp", false), ("ufw limit 22/tcp", true), ("ufw allow 22", true), ("ufw allow OpenSSH", true), ("ufw deny in on eth1\nufw allow 22/tcp", true)] {
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("ufw status verbose", 0, "Status: inactive\n"), ("ufw show added", 0, rule), ("sshd -T", 0, "port 22\n")]);
        let adds = plan_fix(&ctx, &[&check("svc-firewall")]).unwrap().steps.iter().any(|s| matches!(s, Step::Run { argv, .. } if argv.starts_with(&owned(&["ufw", "allow", "22/tcp"]))));
        assert_eq!(adds, !enough, "{rule}");
    }
    // denies elsewhere don't count: another port, an allow, a port number that's only a prefix
    for rule in ["ufw deny 80/tcp", "ufw allow 2222/tcp", "ufw deny 22220/tcp", "ufw deny from 10.2.22.2"] {
        let added = format!("Added user rules (see 'ufw status' for running firewall):\n{rule}\n");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("ufw status verbose", 0, "Status: inactive\n"), ("ufw show added", 0, &added), ("sshd -T", 0, "port 2222\n")]);
        assert!(plan_fix(&ctx, &[&check("svc-firewall")]).is_ok(), "{rule}");
    }
    assert_eq!(super::checks::ufw_denies("ufw deny ssh\n", "22").as_deref(), Some("ufw deny ssh"));
    assert_eq!(super::checks::ufw_denies("ufw limit 22/tcp\nufw deny OpenSSH\n", "22").as_deref(), Some("ufw deny OpenSSH"));
    // as `ufw show added` prints them (ufw 0.36.2)
    let added = "Added user rules (see 'ufw status' for running firewall):\nufw allow 80,443/tcp\nufw allow 8000:8010/tcp\nufw allow in on eth0 to any port 5432 proto tcp\nufw allow from 10.0.0.0/8 to any port 3306\nufw allow 'Nginx Full'\nufw allow Postfix\nufw allow 53/udp\nufw deny 25\nufw route allow 9999\nufw allow out 7777\nufw allow 9100/tcp comment 'node exporter 9101'\nufw limit 2222\nufw allow to any port 514 proto udp\n";
    let apps = "[Nginx HTTP]\nports=80/tcp\n\n[Nginx Full]\ntitle=x\nports=8080,8443/tcp\n[Postfix]\nports=587/tcp|69/udp\n";
    use super::checks::{LetsIn, ufw_lets_in};
    let some = |v: &[&str]| LetsIn::Some(owned(v));
    let is = |what: LetsIn| (1..10_000).filter(|p| ufw_lets_in(added, apps, *p) == what).collect::<Vec<u16>>();
    assert_eq!(is(LetsIn::Everybody), [80, 443, 587, 2222, 8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009, 8010, 8080, 8443, 9100]);
    assert_eq!((is(some(&["from 10.0.0.0/8"])), is(some(&["in on eth0"]))), (vec![3306], vec![5432]));
    // everything from one place, or on one interface: closed to all others
    assert_eq!(ufw_lets_in("ufw allow from 10.1.2.3\nufw allow in on wg0 to 10.9.0.1 port 4000\n", "", 4000), some(&["from 10.1.2.3", "in on wg0 to 10.9.0.1"]));
    assert_eq!(ufw_lets_in("ufw allow from 10.1.2.3\nufw allow 4000\n", "", 4000), LetsIn::Everybody);
    assert_eq!(ufw_lets_in("", apps, 80), LetsIn::Nobody);
    // with a word more, and the first rule that fits decides
    for (rules, want) in [
        ("ufw allow log 443/tcp", LetsIn::Everybody),
        ("ufw allow log-all 443", LetsIn::Everybody),
        ("ufw allow in 443", LetsIn::Everybody),
        ("ufw allow from any to any port 443 proto tcp", LetsIn::Everybody),
        ("ufw allow in on eth0 log to any app 'Nginx Full'", LetsIn::Nobody),
        ("ufw deny 443\nufw allow 443", LetsIn::Nobody),
        // what comes from a port isn't what goes to it
        ("ufw allow from any port 53", some(&["from port 53"])),
        ("ufw allow from any port 53 to any port 443 proto tcp", some(&["from port 53"])),
        ("ufw allow from any app 'Nginx Full'", some(&["from app Nginx Full"])),
        ("ufw deny from 10.0.0.1\nufw allow 443", LetsIn::Everybody),
        ("ufw deny in on eth1\nufw deny in on eth2 from 10.0.0.1\nufw allow 443", LetsIn::NotOn(vec!["eth1".into()])),
        ("ufw allow from 10.0.0.1\nufw deny 443\nufw allow 443", some(&["from 10.0.0.1"])),
        ("ufw route allow 443\nufw allow out 443\nufw allow 443/udp\nufw", LetsIn::Nobody),
    ] {
        assert_eq!(ufw_lets_in(rules, apps, 443), want, "{rules}");
    }
    assert_eq!(ufw_lets_in("ufw allow in on eth0 log to any app 'Nginx Full'", apps, 8443), some(&["in on eth0"]));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// firewalld: SSH ports the default zone doesn't allow are added to it before firewalld starts
/// (Fedora's public zone allows ssh; drop doesn't), and a zone that accepts everything needs nothing.
#[test]
fn firewalld_plan_allows_ssh_in_the_default_zone() {
    let root = tree("firewalld", &[("/etc/ssh/sshd_config", "")]);
    let fw = |zone: &str, services: &str, ports: &str, target: &str, sshd: &str| -> Plan {
        let z = format!("--zone={zone}");
        let cmds = [
            ("firewall-cmd --state".to_string(), 252, "not running\n".to_string()),
            ("firewall-offline-cmd --get-default-zone".to_string(), 0, format!("{zone}\n")),
            (format!("firewall-offline-cmd {z} --list-services"), 0, format!("{services}\n")),
            (format!("firewall-offline-cmd {z} --list-ports"), 0, format!("{ports}\n")),
            (format!("firewall-offline-cmd {z} --get-target"), 0, format!("{target}\n")),
            ("sshd -T".to_string(), 0, sshd.to_string()),
        ];
        let refs: Vec<(&str, i32, &str)> = cmds.iter().map(|(a, b, c)| (a.as_str(), *b, c.as_str())).collect();
        let ctx = Ctx::fake(root.clone(), Family::Rhel, &refs);
        plan_fix(&ctx, &[&check("svc-firewall")]).unwrap()
    };
    let runs = |p: &Plan| p.steps.iter().filter_map(|s| if let Step::Run { argv, .. } = s { Some(argv.join(" ")) } else { None }).filter(|a| a != "true").collect::<Vec<_>>();
    // Fedora's public zone: ssh is there, only the extra port is added
    let p = fw("public", "dhcpv6-client mdns ssh", "", "default", "port 22\nport 2222\n");
    assert_eq!(runs(&p), ["firewall-offline-cmd --zone=public --add-port=2222/tcp", "systemctl enable --now firewalld.service"]);
    // the administrator chose drop: ssh is added to it, and the note names the zone
    let p = fw("drop", "", "", "DROP", "port 22\n");
    assert_eq!(runs(&p), ["firewall-offline-cmd --zone=drop --add-service=ssh", "systemctl enable --now firewalld.service"]);
    assert!(p.steps.contains(&Step::run_undo(&["firewall-offline-cmd", "--zone=drop", "--add-service=ssh"], &["firewall-offline-cmd", "--zone=drop", "--remove-service-from-zone=ssh"])));
    assert!(p.notes.iter().any(|n| n.contains("default zone is drop")));
    // trusted accepts everything
    assert_eq!(runs(&fw("trusted", "", "", "ACCEPT", "port 22\n")), ["systemctl enable --now firewalld.service"]);
    // started, firewalld must answer before anything else happens (a stop during its start leaves
    // its table loaded), and a rollback clears such a leftover after stopping it
    let p = fw("public", "ssh", "", "default", "port 22\n");
    assert_eq!(p.steps.last(), Some(&Step::Check { argv: owned(&["firewall-cmd", "--state"]) }));
    let cleanup = p.steps.iter().position(|s| matches!(s, Step::Run { undo: Some(u), .. } if u.join(" ").contains("nft delete table inet firewalld"))).unwrap();
    let enable = p.steps.iter().position(|s| matches!(s, Step::Run { argv, .. } if argv.join(" ") == "systemctl enable --now firewalld.service")).unwrap();
    assert!(cleanup < enable, "undone after the stop");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Positives from public reporting fail and negatives pass; the module checks are N/A in a
/// container; the ld.so.preload fix renames the file and rolls back.
#[test]
fn loader_and_module_integrity_checks() {
    // positives taken from public reporting: TeamTNT's libprocesshider build in ld.so.preload
    // (AT&T Alien Labs), sudo keeping LD_PRELOAD, kernel.modprobe pointed elsewhere, a
    // modprobe.d install hook, and a module unlinked from /proc/modules but left in sysfs
    let root = tree(
        "integrity",
        &[
            ("/etc/ld.so.preload", "/usr/local/lib/systemhealt.so\n"),
            ("/usr/local/lib/systemhealt.so", ""),
            ("/etc/sudoers", "Defaults env_reset\nDefaults env_keep += \"LD_PRELOAD LD_LIBRARY_PATH\"\n"),
            ("/proc/modules", "zfs 1 0 - Live 0x0 (PO)\n"),
            ("/proc/sys/kernel/modprobe", "/tmp/.m\n"),
            ("/proc/sys/kernel/tainted", "4097\n"),
            ("/sys/module/zfs/initstate", "live\n"),
            ("/sys/module/zfs/taint", "PO\n"),
            ("/sys/module/hideme/initstate", "live\n"),
            ("/etc/modprobe.d/x.conf", "install pcspkr /usr/local/bin/.u\ninstall usb-storage /bin/false\n"),
        ],
    );
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let st = |id: &str| evaluate(&ctx, &check(id));
    for id in ["preload-file", "sudo-ld-env", "mod-autoload-helper", "mod-install-hooks", "mod-hidden"] {
        assert_eq!(st(id).status, Status::Fail, "{id}: {:?}", st(id));
    }
    assert!(st("mod-install-hooks").items.iter().all(|i| !i.contains("usb-storage")), "a /bin/false block is not a hook");
    assert_eq!(st("hidden-processes").status, Status::Pass);
    assert_eq!(st("preload-env").status, Status::Pass);
    // the fix renames the file, and rollback renames it back
    let plan = plan_fix(&ctx, &[&check("preload-file")]).unwrap();
    let e = Engine::new(root.clone(), false);
    let rec = e.apply(&plan).unwrap();
    assert!(!root.exists("/etc/ld.so.preload") && root.exists("/etc/ld.so.preload.ctrlpanel-off"));
    let ctx2 = Ctx::fake(root.clone(), Family::Debian, &[]);
    assert_eq!(evaluate(&ctx2, &check("preload-file")).status, Status::Pass);
    e.rollback(&rec.id).unwrap();
    assert_eq!(root.read_string("/etc/ld.so.preload").unwrap(), "/usr/local/lib/systemhealt.so\n");

    // negatives: a clean tree, and the module checks inside a container
    let clean = tree("integrity-clean", &[("/etc/sudoers", "Defaults env_reset\n%sudo ALL=(ALL:ALL) ALL\n"), ("/proc/modules", ""), ("/proc/sys/kernel/modprobe", "/sbin/modprobe\n"), ("/sbin/modprobe", "\x7fELF")]);
    let ctx = Ctx::fake(clean, Family::Debian, &[("systemd-detect-virt --container", 0, "lxc\n")]);
    assert_eq!(evaluate(&ctx, &check("preload-file")).status, Status::Pass);
    assert_eq!(evaluate(&ctx, &check("sudo-ld-env")).status, Status::Pass);
    assert_eq!(evaluate(&ctx, &check("mod-hidden")).status, Status::Na);
}

/// Blocking writes ctrlpanel's modprobe.d file; unblocking its last module removes the file;
/// a block in someone else's file is named, not touched.
#[test]
fn block_and_unblock_a_module_from_the_kernel_section() {
    let root = tree("block", &[("/proc/modules", ""), ("/bin/false", ""), ("/etc/modprobe.d/vendor.conf", "blacklist floppy\ninstall floppy /bin/false\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("modprobe --showconfig", 0, "blacklist floppy\ninstall floppy /bin/false\n"), ("modinfo -n pcspkr", 0, "/lib/modules/x/pcspkr.ko\n")]);
    let plan = block_modules_plan(&ctx, &["pcspkr"]).unwrap();
    let e = Engine::new(root.clone(), false);
    e.apply(&plan).unwrap();
    let text = root.read_string(MODPROBE_FILE).unwrap();
    assert!(text.contains("install pcspkr /bin/false") && text.contains("blacklist pcspkr"), "{text}");
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let un = unblock_modules_plan(&ctx, &["pcspkr"]).unwrap();
    e.apply(&un).unwrap();
    assert!(!root.exists(MODPROBE_FILE), "the file held only pcspkr, so it goes (with a backup)");
    let err = unblock_modules_plan(&ctx, &["floppy"]).unwrap_err();
    assert!(err.contains("/etc/modprobe.d/vendor.conf:1"), "{err}");
}

/// Kernel › sysctl: a value set now only, or now and at boot in the custom file (which keeps
/// what it held and sorts last); the same value is refused, as is an unknown key; applying and
/// rolling back puts both the running value and the file back.
#[test]
fn sysctl_set_by_hand() {
    let root = tree("sysctl-hand", &[("/proc/sys/net/ipv4/ip_forward", "0\n"), ("/proc/sys/vm/swappiness", "60\n"), (SYSCTL_CUSTOM, "vm.swappiness = 10\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let p = set_sysctl_plan(&ctx, "net.ipv4.ip_forward", "1", false).unwrap();
    assert!(matches!(p.steps.as_slice(), [Step::Sysctl { key, value }] if key == "net.ipv4.ip_forward" && value == "1"), "{:?}", p.steps);
    let p = set_sysctl_plan(&ctx, "net.ipv4.ip_forward", "1", true).unwrap();
    let Some(Step::Write { path, content, .. }) = p.steps.first() else { panic!("{:?}", p.steps) };
    assert_eq!(path, SYSCTL_CUSTOM);
    assert!(content.contains("net.ipv4.ip_forward = 1") && content.contains("vm.swappiness = 10"), "{content}");
    assert!(set_sysctl_plan(&ctx, "vm.swappiness", "60", false).is_err(), "already that value");
    assert!(set_sysctl_plan(&ctx, "no.such.key", "1", false).is_err());
    assert!(set_sysctl_plan(&ctx, "vm.swappiness", "1\n2", false).is_ok(), "whitespace, newlines too, is folded to spaces");
    let e = Engine::new(root.clone(), false);
    let rec = e.apply(&p).unwrap();
    assert_eq!(root.read_string("/proc/sys/net/ipv4/ip_forward").unwrap().trim(), "1");
    e.rollback(&rec.id).unwrap();
    assert_eq!(root.read_string("/proc/sys/net/ipv4/ip_forward").unwrap().trim(), "0");
    assert_eq!(root.read_string(SYSCTL_CUSTOM).unwrap(), "vm.swappiness = 10\n");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// The journal check when Storage= isn't set: the shipped default and the files decide.
#[test]
fn journald_storage_unset() {
    let case = |tag: &str, files: &[(&str, &str)]| evaluate(&Ctx::fake(tree(tag, files), Family::Debian, &[]), &check("log-journald-persistent"));
    assert_eq!(case("jd-shipped", &[("/etc/systemd/journald.conf", "[Journal]\n#Storage=persistent\n")]).status, Status::Pass);
    assert_eq!(case("jd-run", &[("/etc/systemd/journald.conf", "[Journal]\n#Storage=auto\n"), ("/run/log/journal/abc/system.journal", "x")]).status, Status::Fail);
    assert_eq!(case("jd-disk", &[("/etc/systemd/journald.conf", "[Journal]\n#Storage=auto\n"), ("/var/log/journal/abc/system.journal", "x")]).status, Status::Warn);
    assert_eq!(case("jd-none", &[("/etc/systemd/journald.conf", "[Journal]\n")]).status, Status::Warn);
    assert_eq!(case("jd-set", &[("/etc/systemd/journald.conf", "[Journal]\nStorage=persistent\n")]).status, Status::Pass);
}

/// PAM lockout: missing module fails; on the stack with the default unlock_time (600) it fails
/// for that alone; the Debian fix writes faillock.conf and the pam-auth-update profiles.
#[test]
fn faillock_and_pwquality() {
    let root = tree(
        "pam",
        &[
            ("/etc/pam.d/common-auth", "auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\n"),
            ("/etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3\npassword [success=1 default=ignore] pam_unix.so obscure yescrypt\n"),
            ("/etc/security/pwquality.conf", "# minlen = 8\nminlen = 10\n"),
            ("/etc/security/pwquality.conf.d/50-site.conf", "difok = 4\n"),
            ("/etc/security/faillock.conf", "# deny = 3\n"),
        ],
    );
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("pam-auth-update", 0, "")]);
    let f = evaluate(&ctx, &check("acct-faillock"));
    assert_eq!(f.status, Status::Fail);
    let plan = plan_fix(&ctx, &[&check("acct-faillock")]).unwrap();
    let text = format!("{plan:?}");
    assert!(text.contains("unlock_time = 900") && text.contains("deny = 3") && text.contains("pam-configs/faillock_notify") && text.contains("--enable"), "{text}");
    // taken back in a way that Debian 11's pam-auth-update knows as well
    assert!(text.contains("--package --remove") && !text.contains("--disable"), "{text}");
    // on the stack with deny=4 on the line but the default unlock time: only that is wrong
    let root2 = tree("pam2", &[("/etc/pam.d/system-auth", "auth required pam_faillock.so preauth deny=4 even_deny_root\nauth sufficient pam_unix.so\nauth [default=die] pam_faillock.so authfail\n")]);
    let ctx2 = Ctx::fake(root2.clone(), Family::Rhel, &[]);
    let f2 = evaluate(&ctx2, &check("acct-faillock"));
    assert_eq!(f2.status, Status::Fail);
    assert_eq!(f2.items.len(), 1, "{:?}", f2.items);
    assert!(f2.items[0].starts_with("unlock_time = 600"));
    // pwquality: minlen 10 from the file, difok 4 from the drop-in, no maxrepeat, no root, nullok on pam_unix
    let q = evaluate(&ctx, &check("acct-pwquality"));
    assert_eq!(q.status, Status::Fail);
    let items = q.items.join("\n");
    assert!(items.contains("minlen = 10") && !items.contains("difok") && items.contains("maxrepeat = 0") && items.contains("enforce_for_root") && items.contains("common-auth: pam_unix auth nullok"), "{items}");
    let p = plan_fix(&ctx, &[&check("acct-pwquality")]).unwrap();
    assert!(format!("{p:?}").contains("minlen = 14"));
    for r in [root, root2] {
        let _ = std::fs::remove_dir_all(&r.0);
    }
}

/// auditd.conf: stock Debian values fail on each key; keep_logs plus single/halt and the boot
/// parameters pass.
#[test]
fn auditd_conf_values() {
    let stock = "max_log_file_action = ROTATE\nnum_logs = 5\nspace_left_action = SYSLOG\nadmin_space_left_action = SUSPEND\ndisk_full_action = SUSPEND\ndisk_error_action = SUSPEND\n";
    let root = tree("auditdconf", &[("/etc/audit/auditd.conf", stock), ("/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro quiet\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let f = evaluate(&ctx, &check("log-auditd-config"));
    assert_eq!(f.status, Status::Fail);
    let items = f.items.join("\n");
    assert!(!items.contains("max_log_file_action") && items.contains("admin_space_left_action = suspend") && items.contains("audit=1") && items.contains("audit_backlog_limit is 0"), "{items}");
    let good = "max_log_file_action = keep_logs\nspace_left_action = email\nadmin_space_left_action = single\ndisk_full_action = halt\ndisk_error_action = single\n";
    let root2 = tree("auditdconf2", &[("/etc/audit/auditd.conf", good), ("/proc/cmdline", "ro audit=1 audit_backlog_limit=8192\n")]);
    assert_eq!(evaluate(&Ctx::fake(root2.clone(), Family::Debian, &[]), &check("log-auditd-config")).status, Status::Pass);
    // the fix keeps other keys and writes the new values
    let p = plan_fix(&ctx, &[&check("log-auditd-config")]).unwrap();
    let t = format!("{p:?}");
    assert!(t.contains("num_logs = 5") && t.contains("max_log_file_action = keep_logs") && t.contains("space_left_action = syslog"), "{t}");
    // the new audit rule groups are written
    let rules = checks::audit_rules_content(&ctx);
    for k in ["-k user_emulation", "-F exit=-EACCES", "-F exit=-EPERM", "-k perm_mod", "-S mount ", "-k delete"] {
        assert!(rules.contains(k), "{k}");
    }
    for r in [root, root2] {
        let _ = std::fs::remove_dir_all(&r.0);
    }
}

/// Mount options: /home without nodev fails and the fix edits its fstab line; /var/tmp on the
/// root file system only warns.
#[test]
fn more_mount_options() {
    let mi = "20 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n21 20 8:2 / /home rw,nosuid,relatime shared:2 - ext4 /dev/sda2 rw\n";
    let root = tree("mounts", &[("/proc/self/mountinfo", mi), ("/etc/fstab", "/dev/sda1 / ext4 defaults 0 1\n/dev/sda2 /home ext4 defaults,nosuid 0 2\n"), ("/home/x", ""), ("/var/tmp/x", "")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("mount -o remount,nodev /home", 0, "")]);
    let h = evaluate(&ctx, &check("mnt-home"));
    assert_eq!(h.status, Status::Fail, "{h:?}");
    assert!(h.items[0].contains("lacks nodev"));
    assert_eq!(evaluate(&ctx, &check("mnt-var-tmp")).status, Status::Warn);
    let p = plan_fix(&ctx, &[&check("mnt-home")]).unwrap();
    let t = format!("{p:?}");
    assert!(t.contains("nosuid,nodev") && t.contains("remount,nodev") && t.contains("remount,dev"), "{t}");
    assert!(plan_fix(&ctx, &[&check("mnt-var-tmp")]).is_err(), "not a separate mount: nothing to fix");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// cron.allow missing fails, and the fix lists root plus the users with a crontab; su without
/// pam_wheel fails and the fix puts the rule after pam_rootok; NOPASSWD is reported with its
/// line; a long sudo timeout fails.
#[test]
fn cron_su_and_sudo() {
    let root = tree(
        "cronsu",
        &[
            ("/usr/bin/crontab", ""),
            ("/var/spool/cron/crontabs/alice", "* * * * * true\n"),
            ("/etc/pam.d/su", "auth       sufficient pam_rootok.so\n# auth       required   pam_wheel.so\nsession    required   pam_env.so\n"),
            ("/etc/group", "root:x:0:\nwheel:x:10:alice\n"),
            ("/etc/sudoers", "Defaults timestamp_timeout=30\n@includedir /etc/sudoers.d\n"),
            ("/etc/sudoers.d/90-cloud", "ubuntu ALL=(ALL) NOPASSWD:ALL\n"),
        ],
    );
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("groupadd sugroup", 0, "")]);
    assert_eq!(evaluate(&ctx, &check("files-cron-allow")).status, Status::Fail);
    let p = plan_fix(&ctx, &[&check("files-cron-allow")]).unwrap();
    assert!(format!("{p:?}").contains("root\\nalice\\n"), "{p:?}");
    assert_eq!(evaluate(&ctx, &check("su-restricted")).status, Status::Fail);
    let p = plan_fix(&ctx, &[&check("su-restricted")]).unwrap();
    let t = format!("{p:?}");
    assert!(t.contains("pam_rootok.so\\nauth       required   pam_wheel.so use_uid group=sugroup\\n# auth"), "{t}");
    assert!(p.steps.contains(&Step::SnapshotLines { path: "/etc/group".into(), name: "sugroup".into(), group: true }) && p.reversible(), "others' groups stay when it is rolled back: {t}");
    let s = evaluate(&ctx, &check("sudo-auth-required"));
    assert_eq!(s.status, Status::Fail);
    assert!(s.items[0].starts_with("/etc/sudoers.d/90-cloud:1:"));
    assert_eq!(evaluate(&ctx, &check("sudo-timeout")).status, Status::Fail);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// In a settings file forwarding comes before accept_redirects, which turning it off switches back on;
/// and only what the kernel really keeps is called final.
#[test]
fn sysctl_files_and_one_way_values() {
    let map = |v: &[&str]| v.iter().map(|k| (k.to_string(), "0".to_string())).collect::<std::collections::BTreeMap<_, _>>();
    let t = sysctl_lines(&map(&["kernel.sysrq", "net.ipv4.conf.all.accept_redirects", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"]));
    assert_eq!(t, "net.ipv4.ip_forward = 0\nnet.ipv6.conf.all.forwarding = 0\nkernel.sysrq = 0\nnet.ipv4.conf.all.accept_redirects = 0\n");
    assert!(one_way("kernel.unprivileged_bpf_disabled", "1") && !one_way("kernel.unprivileged_bpf_disabled", "2"));
    assert!(one_way("kernel.modules_disabled", "1") && !one_way("kernel.sysrq", "1"));
}

/// USBGuard is N/A without a USB bus; AIDE missing fails.
#[test]
fn usbguard_and_aide() {
    let root = tree("usbg", &[("/etc/hostname", "x\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Rhel, &[]);
    assert_eq!(evaluate(&ctx, &check("dev-usbguard")).status, Status::Na);
    assert_eq!(evaluate(&ctx, &check("int-aide")).status, Status::Fail);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Arch has AIDE only in the AUR: said so, rather than an install that ends in "target not found".
#[test]
fn aide_on_arch() {
    let root = tree("aidearch", &[]);
    let e = plan_fix(&Ctx::fake(root.clone(), Family::Arch, &[]), &[&check("int-aide")]);
    assert!(format!("{e:?}").contains("AUR"), "{e:?}");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// AlmaLinux 9 ships aide-check.timer disabled: the fix turns it on instead of adding the
/// panel's own, and once on it counts as the schedule.
#[test]
fn aide_shipped_timer() {
    let root = tree("aidetimer", &[("/var/lib/aide/aide.db.gz", "x")]);
    let all = "systemctl show --property=Id,LoadState,UnitFileState,ActiveState dailyaidecheck.timer aide-check.timer aidecheck.timer ctrlpanel-aidecheck.timer";
    let shipped = "systemctl show --property=Id,LoadState,UnitFileState,ActiveState dailyaidecheck.timer aide-check.timer aidecheck.timer";
    let off = "LoadState=not-found\nUnitFileState=\n\nId=aide-check.timer\nLoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n\nLoadState=not-found\nUnitFileState=\n";
    let ctx = Ctx::fake(root.clone(), Family::Rhel, &[("aide --version", 0, "AIDE 0.19.2"), (all, 0, &format!("{off}\nLoadState=not-found\nUnitFileState=\n")), (shipped, 0, off), ("rpm -qa --qf %{NAME}\\t%{VERSION}-%{RELEASE}\\n", 0, "aide\t0.19.2-7.el9\n")]);
    let p = format!("{:?}", plan_fix(&ctx, &[&check("int-aide")]).unwrap());
    assert!(p.contains("\"enable\", \"--now\", \"aide-check.timer\"") && !p.contains("ctrlpanel-aidecheck"), "{p}");
    let on = off.replace("UnitFileState=disabled", "UnitFileState=enabled");
    let ctx = Ctx::fake(root.clone(), Family::Rhel, &[("aide --version", 0, "AIDE 0.19.2"), (all, 0, &format!("{on}\nLoadState=not-found\nUnitFileState=\n")), (shipped, 0, &on)]);
    let f = evaluate(&ctx, &check("int-aide"));
    assert_eq!(f.status, Status::Pass, "{}", f.detail);
    assert!(f.detail.contains("aide-check.timer"));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// USBGuard's fix keeps the daemon masked until a non-empty policy exists; the faillock fix
/// checks that the module really reached the stack.
#[test]
fn usbguard_and_faillock_fix_order() {
    let root = tree("usbg2", &[("/sys/bus/usb/devices/usb1", ""), ("/etc/pam.d/common-auth", "auth required pam_unix.so\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("pam-auth-update", 0, "")]);
    let p = plan_fix(&ctx, &[&check("dev-usbguard")]).unwrap();
    let steps: Vec<String> = p.steps.iter().map(|s| format!("{s:?}")).collect();
    // the last step that mentions it (the mask step's undo also says unmask)
    let at = |needle: &str| steps.iter().rposition(|s| s.contains(needle)).unwrap_or_else(|| panic!("{needle} in {steps:?}"));
    assert!(steps[0].contains("\"mask\"") && 0 < at("install") && at("install") < at("generate-policy") && at("generate-policy") < at("\"-s\"") && at("\"-s\"") < at("\"unmask\"") && at("\"unmask\"") < at("\"enable\""));
    let f = plan_fix(&ctx, &[&check("acct-faillock")]).unwrap();
    assert!(format!("{f:?}").contains("[\"grep\", \"-q\", \"pam_faillock.so\", \"/etc/pam.d/common-auth\"]"));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Bluetooth: a headless server with the module loaded fails and the fix blocks it and masks
/// the service; a laptop only warns; a controller makes it N/A.
#[test]
fn bluetooth_where_nothing_uses_it() {
    let show = "Id=bluetooth.service\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\n";
    let cmds = [
        ("modinfo -n bluetooth", 0, "/lib/modules/6.8/kernel/net/bluetooth/bluetooth.ko.zst\n"),
        ("modprobe --showconfig", 0, ""),
        ("systemctl show --property=Id,LoadState,UnitFileState,ActiveState bluetooth.service", 0, show),
        ("systemctl get-default", 0, "multi-user.target\n"),
    ];
    let root = tree("bt", &[("/proc/modules", "bluetooth 1003520 2 btusb, Live 0x0\n"), ("/bin/false", "")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &cmds);
    let f = evaluate(&ctx, &check("dev-bluetooth"));
    assert_eq!(f.status, Status::Fail, "{f:?}");
    let p = plan_fix(&ctx, &[&check("dev-bluetooth")]).unwrap();
    let t = format!("{p:?}");
    assert!(t.contains("install bluetooth /bin/false") && t.contains("blacklist bluetooth") && t.contains("\"mask\", \"bluetooth.service\""), "{t}");
    // a laptop: a warning
    let lap = tree("bt-lap", &[("/proc/modules", "bluetooth 1003520 2 btusb, Live 0x0\n"), ("/sys/class/power_supply/BAT0/type", "Battery\n")]);
    assert_eq!(evaluate(&Ctx::fake(lap.clone(), Family::Debian, &cmds), &check("dev-bluetooth")).status, Status::Warn);
    // a controller: not this check's call
    let hci = tree("bt-hci", &[("/sys/class/bluetooth/hci0/uevent", "")]);
    assert_eq!(evaluate(&Ctx::fake(hci.clone(), Family::Debian, &cmds), &check("dev-bluetooth")).status, Status::Na);
    for r in [root, lap, hci] {
        let _ = std::fs::remove_dir_all(&r.0);
    }
}

/// KSPP boot options: on from the command line, from /sys, or from the kernel's build config;
/// an explicit opposite value counts as off.
#[test]
fn kspp_boot_options() {
    let root = tree(
        "kspp",
        &[
            ("/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro init_on_alloc=0 slab_nomerge\n"),
            ("/proc/sys/kernel/osrelease", "6.8.0-1\n"),
            ("/boot/config-6.8.0-1", "CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT=y\nCONFIG_IOMMU_DEFAULT_DMA_STRICT=y\n# CONFIG_LEGACY_VSYSCALL_NONE is not set\n"),
            ("/sys/module/page_alloc/parameters/shuffle", "Y\n"),
        ],
    );
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let missing: Vec<String> = pro::kspp_missing(&ctx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(missing, vec!["init_on_alloc=1".to_string(), "vsyscall=none".into()]);
    let f = evaluate(&ctx, &check("kernel-cmdline-kspp"));
    assert_eq!(f.status, Status::Warn);
    assert!(f.items[0].contains("the kernel got init_on_alloc=0"));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Logs off the host: an rsyslog forwarding rule passes; nothing fails. NTS: chrony with an nts
/// source passes, without one warns.
#[test]
fn remote_logs_and_nts() {
    let show = "Id=chronyd.service\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\n";
    let units = "systemctl show --property=Id,LoadState,UnitFileState,ActiveState chronyd.service chrony.service";
    let root = tree("remote", &[("/etc/rsyslog.conf", "*.* @@logs.example.com:514\n"), ("/etc/chrony.conf", "pool 2.pool.ntp.org iburst\nserver time.cloudflare.com iburst nts\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Rhel, &[(units, 0, show)]);
    let f = evaluate(&ctx, &check("log-remote"));
    assert_eq!(f.status, Status::Pass, "{f:?}");
    assert!(f.detail.contains("logs.example.com"), "{}", f.detail);
    assert_eq!(evaluate(&ctx, &check("svc-time-nts")).status, Status::Pass);
    let bare = tree("remote2", &[("/etc/rsyslog.conf", "*.* /var/log/messages\n"), ("/etc/chrony.conf", "pool 2.pool.ntp.org iburst\n")]);
    let ctx2 = Ctx::fake(bare.clone(), Family::Rhel, &[(units, 0, show)]);
    assert_eq!(evaluate(&ctx2, &check("log-remote")).status, Status::Fail);
    assert_eq!(evaluate(&ctx2, &check("svc-time-nts")).status, Status::Warn);
    for r in [root, bare] {
        let _ = std::fs::remove_dir_all(&r.0);
    }
}

/// Automatic updates on dnf5 (Fedora 41 on): the fix installs the automatic plugin, writes a
/// drop-in that applies security updates, and enables and starts dnf5-automatic.timer as two
/// steps (a failed start undoes the enable); the check reads that drop-in.
#[test]
fn dnf5_automatic_updates() {
    let units = "systemctl show --property=Id,LoadState,UnitFileState,ActiveState dnf-automatic-install.timer dnf-automatic.timer dnf5-automatic.timer";
    let off = "Id=dnf-automatic-install.timer\nLoadState=not-found\nUnitFileState=\nActiveState=inactive\n\nId=dnf-automatic.timer\nLoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n\nId=dnf5-automatic.timer\nLoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n";
    let root = tree("dnf5auto", &[]);
    let ctx = Ctx::fake(root.clone(), Family::Rhel, &[(units, 0, off), ("dnf5 --version", 0, "dnf5 version 5.2.17.0\n")]);
    assert_eq!(evaluate(&ctx, &check("upd-auto")).status, Status::Fail);
    let plan = plan_fix(&ctx, &[&check("upd-auto")]).unwrap();
    let steps: Vec<String> = plan.steps.iter().map(|s| format!("{s:?}")).collect();
    assert!(steps.iter().any(|s| s.contains("dnf5-plugin-automatic")), "{steps:?}");
    assert!(plan.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == "/etc/dnf/automatic.conf.d/50-ctrlpanel.conf" && content.contains("apply_updates = yes") && content.contains("upgrade_type = security"))), "{steps:?}");
    let enable = steps.iter().position(|s| s.contains("\"enable\", \"dnf5-automatic.timer\"")).unwrap();
    let start = steps.iter().position(|s| s.contains("\"start\", \"dnf5-automatic.timer\"")).unwrap();
    assert!(enable < start, "enable, then start: separate steps");
    // the check: the timer on and the drop-in applying updates
    let on = off.replace("Id=dnf5-automatic.timer\nLoadState=loaded\nUnitFileState=disabled\nActiveState=inactive", "Id=dnf5-automatic.timer\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active");
    let root2 = tree("dnf5auto2", &[("/etc/dnf/automatic.conf.d/50-ctrlpanel.conf", "[commands]\napply_updates = yes\nupgrade_type = security\n")]);
    let ctx2 = Ctx::fake(root2.clone(), Family::Rhel, &[(units, 0, &on), ("dnf5 --version", 0, "")]);
    assert_eq!(evaluate(&ctx2, &check("upd-auto")).status, Status::Pass);
    // what System settings keeps in the same drop-in stays
    root2.write_atomic("/etc/dnf/automatic.conf.d/50-ctrlpanel.conf", b"[commands]\nreboot = when-needed\nupgrade_type = default\n", 0o644, None).unwrap();
    let plan = plan_fix(&Ctx::fake(root2.clone(), Family::Rhel, &[(units, 0, off), ("dnf5 --version", 0, "")]), &[&check("upd-auto")]).unwrap();
    let written: Vec<&String> = plan.steps.iter().filter_map(|s| if let Step::Write { content, .. } = s { Some(content) } else { None }).collect();
    assert_eq!(written, ["[commands]\nreboot = when-needed\nupgrade_type = default\napply_updates = yes\n"]);
    assert!(plan.notes.iter().any(|n| n.contains("reboot = when-needed")) && !plan.notes.iter().any(|n| n.contains("stay manual")), "{:?}", plan.notes);
    root2.write_atomic("/etc/dnf/automatic.conf.d/50-ctrlpanel.conf", b"[commands]\napply_updates = yes\n", 0o644, None).unwrap();
    // a later drop-in that turns it off wins
    root2.write_atomic("/etc/dnf/automatic.conf.d/90-local.conf", b"[commands]\napply_updates = no\n", 0o644, None).unwrap();
    let ctx3 = Ctx::fake(root2.clone(), Family::Rhel, &[(units, 0, &on), ("dnf5 --version", 0, "")]);
    assert_eq!(evaluate(&ctx3, &check("upd-auto")).status, Status::Fail);
    for r in [root, root2] {
        let _ = std::fs::remove_dir_all(&r.0);
    }
}

/// The crypto policy where update-crypto-policies isn't installed (minimal images): read from
/// the base package's state file, and the fix installs the tool first.
#[test]
fn crypto_policy_without_the_tool() {
    let root = tree("cryptopol", &[("/etc/crypto-policies/state/current", "LEGACY\n"), ("/etc/crypto-policies/config", "# configured\nLEGACY\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Rhel, &[]);
    let f = evaluate(&ctx, &check("upd-crypto-policy"));
    assert_eq!(f.status, Status::Fail, "{f:?}");
    let plan = plan_fix(&ctx, &[&check("upd-crypto-policy")]).unwrap();
    let runs: Vec<String> = plan.steps.iter().filter_map(|s| if let Step::Run { argv, undo } = s { Some(format!("{} / {}", argv.join(" "), undo.as_ref().map(|u| u.join(" ")).unwrap_or_default())) } else { None }).collect();
    assert_eq!(runs, ["dnf -y install crypto-policies-scripts / dnf -y remove crypto-policies-scripts", "update-crypto-policies --set DEFAULT / update-crypto-policies --set LEGACY"]);
    let none = tree("cryptopol2", &[]);
    assert_eq!(evaluate(&Ctx::fake(none.clone(), Family::Rhel, &[]), &check("upd-crypto-policy")).status, Status::Na);
    for r in [root, none] {
        let _ = std::fs::remove_dir_all(&r.0);
    }
}

/// Arch generates sshd's host keys when sshd first starts, and sshd -T stops without them: the
/// configuration then comes from sshd -G, which doesn't load them; where this OpenSSH has no -G,
/// from the files, marked approximate, rather than an error on every SSH check.
#[test]
fn sshd_without_host_keys() {
    let root = tree("sshd-nokeys", &[("/etc/ssh/sshd_config", "PermitRootLogin no\n")]);
    let nokeys = "sshd: no hostkeys available -- exiting.\n";
    let ctx = Ctx::fake(root.clone(), Family::Arch, &[("sshd -T", 1, nokeys), ("sshd -G", 0, "Port 22\nPermitRootLogin no\nX11Forwarding no\n")]);
    let s = ctx.sshd().as_ref().unwrap();
    assert!(s.approximate.is_none(), "{:?}", s.approximate);
    assert_eq!(s.values.get("permitrootlogin").map(String::as_str), Some("no"));
    let f = evaluate(&ctx, &check("ssh-root-login"));
    assert_eq!(f.status, Status::Pass, "{f:?}");
    // an older OpenSSH without -G: from the files, approximate, not an error
    let ctx = Ctx::fake(root.clone(), Family::Arch, &[("sshd -T", 1, nokeys), ("sshd -G", 255, "sshd: illegal option -- G\n")]);
    let s = ctx.sshd().as_ref().unwrap();
    assert!(s.approximate.as_deref().is_some_and(|w| w.contains("no hostkeys")), "{:?}", s.approximate);
    assert_ne!(evaluate(&ctx, &check("ssh-root-login")).status, Status::Error);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Pending security updates on the RHEL family: advisories fail the check; updates waiting with no
/// advisory of any kind (CentOS Stream publishes none) warn that security fixes can't be told
/// apart; nothing waiting passes. Read from dnf's cache, or refreshing it where there is none.
#[test]
fn pending_security_without_advisories() {
    let root = tree("pendsec", &[]);
    let check = super::catalog::all().into_iter().find(|c| c.id == "upd-pending-security").unwrap();
    let pending = "\nbash.x86_64                5.1.8-10.el9          baseos\nkernel.x86_64             5.14.0-650.el9        baseos\nObsoleting Packages\ngrub2-tools.x86_64        1:2.06-120.el9        baseos\n";
    let run = |cmds: &[(&str, i32, &str)]| evaluate(&Ctx::fake(root.clone(), Family::Rhel, cmds), &check);
    // CentOS Stream: two updates, no advisories at all
    let f = run(&[("dnf -C -q updateinfo list --security", 0, ""), ("dnf -C -q updateinfo list --all", 0, ""), ("dnf -C -q check-update", 100, pending)]);
    assert_eq!(f.status, Status::Warn, "{f:?}");
    assert!(f.detail.contains("2 update(s) waiting") && f.detail.contains("CentOS Stream"), "{}", f.detail);
    // AlmaLinux: advisories exist, none of them security
    let f = run(&[("dnf -C -q updateinfo list --security", 0, ""), ("dnf -C -q updateinfo list --all", 0, "ALBA-2026:1234 bugfix bash-5.1.8-10.el9.x86_64\n"), ("dnf -C -q check-update", 100, pending)]);
    assert_eq!(f.status, Status::Pass, "{f:?}");
    // AlmaLinux 8 after the security fix: a tzdata update waiting with no advisory of its own,
    // while the metadata holds hundreds (the earlier advisories, applied): not "none published"
    let tz = "\ntzdata.noarch               2026a-1.el8           baseos\n";
    let f = run(&[("dnf -C -q updateinfo list --security", 0, ""), ("dnf -C -q updateinfo list --all", 0, "ALSA-2026:114262 Moderate/Sec. expat-2.5.0-12.el8_10.x86_64\n"), ("dnf -C -q check-update", 100, tz)]);
    assert_eq!(f.status, Status::Pass, "{f:?}");
    // nothing waiting
    let f = run(&[("dnf -C -q updateinfo list --security", 0, ""), ("dnf -C -q updateinfo list --all", 0, ""), ("dnf -C -q check-update", 0, "")]);
    assert_eq!(f.status, Status::Pass, "{f:?}");
    // read from dnf's cache, and said so
    assert!(f.detail.contains("cached metadata"), "{}", f.detail);
    // no cache at all: the query refreshing it, and nothing said about a cache
    let nocache = "Error: Cache-only enabled but no cache for 'baseos'\n";
    let f = run(&[
        ("dnf -C -q updateinfo list --security", 1, nocache),
        ("dnf -q updateinfo list --security", 0, "ALSA-2026:113916 Important/Sec. dbus-1:1.12.20-10.el9_9.1.x86_64\n"),
    ]);
    assert_eq!(f.status, Status::Fail, "{f:?}");
    assert!(f.detail.contains("1 security advisory") && !f.detail.contains("cached"), "{}", f.detail);
    let f = run(&[("dnf -C -q updateinfo list --security", 1, nocache), ("dnf -q updateinfo list --security", 0, ""), ("dnf -C -q updateinfo list --all", 1, nocache), ("dnf -q updateinfo list --all", 0, ""), ("dnf -C -q check-update", 1, nocache), ("dnf -q check-update", 0, "")]);
    assert_eq!((f.status, f.detail.as_str()), (Status::Pass, "no pending security advisories"), "{f:?}");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// The file system walk: world-writable files and directories, setuid programs and writable
/// system commands found; links not followed; skipped trees left out; and a name that only
/// starts like a system or skipped tree (/usr/libx, /var/lib/dockerx) not taken for one.
#[test]
fn file_system_walk() {
    use std::os::unix::fs::PermissionsExt;
    let mi = "20 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n";
    let files = [
        ("/proc/self/mountinfo", mi, 0o644),
        ("/usr/bin/ok", "", 0o755),
        ("/usr/bin/ww", "", 0o777),
        ("/usr/lib/x/g", "", 0o775),
        ("/usr/libx/f", "", 0o777),
        ("/opt/s", "", 0o4755),
        ("/run/w", "", 0o777),
        ("/var/lib/docker/w", "", 0o777),
        ("/var/lib/dockerx/w", "", 0o777),
        ("/srv/open/a", "", 0o644),
        ("/tmp/a", "", 0o644),
    ];
    let root = tree("walk", &files.iter().map(|(p, c, _)| (*p, *c)).collect::<Vec<_>>());
    for (p, _, m) in files {
        std::fs::set_permissions(root.p(p), std::fs::Permissions::from_mode(m)).unwrap();
    }
    std::fs::set_permissions(root.p("/srv/open"), std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(root.p("/tmp"), std::fs::Permissions::from_mode(0o1777)).unwrap();
    std::fs::create_dir_all(root.p("/home/u")).unwrap();
    std::os::unix::fs::symlink(root.p("/usr/bin/ww"), root.p("/home/u/link")).unwrap();
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let s = checks::fs_scan(&ctx);
    assert_eq!(s.ww_files, ["/usr/bin/ww", "/usr/libx/f", "/var/lib/dockerx/w"]);
    assert_eq!(s.ww_dirs, ["/srv/open"]);
    assert_eq!(s.suid, ["/opt/s"]);
    let sys: Vec<&str> = s.sysbin.iter().map(|(p, _)| p.as_str()).collect();
    let why = |p: &str| s.sysbin.iter().find(|(q, _)| q == p).map(|(_, w)| w.as_str()).unwrap_or("");
    // The walk also reports system files a regular account owns (UID 1000 and up, but not
    // nobody): run by such an account, everything the test made in /usr is one.
    let me = unsafe { libc::geteuid() };
    if me >= 1000 && me != 65534 {
        assert_eq!(sys, ["/usr/bin", "/usr/bin/ok", "/usr/bin/ww", "/usr/lib", "/usr/lib/x", "/usr/lib/x/g"], "{:?}", s.sysbin);
        assert!(s.sysbin.iter().all(|(_, w)| w.contains(&format!("owned by uid {me}"))), "{:?}", s.sysbin);
    } else {
        assert_eq!(sys, ["/usr/bin/ww", "/usr/lib/x/g"], "{:?}", s.sysbin);
    }
    assert!(why("/usr/bin/ww").starts_with("world-writable") && why("/usr/lib/x/g").starts_with("group-writable"), "{:?}", s.sysbin);
    assert!(!s.truncated);
    assert_eq!(s.clean("all right").status, Status::Pass);
    // a walk that had to stop early, by its budget or its time, says so, and is no pass
    let hour = std::time::Duration::from_secs(3600);
    for s in [checks::scan_within(&ctx, 5, hour), checks::scan_within(&ctx, 1000, std::time::Duration::ZERO)] {
        assert!(s.truncated);
        assert_eq!(s.clean("all right").status, Status::Error);
    }
    assert_eq!(checks::FsScan { unread: 2, ..Default::default() }.clean("all right").status, Status::Error);
}

/// The threads of the walk share one list of directories: each file is looked at once, however
/// wide or deep the tree.
#[test]
fn the_walk_sees_each_file_once() {
    use std::os::unix::fs::PermissionsExt;
    let files: Vec<(String, &str)> = (0..40).flat_map(|a| (0..12).map(move |b| (format!("/srv/{a}/x/{b}/deep/er/f{b}"), "x"))).collect();
    let root = tree("walk-threads", &files.iter().map(|(p, c)| (p.as_str(), *c)).collect::<Vec<_>>());
    for (p, _) in &files {
        std::fs::set_permissions(root.p(p), std::fs::Permissions::from_mode(0o666)).unwrap();
    }
    let s = checks::scan_within(&Ctx::fake(root, Family::Debian, &[]), 1_000_000, std::time::Duration::from_secs(3600));
    let mut want: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
    want.sort();
    assert_eq!(s.ww_files, want);
    // /srv, 40 numbers, 40 x, 480 of each of the three below it, and the files
    assert_eq!((s.scanned, s.truncated), (1 + 40 + 40 + 3 * 480 + 480, false));
}

/// However many files anybody makes, the walk keeps a part of the list and counts the rest, the
/// system's own first; and a queue of directories that grows past its limit ends it.
#[test]
fn the_walk_keeps_no_endless_lists() {
    use std::os::unix::fs::PermissionsExt;
    let root = tree("walk-many", &[("/proc/self/mountinfo", "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), ("/home/u/a", ""), ("/srv/ww", "")]);
    let set = |p: &str, m: u32| std::fs::set_permissions(root.p(p), std::fs::Permissions::from_mode(m)).unwrap();
    set("/home/u/a", 0o6666);
    set("/srv/ww", 0o666);
    if crate::util::is_root() {
        std::os::unix::fs::chown(root.p("/home/u/a"), Some(1000), Some(1000)).unwrap();
        set("/home/u/a", 0o6666);
    }
    // hard links: a name each, and no file
    for i in 0..3000 {
        std::fs::hard_link(root.p("/home/u/a"), root.p(&format!("/home/u/a{i:04}"))).unwrap();
    }
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let s = checks::fs_scan(&ctx);
    assert_eq!((s.count.ww_files, s.count.suid, s.count.sgid, s.scanned >= 3000, s.truncated), (3002, 3001, 3001, true, false));
    assert!(s.ww_files.len() == 500 && s.suid.len() == 500 && s.sgid.len() == 500);
    assert!(!crate::util::is_root() || s.ww_files.contains(&"/srv/ww".to_string()), "the system's own is among those shown");
    let f = evaluate(&ctx, &check("files-world-writable"));
    assert!(f.detail.starts_with("3002 world-writable") && f.items.len() == 501 && f.items[500] == "... and 2502 more", "{} {:?}", f.detail, f.items.last());
    // directories waiting to be read take memory too
    for i in 0..300 {
        std::fs::create_dir_all(root.p(&format!("/srv/d/{i}"))).unwrap();
    }
    let hour = std::time::Duration::from_secs(3600);
    let s = checks::scan_bounded(&ctx, 1_000_000, hour, 10_000);
    assert!(s.truncated && s.clean("all right").status == Status::Error);
    assert!(!checks::scan_bounded(&ctx, 1_000_000, hour, 1 << 20).truncated);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// A file somebody made of nothing but a hole isn't read into memory by any check, and none passes
/// for it; one of root's own is read whatever its size.
#[test]
fn a_huge_file_in_a_home_is_unknown() {
    let root = tree("huge-home", &[("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"), ("/home/alice/.ssh/authorized_keys", ""), ("/etc/ssh/sshd_config", "PermitRootLogin no\n")]);
    std::fs::File::options().write(true).open(root.p("/home/alice/.ssh/authorized_keys")).unwrap().set_len(200 << 20).unwrap();
    if crate::util::is_root() {
        std::os::unix::fs::chown(root.p("/home/alice/.ssh/authorized_keys"), Some(1000), Some(1000)).unwrap();
    }
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let f = evaluate(&ctx, &check("ssh-keys-audit"));
    assert!(f.status == Status::Error && f.detail.contains("/home/alice/.ssh/authorized_keys"), "{f:?}");
    // a check that doesn't look at it says nothing of it
    assert!(!evaluate(&ctx, &check("acct-uid0")).detail.contains("alice/.ssh"));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Mount points of file systems the walk doesn't cover are left out by what the kernel says of
/// them: asking a share whose server is down for anything never returns. The last mount on a
/// place counts. A directory whose name isn't UTF-8 is read like any other.
#[test]
fn the_walk_asks_no_share_anything() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let mi = "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n21 20 0:41 / /mnt/nas rw - nfs4 srv:/x rw\n22 20 0:42 / /srv/b\\040ucket rw - fuse.gcsfuse b rw\n23 20 0:43 / /srv/local rw - nfs4 srv:/y rw\n24 20 8:2 / /srv/local rw - ext4 /dev/sdb1 rw\n25 21 8:3 / /mnt/nas/disk rw - ext4 /dev/sdc1 rw\n26 20 0:44 / /auto rw - autofs auto rw\n";
    let files = ["/mnt/nas/f", "/mnt/nas/disk/f", "/mnt/nas2/f", "/srv/b ucket/f", "/srv/local/f", "/auto/f"];
    let root = tree("walk-shares", &files.iter().map(|p| (*p, "")).chain([("/proc/self/mountinfo", mi)]).collect::<Vec<_>>());
    for p in files {
        std::fs::set_permissions(root.p(p), std::fs::Permissions::from_mode(0o666)).unwrap();
    }
    let odd = root.p("/srv").join(std::ffi::OsStr::from_bytes(b"\xff\xfe"));
    std::fs::create_dir(&odd).unwrap();
    std::fs::write(odd.join("f"), "").unwrap();
    std::fs::set_permissions(odd.join("f"), std::fs::Permissions::from_mode(0o666)).unwrap();
    let s = checks::scan_within(&Ctx::fake(root.clone(), Family::Debian, &[]), 1_000_000, std::time::Duration::from_secs(3600));
    assert_eq!(s.ww_files, ["/mnt/nas2/f", "/srv/local/f", "/srv/\u{FFFD}\u{FFFD}/f"]);
    let _ = std::fs::remove_dir_all(&root.0);
}

#[test]
fn references_list_the_systems_own_benchmarks_first() {
    let r = Refs { cac: "rule_x", cis_u24: "1.1", stig_u24: "UBTU-24-1", cis_d12: "2.2", cis_r9: "3.3", stig_r9: "RHEL-09-1", other: "KSPP" };
    let names = |os: &str| r.list_for(&crate::distro::parse(os)).iter().map(|(k, _)| *k).collect::<Vec<_>>();
    let all = r.list().iter().map(|(k, _)| *k).collect::<Vec<_>>();
    assert_eq!(names("ID=rocky\nID_LIKE=\"rhel centos fedora\"\n")[..2], ["CIS RHEL 9 v2.0.0", "DISA STIG RHEL 9 V2R10"]);
    assert_eq!(names("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n")[..2], ["CIS Ubuntu 24.04 v1.0.0", "DISA STIG Ubuntu 24.04 V1R6"]);
    assert_eq!(names("ID=debian\n")[0], "CIS Debian 12 v1.1.0");
    // the rest keep their order, and nothing is dropped
    let rhel = names("ID=almalinux\nID_LIKE=\"rhel centos fedora\"\n");
    assert_eq!(rhel[2..], ["CIS Ubuntu 24.04 v1.0.0", "DISA STIG Ubuntu 24.04 V1R6", "CIS Debian 12 v1.1.0", "ComplianceAsCode", "Also"]);
    assert_eq!(names("ID=arch\n"), all);
    assert_eq!(names("ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n"), all);
}

/// sudoers in the spellings that used to hide a rule: every one is found, with the place it is
/// in; the distributions' own files pass.
#[test]
fn sudo_rules_wherever_sudo_reads_them() {
    let run = |tag: &str, files: &[(&str, &str)]| {
        let mut all = vec![("/etc/sudoers.d/README", "# nothing\n")];
        all.extend(files);
        let root = tree(tag, &all);
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let f = (evaluate(&ctx, &check("sudo-auth-required")), evaluate(&ctx, &check("sudo-ld-env")));
        let _ = std::fs::remove_dir_all(&root.0);
        f
    };
    for (i, (main, local, place)) in [
        ("#include /etc/sudoers.local\n", "alice ALL=(ALL) NOPASSWD: ALL\n", "/etc/sudoers.local:1"),
        ("@include sudoers.local\n", "alice ALL=(ALL)NOPASSWD:ALL\n", "/etc/sudoers.local:1"),
        ("#1000 ALL=(ALL) NOPASSWD: ALL\n", "", "/etc/sudoers:1"),
        ("Defaults exempt_group=staff\n", "", "/etc/sudoers:1"),
        ("\nalice ALL=(ALL) \\\n  NOPASSWD: ALL\n", "", "/etc/sudoers:2"),
        ("Defaults:alice \\\n !authenticate\n", "", "/etc/sudoers:1"),
    ]
    .iter()
    .enumerate()
    {
        let (f, _) = run(&format!("sudo-hide-{i}"), &[("/etc/sudoers", main), ("/etc/sudoers.local", local)]);
        assert!(f.status == Status::Fail && f.items[0].starts_with(place), "{main}: {f:?}");
    }
    let (_, f) = run("sudo-env", &[("/etc/sudoers", "#include /etc/sudoers.local\n"), ("/etc/sudoers.local", "Defaults setenv\n")]);
    assert_eq!(f.status, Status::Fail, "{f:?}");
    let (_, f) = run("sudo-star", &[("/etc/sudoers", "Defaults env_keep += \"*\"\n")]);
    assert_eq!(f.status, Status::Fail, "{f:?}");
    let (f, _) = run("sudo-gone", &[("/etc/sudoers", "@include /etc/sudoers.gone\n")]);
    assert!(f.status == Status::Error && f.detail.contains("/etc/sudoers.gone"), "{f:?}");
    for (name, main) in [
        // Ubuntu 24.04, Fedora 43 and Arch, their long comments shortened
        ("ubuntu", "Defaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"\nDefaults\tuse_pty\n#Defaults:%sudo env_keep += \"http_proxy https_proxy\"\n#Defaults:%sudo env_keep += \"LD_PRELOAD\"\nroot\tALL=(ALL:ALL) ALL\n%admin ALL=(ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"),
        ("fedora", "Defaults   !visiblepw\nDefaults    always_set_home\nDefaults    match_group_by_gid\nDefaults    env_reset\nDefaults    env_keep =  \"COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS\"\nDefaults    env_keep += \"LC_TIME LC_ALL LANGUAGE LINGUAS _XKB_CHARSET XAUTHORITY\"\nDefaults    secure_path = /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\nroot\tALL=(ALL) \tALL\n%wheel\tALL=(ALL)\tALL\n# %wheel\tALL=(ALL)\tNOPASSWD: ALL\n#includedir /etc/sudoers.d\n"),
        ("arch", "## Defaults !authenticate\nroot ALL=(ALL:ALL) ALL\n# %wheel ALL=(ALL:ALL) NOPASSWD: ALL\n# Defaults targetpw\n@includedir /etc/sudoers.d\n"),
    ] {
        let (a, e) = run(&format!("sudo-stock-{name}"), &[("/etc/sudoers", main)]);
        assert_eq!((a.status, e.status), (Status::Pass, Status::Pass), "{name}: {a:?} {e:?}");
    }
}

/// sudo-rs (Ubuntu's sudo from 25.10 on) starts from /etc/sudoers-rs when there is one and doesn't
/// read /etc/sudoers then: a rule planted there is found, whichever sudo is in use, and the
/// settings are those of the file the sudo here reads.
#[test]
fn the_file_sudo_rs_reads() {
    // no log file of its own, and no fix offered that visudo would refuse
    let root = tree("sudo-rs-log", &[("/etc/sudoers", "Defaults use_pty\n")]);
    let na = Ctx::fake(root.clone(), Family::Debian, &[("sudo -V", 0, "sudo-rs 0.2.13\n")]);
    assert_eq!(evaluate(&na, &check("log-sudo-logfile")).status, Status::Na);
    let old = Ctx::fake(root.clone(), Family::Debian, &[("sudo -V", 0, "Sudo version 1.9.15p5\n")]);
    assert_eq!(evaluate(&old, &check("log-sudo-logfile")).status, Status::Fail);
    let _ = std::fs::remove_dir_all(&root.0);

    const RS: (&str, i32, &str) = ("sudo -V", 0, "sudo-rs 0.2.13-0ubuntu1.3\n");
    const SUDO: (&str, i32, &str) = ("sudo -V", 0, "Sudo version 1.9.17p2\n");
    let run = |tag: &str, files: &[(&str, &str)], sudo: (&str, i32, &str), id: &str| {
        let root = tree(tag, files);
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[sudo]);
        let (f, plan) = (evaluate(&ctx, &check(id)), plan_fix(&ctx, &[&check(id)]));
        let _ = std::fs::remove_dir_all(&root.0);
        (f, plan)
    };
    let main = ("/etc/sudoers", "Defaults use_pty\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n");
    let planted = ("/etc/sudoers-rs", "root ALL=(ALL:ALL) ALL\nu1 ALL=(ALL:ALL) NOPASSWD: ALL\n");
    for (i, sudo) in [RS, SUDO].into_iter().enumerate() {
        let (f, _) = run(&format!("rs-planted-{i}"), &[main, planted], sudo, "sudo-auth-required");
        assert!(f.status == Status::Fail && f.items[0].starts_with("/etc/sudoers-rs:2:"), "{f:?}");
        let (f, _) = run(&format!("rs-env-{i}"), &[main, ("/etc/sudoers-rs", "Defaults env_keep += \"LD_PRELOAD\"\n")], sudo, "sudo-ld-env");
        assert_eq!(f.status, Status::Fail, "{f:?}");
        assert_eq!(run(&format!("rs-none-{i}"), &[main], sudo, "sudo-auth-required").0.status, Status::Pass);
    }
    // the file alone, without /etc/sudoers
    assert_eq!(run("rs-alone", &[planted], RS, "sudo-auth-required").0.status, Status::Fail);
    // use_pty in the file sudo-rs doesn't read isn't set; nor would the fix's drop-in be read
    assert_eq!(run("rs-pty-ws", &[main, planted], SUDO, "acct-sudo-pty").0.status, Status::Pass);
    let (f, plan) = run("rs-pty", &[main, planted], RS, "acct-sudo-pty");
    assert_eq!(f.status, Status::Fail, "{f:?}");
    assert!(plan.unwrap_err().contains("/etc/sudoers-rs doesn't read /etc/sudoers.d"));
}

/// A sudo that never asks again for one user is found like one for everybody; the fix, which
/// sets the default, says where to change it instead.
#[test]
fn sudo_timeouts_for_some() {
    let root = tree("sudo-timeout", &[("/etc/sudoers", "x")]);
    let run = |text: &str| {
        root.write_atomic("/etc/sudoers", format!("{text}\n@includedir /etc/sudoers.d\n").as_bytes(), 0o440, None).unwrap();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        (evaluate(&ctx, &check("sudo-timeout")), plan_fix(&ctx, &[&check("sudo-timeout")]))
    };
    let (f, plan) = run("Defaults:nagios, bob timestamp_timeout=-1");
    assert!(f.status == Status::Fail && f.items.iter().any(|i| i.starts_with("/etc/sudoers:1:")), "{f:?}");
    assert!(plan.unwrap_err().contains("/etc/sudoers:1"), "the default wouldn't change nagios's");
    let (f, plan) = run("Defaults timestamp_timeout=5\nDefaults:bob timestamp_timeout=60");
    assert!(f.status == Status::Fail && plan.is_err(), "{f:?}");
    for t in ["Defaults:bob timestamp_timeout=0", "Defaults timestamp_timeout=60\nDefaults timestamp_timeout=15", "Defaults:bob !lecture"] {
        assert_eq!(run(t).0.status, Status::Pass, "{t}");
    }
    let (f, plan) = run("Defaults timestamp_timeout=60");
    assert!(f.status == Status::Fail && plan.is_ok(), "{f:?}");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// A check that couldn't read what it judges is unknown: a pass becomes an error that names what
/// was refused, what was found stays, and a rootkit check with nothing to look at never passes.
#[test]
fn unread_is_not_a_pass() {
    assert_eq!(Finding::pass("ok").unless_blocked(vec![]).status, Status::Pass);
    let f = Finding::pass("ok").unless_blocked(vec!["/root".into(), "/etc/sudoers".into(), "/x".into()]);
    assert!(f.status == Status::Error && f.detail.contains("/root, /etc/sudoers and 1 more") && f.items.len() == 3, "{f:?}");
    assert_eq!(Finding::fail("bad").unless_blocked(vec!["/root".into()]).status, Status::Fail);

    let root = tree("blocked", &[("/etc/open", "x"), ("/etc/shut", "x")]);
    root.chmod("/etc/shut", 0).unwrap();
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    let refused = ctx.blocked(["/etc/open", "/etc/shut", "/etc/missing"]);
    // root reads whatever its mode
    assert_eq!(refused, if crate::util::is_root() { vec![] } else { vec!["/etc/shut".to_string()] });

    // no tracefs, no debugfs: unknown; there without the file: a kernel without tracing
    for id in ["rk-ftrace", "rk-kprobes"] {
        let f = evaluate(&ctx, &check(id));
        assert!(f.status == Status::Error && f.detail.starts_with("not checked: "), "{id}: {f:?}");
    }
    root.write_atomic("/sys/kernel/tracing/current_tracer", b"nop\n", 0o644, None).unwrap();
    root.write_atomic("/sys/kernel/debug/sleep_time", b"0\n", 0o644, None).unwrap();
    for id in ["rk-ftrace", "rk-kprobes"] {
        assert_eq!(evaluate(&ctx, &check(id)).status, Status::Pass, "{id}: nothing to hook with");
    }
    root.write_atomic("/sys/kernel/tracing/enabled_functions", b"", 0o644, None).unwrap();
    root.write_atomic("/sys/kernel/debug/kprobes/list", b"", 0o644, None).unwrap();
    for id in ["rk-ftrace", "rk-kprobes"] {
        assert_eq!(evaluate(&ctx, &check(id)).status, Status::Pass, "{id}");
    }
    let _ = std::fs::remove_dir_all(&root.0);
}

/// pwquality.conf is read after its drop-ins and wins over them; a drop-in in /etc hides the
/// vendor's of the same name; a comment after faillock's value isn't part of it.
#[test]
fn pam_settings_in_the_order_the_modules_read_them() {
    let stack = "auth required pam_faillock.so preauth\nauth required pam_faillock.so authfail\npassword requisite pam_pwquality.so\npassword required pam_pwhistory.so remember=24\n";
    let rest = "difok = 2\nmaxrepeat = 3\nenforce_for_root\n";
    let run = |tag: &str, id: &str, files: &[(&str, &str)]| {
        let mut all = vec![("/etc/pam.d/system-auth", stack)];
        all.extend(files);
        let root = tree(tag, &all);
        let f = evaluate(&Ctx::fake(root.clone(), Family::Rhel, &[]), &check(id));
        let _ = std::fs::remove_dir_all(&root.0);
        f
    };
    let main = format!("minlen = 6\n{rest}");
    let f = run("pwq-main", "acct-pwquality", &[("/etc/security/pwquality.conf", &main), ("/etc/security/pwquality.conf.d/50-len.conf", "minlen = 14\n")]);
    assert!(f.status == Status::Fail && f.detail.contains("minlen = 6"), "{f:?}");
    let f = run("pwq-drop", "acct-pwquality", &[("/etc/security/pwquality.conf", rest), ("/etc/security/pwquality.conf.d/50-len.conf", "minlen = 14 # the site's\n")]);
    assert_eq!(f.status, Status::Pass, "{f:?}");
    let f = run("pwq-vendor", "acct-pwquality", &[("/etc/security/pwquality.conf", rest), ("/etc/security/pwquality.conf.d/50-len.conf", "minlen = 8\n"), ("/usr/lib/security/pwquality.conf.d/50-len.conf", "minlen = 14\n")]);
    assert_eq!(f.status, Status::Fail, "{f:?}");
    for (i, (conf, want)) in [("deny = 50 # lots\nunlock_time = 900\neven_deny_root\n", Status::Fail), ("deny 50\nunlock_time 900\neven_deny_root\n", Status::Fail), ("deny = 5 # tries\nunlock_time = 900\neven_deny_root\n", Status::Pass)].iter().enumerate() {
        let f = run(&format!("faillock-{i}"), "acct-faillock", &[("/etc/security/faillock.conf", conf)]);
        assert_eq!(f.status, *want, "{conf}: {f:?}");
    }
}

/// Debian's crontab runs with the group crontab and must be able to read cron.allow: the fix
/// gives the file that group, a file it can't read fails; a crontab that is root's keeps root.
#[test]
fn cron_allow_is_readable_by_crontab() {
    for (tag, mode) in [("cronallow-deb", 0o2755), ("cronallow-rhel", 0o4755)] {
        let root = tree(tag, &[("/usr/bin/crontab", ""), ("/etc/group", "root:x:0:\ncrontab:x:105:\n")]);
        root.chmod("/usr/bin/crontab", mode).unwrap();
        let ctx = Ctx::fake(root.clone(), if mode == 0o2755 { Family::Debian } else { Family::Rhel }, &[]);
        let p = plan_fix(&ctx, &[&check("files-cron-allow")]).unwrap();
        let chown = p.steps.contains(&Step::Chown { path: "/etc/cron.allow".into(), uid: 0, gid: 105 });
        assert_eq!(chown, mode == 0o2755, "{:?}", p.steps);
        root.write_atomic("/etc/cron.allow", b"root\n", 0o640, None).unwrap();
        if crate::util::is_root() {
            let f = evaluate(&Ctx::fake(root.clone(), Family::Debian, &[]), &check("files-cron-allow"));
            assert_eq!(f.status, if mode == 0o2755 { Status::Fail } else { Status::Pass }, "{f:?}");
        }
        let _ = std::fs::remove_dir_all(&root.0);
    }
}

/// An allow file the fix narrows stays readable by the program that reads it, or everyone it lists
/// is refused: Debian's crontab runs with the group crontab, its at with daemon's. One the check
/// has nothing against isn't touched, and one fix is enough.
#[test]
fn allow_files_keep_the_people_they_list() {
    let root = tree("allow-files", &[("/usr/bin/crontab", ""), ("/usr/bin/at", ""), ("/etc/group", "root:x:0:\ndaemon:x:1:\ncrontab:x:105:\nusers:x:100:\n")]);
    root.chmod("/usr/bin/crontab", 0o2755).unwrap();
    root.chmod("/usr/bin/at", 0o6755).unwrap();
    let files = [("/etc/cron.allow", 105), ("/etc/at.allow", 1)];
    let plan = || plan_fix(&Ctx::fake(root.clone(), Family::Debian, &[]), &[&check("files-cron-allow")]);
    // created
    let p = plan().unwrap();
    for (f, gid) in files {
        assert!(p.steps.contains(&Step::Chown { path: f.into(), uid: 0, gid }), "{f}: {:?}", p.steps);
    }
    // there already, as an editor leaves it, or with another group
    for (mode, own) in [(0o644, 0), (0o640, 0), (0o664, 100), (0o600, 0)] {
        for (f, gid) in files {
            root.write_atomic(f, b"root\nalice\n", mode, None).unwrap();
            if crate::util::is_root() {
                std::os::unix::fs::chown(root.p(f), Some(0), Some(own)).unwrap();
            }
            let p = plan().unwrap();
            assert!(p.steps.contains(&Step::Chown { path: f.into(), uid: 0, gid }), "{f} {mode:o}: {:?}", p.steps);
            assert_eq!(p.steps.contains(&Step::Chmod { path: f.into(), mode: 0o640 }), mode != 0o640, "{f} {mode:o}: {:?}", p.steps);
        }
    }
    if crate::util::is_root() {
        for (f, gid) in files {
            let run = || evaluate(&Ctx::fake(root.clone(), Family::Debian, &[]), &check("files-cron-allow"));
            assert!(run().status == Status::Fail && run().items.iter().any(|i| i.contains(f) && i.contains("isn't readable")), "{:?}", run());
            std::os::unix::fs::chown(root.p(f), Some(0), Some(gid)).unwrap();
            assert!(run().items.iter().any(|i| i.contains(f) && i.contains("isn't readable")), "its group, at 0600: {:?}", run());
            root.chmod(f, 0o640).unwrap();
        }
        assert_eq!(evaluate(&Ctx::fake(root.clone(), Family::Debian, &[]), &check("files-cron-allow")).status, Status::Pass);
        assert!(plan().is_err());
    }
    let _ = std::fs::remove_dir_all(&root.0);
}

/// unattended-upgrades counts only when something runs it: Enable 0 and a masked or stopped timer
/// fail, lists nobody refreshes warn, and the fix turns each back on; without systemd cron runs it.
#[test]
fn unattended_upgrades_that_run() {
    let root = tree("auto-upd", &[("/etc/debian_version", "13")]);
    let on = "APT::Periodic \"\";\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
    let run = |conf: &str, timer: Option<&str>| {
        let list = packages::installed_argv(Family::Debian).unwrap().join(" ");
        let mut cmds = vec![(list.as_str(), 0, "ii \tunattended-upgrades\t2.9\n"), ("apt-config dump APT::Periodic", 0, conf)];
        let show = "systemctl show --property=LoadState,UnitFileState,ActiveState apt-daily-upgrade.timer";
        cmds.extend(timer.map(|t| (show, 0, t)));
        let ctx = Ctx::fake(root.clone(), Family::Debian, &cmds);
        let f = evaluate(&ctx, &check("upd-auto"));
        let p = plan_fix(&ctx, &[&check("upd-auto")]).map(|p| format!("{:?}", p.steps)).unwrap_or_default();
        (f, p)
    };
    let good = "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n";
    assert_eq!(run(on, Some(good)).0.status, Status::Pass);
    assert_eq!(run(on, None).0.status, Status::Pass, "no systemd: cron.daily");
    let (f, p) = run(&format!("{on}APT::Periodic::Enable \"0\";\n"), Some(good));
    assert!(f.status == Status::Fail && f.detail.contains("Enable is 0") && p.contains("APT::Periodic::Enable"), "{f:?} {p}");
    // a file that apt reads after the panel's usual one: the fix goes behind that, and checks what apt says
    root.write_atomic("/etc/apt/apt.conf.d/docker-disable-periodic-update", b"APT::Periodic::Enable \"0\";\n", 0o644, None).unwrap();
    let (_, p) = run(&format!("{on}APT::Periodic::Enable \"0\";\n"), Some(good));
    assert!(p.contains("/etc/apt/apt.conf.d/zz-ctrlpanel") && p.contains("52ctrlpanel-auto-upgrades") && p.contains(r#"Verify { argv: ["apt-config", "dump", "APT::Periodic::Enable"]"#), "{p}");
    std::fs::remove_file(root.p("/etc/apt/apt.conf.d/docker-disable-periodic-update")).unwrap();
    let (f, p) = run(on, Some("LoadState=masked\nActiveState=inactive\nUnitFileState=masked\n"));
    assert!(f.status == Status::Fail && p.contains("\"unmask\"") && p.contains("\"enable\"") && p.contains("\"start\""), "{f:?} {p}");
    let (f, p) = run(on, Some("LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"));
    assert!(f.status == Status::Fail && !p.contains("\"unmask\"") && p.contains("\"enable\""), "{f:?} {p}");
    let (f, _) = run("APT::Periodic::Unattended-Upgrade \"1\";\n", Some(good));
    assert_eq!(f.status, Status::Warn, "{f:?}");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// A rollback of the automatic updates fix leaves apt's timer as it was: each step undoes only
/// what it changed, so one that was enabled and stopped starts at the next boot again.
#[test]
fn apt_timer_goes_back_to_what_it_was() {
    const T: &str = "apt-daily-upgrade.timer";
    let root = tree("auto-undo", &[("/etc/debian_version", "13")]);
    let undone = |state: &str| {
        let list = packages::installed_argv(Family::Debian).unwrap().join(" ");
        let show = "systemctl show --property=LoadState,UnitFileState,ActiveState apt-daily-upgrade.timer";
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[(list.as_str(), 0, "ii \tunattended-upgrades\t2.9\n"), ("apt-config dump APT::Periodic", 0, ""), (show, 0, state)]);
        let steps = plan_fix(&ctx, &[&check("upd-auto")]).unwrap().steps;
        steps.iter().filter_map(|s| if let Step::Run { argv, undo } = s { Some((argv[1..].join(" "), undo.clone().map(|u| u[1..].join(" ")).unwrap_or_default())) } else { None }).collect::<Vec<_>>()
    };
    let pair = |a: &str, b: &str| (format!("{a} {T}"), format!("{b} {T}"));
    let (enable, start, unmask) = (pair("enable", "disable"), pair("start", "stop"), pair("unmask", "mask"));
    assert_eq!(undone("LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n"), []);
    assert_eq!(undone("LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n"), std::slice::from_ref(&start));
    assert_eq!(undone("LoadState=loaded\nActiveState=active\nUnitFileState=disabled\n"), std::slice::from_ref(&enable));
    assert_eq!(undone("LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"), [enable.clone(), start.clone()]);
    let masked = "LoadState=masked\nActiveState=inactive\nUnitFileState=masked\n";
    assert_eq!(undone(masked), [unmask.clone(), enable, start.clone()]);
    // masked over an enabled one: its link is still there
    root.write_atomic("/etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer", b"", 0o644, None).unwrap();
    assert_eq!(undone(masked), [unmask, start]);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// With part of the CIS rules in the administrator's own file, the fix leaves those out (the
/// kernel refuses a rule twice, and nothing would load) and writes the rest.
#[test]
fn audit_rules_beside_an_admins_own() {
    let root = tree("audit-twice", &[("/etc/passwd", ""), ("/etc/group", ""), ("/etc/sudoers", ""), ("/etc/sudoers.d/x", ""), ("/etc/audit/rules.d/50-identity.rules", "## CIS\n-w /etc/passwd -p wa -k identity\n-a always,exit -F dir=/etc/sudoers.d/ -F perm=aw -F key=scope\n")]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("auditctl -l", 0, "-w /etc/passwd -p wa -k identity\n"), ("auditctl -s", 0, "enabled 1\n"), ("augenrules --load", 0, "")]);
    let p = plan_fix(&ctx, &[&check("log-audit-rules")]).unwrap();
    let Some(Step::Write { content, .. }) = p.steps.first() else { panic!("{:?}", p.steps) };
    let live: Vec<&str> = content.lines().filter(|l| l.starts_with("-w")).collect();
    assert!(!live.contains(&"-w /etc/passwd -p wa -k identity") && !live.contains(&"-w /etc/sudoers.d -p wa -k scope"), "{live:?}");
    assert!(live.contains(&"-w /etc/group -p wa -k identity") && live.contains(&"-w /etc/sudoers -p wa -k scope"), "{live:?}");
    assert!(content.contains("already in 50-identity.rules") && p.notes.iter().any(|n| n.starts_with("2 rules already loaded")), "{:?}", p.notes);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// IPv6 redirects and router advertisements: the kernel goes by each interface's own value, so
/// one left on fails although all and default are off; the fix sets it now, keeps it for a
/// network card, and a rollback puts it back. Forwarding, IPv6 off and lo don't count.
#[test]
fn ipv6_settings_of_each_interface() {
    let v6 = "/proc/sys/net/ipv6/conf";
    let v4 = "/proc/sys/net/ipv4/conf";
    let mut files: Vec<(String, &str)> = Vec::new();
    for c in ["all", "default"] {
        files.extend([(format!("{v4}/{c}/accept_redirects"), "0\n"), (format!("{v6}/{c}/accept_redirects"), "0\n"), (format!("{v6}/{c}/accept_ra"), "0\n")]);
    }
    for (i, redirects, ra, forwarding, off) in [("lo", "1", "1", "0", "0"), ("eth0", "1", "1", "0", "0"), ("eth0.100", "1", "0", "0", "0"), ("br0", "1", "1", "1", "0"), ("wan0", "0", "2", "1", "0"), ("dummy0", "1", "1", "0", "1"), ("eth1", "0", "0", "0", "0")] {
        files.extend([(format!("{v6}/{i}/accept_redirects"), redirects), (format!("{v6}/{i}/accept_ra"), ra), (format!("{v6}/{i}/forwarding"), forwarding), (format!("{v6}/{i}/disable_ipv6"), off)]);
    }
    files.push(("/sys/class/net/eth0/device/uevent".into(), ""));
    let root = tree("ipv6-if", &files.iter().map(|(p, t)| (p.as_str(), *t)).collect::<Vec<_>>());
    let ctx = || Ctx::fake(root.clone(), Family::Debian, &[]);
    let f = evaluate(&ctx(), &check("net-accept-ra"));
    let bad = |f: &Finding| f.items.iter().filter(|i| i.contains("own value")).cloned().collect::<Vec<_>>();
    assert_eq!(f.status, Status::Fail);
    assert_eq!(bad(&f), ["net.ipv6.conf.eth0.accept_ra = 1, want 0: the kernel goes by each interface's own value", "net.ipv6.conf.wan0.accept_ra = 2, want 0: the kernel goes by each interface's own value"]);
    let f = evaluate(&ctx(), &check("net-accept-redirects"));
    assert_eq!(f.status, Status::Fail);
    assert_eq!(bad(&f).len(), 2, "{f:?}");
    assert!(bad(&f)[1].starts_with("net/ipv6/conf/eth0.100/accept_redirects = 1"), "{f:?}");
    let p = plan_fix(&ctx(), &[&check("net-accept-redirects")]).unwrap();
    let Some(Step::Write { content, .. }) = p.steps.first() else { panic!("{:?}", p.steps) };
    assert!(content.contains("net.ipv6.conf.eth0.accept_redirects = 0") && !content.contains("eth0.100"), "{content}");
    assert!(p.steps.iter().any(|s| matches!(s, Step::Run { argv, undo: Some(u) } if argv[2] == "net/ipv6/conf/eth0.100/accept_redirects=0" && u[2] == "net/ipv6/conf/eth0.100/accept_redirects=1")), "{:?}", p.steps);
    // the engine sets and restores eth0's own value
    let p = plan_fix(&ctx(), &[&check("net-accept-ra")]).unwrap();
    let e = Engine::new(root.clone(), false);
    let rec = e.apply(&p).unwrap();
    let now = |i: &str| root.read_string(&format!("{v6}/{i}/accept_ra")).unwrap().trim().to_string();
    assert_eq!((now("eth0"), now("br0")), ("0".into(), "1".into()));
    assert_eq!(evaluate(&ctx(), &check("net-accept-ra")).status, Status::Pass);
    e.rollback(&rec.id).unwrap();
    assert_eq!((now("eth0"), now("wan0")), ("1".into(), "2".into()));
    let _ = std::fs::remove_dir_all(&root.0);
}

/// `sshd -T` stops at a `Match LocalPort` unless it is told a connection's port. Then the settings
/// come from the files, what they don't set from sshd -T for a made-up connection, and what only a
/// Match block sets isn't taken for everybody's; the fix verifies with the same connection.
#[test]
fn sshd_with_a_match_on_the_local_port() {
    let why = "'Match LocalPort' in configuration but 'lport' not in connection test specification.\n";
    let run = |tag: &str, conf: &str, given: &str| {
        let root = tree(tag, &[("/etc/ssh/sshd_config", conf)]);
        let at = format!("sshd -T -C {}", super::NOBODY);
        let mut ctx = Ctx::fake(root.clone(), Family::Debian, &[(at.as_str(), 0, given)]);
        if let Some(f) = &mut ctx.fake {
            f.insert("sshd -T".into(), crate::util::Output { code: 255, out: String::new(), err: why.into() });
        }
        (ctx, root)
    };
    let conf = "PermitRootLogin yes\nMatch LocalPort 22\n PermitEmptyPasswords yes\n X11Forwarding no\n";
    let (ctx, root) = run("lport", conf, "permitrootlogin yes\npermitemptypasswords yes\nx11forwarding no\nmaxauthtries 3\nmaxstartups 10:30:100\nciphers aes128-cbc\n");
    for (id, want) in [("ssh-root-login", Status::Fail), ("ssh-empty-passwords", Status::Warn), ("ssh-max-auth-tries", Status::Pass), ("ssh-ciphers", Status::Fail)] {
        let f = evaluate(&ctx, &check(id));
        assert_eq!(f.status, want, "{id}: {f:?}");
    }
    let p = plan_fix(&ctx, &[&check("ssh-max-startups")]).unwrap();
    assert!(p.steps.iter().any(|s| matches!(s, Step::Verify { argv, .. } if argv.join(" ") == format!("sshd -T -C {}", super::NOBODY))), "{:?}", p.steps);
    let _ = std::fs::remove_dir_all(&root.0);
    // any other complaint is the configuration's
    let (mut ctx, root) = run("lport-broken", "Nonsense yes\n", "");
    if let Some(f) = &mut ctx.fake {
        f.insert("sshd -T".into(), crate::util::Output { code: 255, out: String::new(), err: "/etc/ssh/sshd_config: line 1: Bad configuration option: Nonsense\n".into() });
    }
    assert_eq!(evaluate(&ctx, &check("ssh-root-login")).status, Status::Error);
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Certificates let people in without a line in any authorized_keys (T1098.004): the CA sshd
/// trusts, for everybody or in a Match block, a key marked cert-authority, and the program that
/// says whom a certificate is for.
#[test]
fn ssh_certificates_are_keys_too() {
    let run = |tag: &str, t: &str, more: &[(&str, &str)]| {
        let mut files = vec![("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"), ("/etc/ssh/sshd_config", "UsePAM yes\n"), ("/etc/ssh/.ca.pub", "# ours\nssh-ed25519 AAAA ca\nssh-ed25519 BBBB ca2\n"), ("/usr/local/bin/who", "")];
        files.retain(|f| !more.iter().any(|m| m.0 == f.0));
        files.extend(more);
        let root = tree(tag, &files);
        let f = evaluate(&Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, t)]), &check("ssh-keys-audit"));
        let _ = std::fs::remove_dir_all(&root.0);
        f
    };
    // the test's own files belong to whoever runs it, which is a finding of its own unless it's root
    let review = if crate::util::is_root() { Status::Warn } else { Status::Fail };
    let has = |f: &Finding, a: &str, b: &str| f.items.iter().any(|i| i.contains(a) && i.contains(b));
    let f = run("ca", "trustedusercakeys /etc/ssh/.ca.pub\n", &[]);
    assert!(f.status == review && has(&f, "/etc/ssh/.ca.pub", "2 key"), "{f:?}");
    let f = run("ca-match", "trustedusercakeys none\n", &[("/etc/ssh/sshd_config", "Match Address 203.0.113.9\n TrustedUserCAKeys /etc/ssh/.ca.pub\n")]);
    assert!(f.status == review && has(&f, "/etc/ssh/sshd_config:2", "any account"), "{f:?}");
    let f = run("ca-key", "", &[("/home/alice/.ssh/authorized_keys", "cert-authority,principals=\"a\" ssh-ed25519 AAAA ca\n")]);
    assert!(f.status == Status::Warn && has(&f, "/home/alice/.ssh/authorized_keys", "cert-authority"), "{f:?}");
    let f = run("ca-command", "trustedusercakeys none\nauthorizedprincipalscommand /tmp/x %u\n", &[]);
    assert!(f.status == Status::Fail && f.items[0].contains("AuthorizedPrincipalsCommand /tmp/x"), "{f:?}");
    assert_eq!(run("ca-none", "trustedusercakeys none\nauthorizedprincipalscommand none\nauthorizedkeyscommand none\n", &[]).status, Status::Pass);
}

/// What a Match block or the unit's command line makes of a setting that is right in the global
/// section: a failure for everyone, a warning for some; a block that tightens is quiet, and the
/// fix, which writes the global section, says where to look instead.
#[test]
fn sshd_settings_outside_the_global_section() {
    let good = "permitrootlogin no\npermitemptypasswords no\nx11forwarding no\nmaxauthtries 4\n";
    let cat = "systemctl cat -- ssh.service";
    let show = "systemctl show -p LoadState --value ssh.service";
    let unit = "# /usr/lib/systemd/system/ssh.service\n[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStartPre=/usr/sbin/sshd -t\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n";
    let run = |tag: &str, conf: &str, opts: &str, id: &str| {
        let root = tree(tag, &[("/etc/ssh/sshd_config", conf), ("/etc/ssh/sshd_config.d/a.conf", "Match Group sftp\n  X11Forwarding no\n  ForceCommand internal-sftp\n"), ("/etc/default/ssh", opts)]);
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, good), ("sshd -T -o PermitRootLogin=yes", 0, "permitrootlogin yes\n"), (cat, 0, unit), (show, 0, "loaded\n")]);
        let f = evaluate(&ctx, &check(id));
        let e = plan_fix(&ctx, &[&check(id)]).err().unwrap_or_default();
        let _ = std::fs::remove_dir_all(&root.0);
        (f, e)
    };
    let inc = "Include /etc/ssh/sshd_config.d/*.conf\n";
    let (f, _) = run("match-ok", inc, "# x\nSSHD_OPTS=\n", "ssh-x11");
    assert_eq!(f.status, Status::Pass, "{f:?}");
    for (i, (m, want)) in [
        ("Match Address 0.0.0.0/0", Status::Fail),
        ("match all", Status::Fail),
        ("Match User=* Address *", Status::Fail),
        ("Match Address 10.0.0.0/8", Status::Warn),
        ("Match User *,!root", Status::Warn),
        ("Match User * Address 10.0.0.1", Status::Warn),
    ]
    .iter()
    .enumerate()
    {
        let (f, e) = run(&format!("match-{i}"), &format!("{inc}PermitRootLogin no\n{m}\n\tpermitrootlogin=yes # for now\n"), "", "ssh-root-login");
        assert_eq!(f.status, *want, "{m}: {f:?}");
        assert!(f.items[0].starts_with("/etc/ssh/sshd_config:4: ") && e.contains("change it there"), "{m}: {f:?} {e}");
    }
    let (f, e) = run("unit-opts", inc, "SSHD_OPTS=\"-o PermitRootLogin=yes\"\n", "ssh-root-login");
    assert!(f.status == Status::Fail && e.contains("command line"), "{f:?} {e}");

    // a comment after a tab, a # in quotes and one in a word: the first is no part of a value
    for (i, line) in ["X11Forwarding no\t# none", "X11Forwarding \"no\" # none", "X11Forwarding no #", "Banner \"/etc/a #b\" # x"].iter().enumerate() {
        let (f, _) = run(&format!("match-comment-{i}"), &format!("{inc}Match User git\n  {line}\n"), "", "ssh-x11");
        assert_eq!(f.status, Status::Pass, "{line}: {f:?}");
    }
    assert_eq!(super::sshd_setting("Banner \"/etc/a #b\"\t# x"), Some(("banner".into(), "/etc/a #b".into())));
    assert_eq!(super::sshd_setting("DenyUsers a#b # x"), Some(("denyusers".into(), "a#b".into())));

    // without root: an included file's Match is its own; what follows the Include still counts
    let root = tree("match-files", &[("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes # wanted\nPermitEmptyPasswords yes\n"), ("/etc/ssh/sshd_config.d/10-backup.conf", "Match User backup\n  X11Forwarding no\n"), ("/etc/ssh/sshd_config.d/20-x.conf", "MaxAuthTries 3\n")]);
    let mut ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
    ctx.is_root = false;
    for (id, want) in [("ssh-x11", Status::Fail), ("ssh-empty-passwords", Status::Fail), ("ssh-max-auth-tries", Status::Pass)] {
        assert_eq!(evaluate(&ctx, &check(id)).status, want, "{id}");
    }
    let _ = std::fs::remove_dir_all(&root.0);
}

/// Every check gives its reader something that opens: a manual page, the kernel's or the vendor's
/// documentation, a technique. A control's number alone can't be read without the paid document.
#[test]
fn every_check_has_a_reference_that_opens() {
    let all = catalog::all();
    let none: Vec<&str> = all.iter().filter(|c| crate::refs::find(&[c.title, c.why, c.risk, c.refs.other, learn::more(c.id)].join("\n"), true).is_empty()).map(|c| c.id).collect();
    assert!(none.is_empty(), "nothing to open: {none:?}");
    for (id, text) in learn::MORE {
        assert!(all.iter().any(|c| c.id == *id), "no check {id}");
        // each part of the line is found: a typo would drop a reference without a word
        assert_eq!(crate::refs::find(text, true).len(), text.split(", ").count(), "{id}: {text}");
    }
}
