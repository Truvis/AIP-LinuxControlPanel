// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Installed server software, found from what systemd runs rather than from a fixed list: each
//! service that is running or enabled is traced to its program, the program to the package that
//! owns it, and the package to its configuration files. Services from one package are one app.
//!
//! Configuration comes from the package manager (dpkg conffiles with their shipped MD5, `rpm -qc`
//! and `rpm -V`, pacman's backup list), plus every file in the app's own directories under /etc
//! (added by an administrator), the files a unit reads with EnvironmentFile=, the files its
//! command line names, and its drop-ins in /etc/systemd/system. For well-known programs a
//! [`Profile`] adds what the package doesn't say: where the main config lives (sshd_config is
//! generated, not a dpkg conffile), the command that checks a change before it is used, the
//! commands that show the configuration as the program sees it, and whether a bad change can
//! lock you out.
//!
//! Base-system services (systemd's own, D-Bus, udev, login sessions, storage and network
//! plumbing, firewalls, desktop daemons) are left out: other sections cover them.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{Keep, Plan, Step};
use crate::security::Ctx;
use crate::util::sanitize;

// ------------------------------------------------------------------------------- profiles

/// What ctrlpanel knows about a program beyond its package data. Every command here was
/// checked against the program's manual (see `doc`); none of them change anything.
#[derive(Debug, Serialize)]
pub struct Profile {
    /// The app's id when this profile matches: shown in the panel, given on the command line
    /// (`ctrlpanel apps show ID`) and recorded with each change as `app:ID`.
    pub id: &'static str,
    /// The name the panel shows for the app.
    pub title: &'static str,
    /// Matched against the owning package, the unit name (without .service) and the program name.
    pub names: &'static [&'static str],
    /// Configuration files and directories, listed even when no package names them.
    pub roots: &'static [&'static str],
    /// Checks the configuration on disk without applying it; empty when the program has none.
    pub validate: &'static [&'static str],
    /// The configuration as the program reads it (label, command).
    pub dumps: &'static [(&'static str, &'static [&'static str])],
    /// systemctl reload is supported and picks up configuration changes; otherwise a change
    /// needs a restart.
    pub reload: bool,
    /// A bad change can cut off remote access: changes wait for confirmation and undo
    /// themselves after 180 seconds unless kept.
    pub keep: bool,
    /// The manual page (and option) each command above comes from, so it can be checked again.
    pub doc: &'static str,
}

/// A profile with only its names and roots: no check, no dumps, reloadable, no lockout guard.
/// The builder methods below add the rest. Everything is a `const fn` so the whole table is a
/// plain `static`, built at compile time with no lazy initialization.
const fn p(id: &'static str, title: &'static str, names: &'static [&'static str], roots: &'static [&'static str]) -> Profile {
    Profile { id, title, names, roots, validate: &[], dumps: &[], reload: true, keep: false, doc: "" }
}

impl Profile {
    /// The command that checks the configuration on disk without applying it.
    const fn check(mut self, v: &'static [&'static str]) -> Profile {
        self.validate = v;
        self
    }
    /// The commands that print the configuration as the program reads it (label, command).
    const fn dump(mut self, d: &'static [(&'static str, &'static [&'static str])]) -> Profile {
        self.dumps = d;
        self
    }
    /// A configuration change needs a restart: the program's reload doesn't reread its files, or it
    /// has no reload.
    const fn restart(mut self) -> Profile {
        self.reload = false;
        self
    }
    /// A bad change can cut off remote access: edits arm the 180-second undo timer (see `guard`).
    const fn lockout(mut self) -> Profile {
        self.keep = true;
        self
    }
    /// Where the commands are documented.
    const fn doc(mut self, d: &'static str) -> Profile {
        self.doc = d;
        self
    }
}

/// The programs ctrlpanel knows. `profile_for` takes the first entry that knows any of an
/// app's names, so the order would matter if names overlapped; none do (no name is listed
/// twice). Checks that name a file (haproxy, caddy, lighttpd, promtool) test the packaged
/// default path: a unit started with another file gets the default checked, not its own.
pub static PROFILES: [Profile; 33] = [
    p("nginx", "nginx", &["nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras", "nginx-mainline"], &["/etc/nginx"])
        .check(&["nginx", "-t"])
        .dump(&[("nginx -T", &["nginx", "-T"])])
        .doc("nginx(8): -t tests the configuration, -T also prints it"),
    p("apache2", "Apache HTTP Server", &["apache2", "apache2-bin"], &["/etc/apache2"])
        .check(&["apache2ctl", "configtest"])
        .dump(&[("virtual hosts", &["apache2ctl", "-S"]), ("modules", &["apache2ctl", "-M"])])
        .doc("apachectl(8): configtest; httpd(8): -S, -M"),
    p("httpd", "Apache HTTP Server", &["httpd", "apache"], &["/etc/httpd"])
        .check(&["httpd", "-t"])
        .dump(&[("virtual hosts", &["httpd", "-S"]), ("modules", &["httpd", "-M"])])
        .doc("httpd(8): -t, -S, -M"),
    // the only lockout profile: a broken sshd setting can shut out the remote session that made
    // it, so its edits wait for confirmation and undo themselves (see `guard`)
    p("sshd", "OpenSSH server", &["openssh-server", "openssh", "ssh", "sshd"], &["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"])
        .check(&["sshd", "-t"])
        .dump(&[("sshd -T", &["sshd", "-T"])])
        .lockout()
        .doc("sshd(8): -t tests the configuration, -T prints the effective settings"),
    p("haproxy", "HAProxy", &["haproxy"], &["/etc/haproxy"]).check(&["haproxy", "-c", "-f", "/etc/haproxy/haproxy.cfg"]).doc("haproxy(1): -c checks the configuration files"),
    p("caddy", "Caddy", &["caddy"], &["/etc/caddy"])
        .check(&["caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"])
        .dump(&[("caddy adapt", &["caddy", "adapt", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile", "--pretty"])])
        .doc("caddy-validate(8), caddy-adapt(1)"),
    p("lighttpd", "lighttpd", &["lighttpd"], &["/etc/lighttpd"])
        .check(&["lighttpd", "-tt", "-f", "/etc/lighttpd/lighttpd.conf"])
        .dump(&[("lighttpd -p", &["lighttpd", "-p", "-f", "/etc/lighttpd/lighttpd.conf"])])
        .doc("lighttpd(8): -tt tests the configuration and loads the modules, -p prints it"),
    p("squid", "Squid", &["squid"], &["/etc/squid"]).check(&["squid", "-k", "parse"]).doc("squid(8): -k parse"),
    p("postfix", "Postfix", &["postfix"], &["/etc/postfix"])
        .check(&["postfix", "check"])
        .dump(&[("postconf -n", &["postconf", "-n"])])
        .doc("postfix(1): check; postconf(1): -n lists settings that differ from the defaults"),
    p("dovecot", "Dovecot", &["dovecot-core", "dovecot"], &["/etc/dovecot"])
        .check(&["doveconf", "-n"])
        .dump(&[("doveconf -n", &["doveconf", "-n"])])
        .doc("doveconf(1): -n prints non-default settings and fails on errors"),
    p("named", "BIND DNS server", &["bind9", "bind", "named"], &["/etc/bind", "/etc/named.conf", "/etc/named"]).check(&["named-checkconf"]).doc("named-checkconf(1)"),
    p("unbound", "Unbound DNS resolver", &["unbound"], &["/etc/unbound"]).check(&["unbound-checkconf"]).doc("unbound-checkconf(8)"),
    p("samba", "Samba", &["samba", "smbd"], &["/etc/samba"])
        .check(&["testparm", "-s"])
        .dump(&[("testparm -s", &["testparm", "-s"])])
        .doc("testparm(1): -s checks smb.conf and prints it without prompting"),
    p("rsyslog", "rsyslog", &["rsyslog"], &["/etc/rsyslog.conf", "/etc/rsyslog.d"]).check(&["rsyslogd", "-N1"]).restart().doc("rsyslogd(8): -N1 checks the configuration"),
    p("chrony", "chrony", &["chrony", "chronyd"], &["/etc/chrony", "/etc/chrony.conf"])
        .check(&["chronyd", "-p"])
        .dump(&[("chronyd -p", &["chronyd", "-p"])])
        .restart()
        .doc("chronyd(8): -p prints the configuration, includes resolved, and fails on errors"),
    p("docker", "Docker", &["docker.io", "docker-ce", "docker", "moby-engine"], &["/etc/docker"]).check(&["dockerd", "--validate"]).doc("dockerd(8): --validate checks /etc/docker/daemon.json"),
    p("containerd", "containerd", &["containerd", "containerd.io"], &["/etc/containerd"]).dump(&[("containerd config dump", &["containerd", "config", "dump"])]).restart().doc("containerd config dump"),
    p("fail2ban", "Fail2Ban", &["fail2ban"], &["/etc/fail2ban"])
        .check(&["fail2ban-client", "-t"])
        .dump(&[("fail2ban-client -d", &["fail2ban-client", "-d"])])
        .doc("fail2ban-client(1): -t tests the configuration, -d dumps it"),
    p("vector", "Vector", &["vector"], &["/etc/vector", "/etc/default/vector"]).check(&["vector", "validate", "--no-environment"]).doc("vector validate: --no-environment skips health checks"),
    p("prometheus", "Prometheus", &["prometheus"], &["/etc/prometheus"]).check(&["promtool", "check", "config", "/etc/prometheus/prometheus.yml"]).doc("promtool check config"),
    p("mariadb", "MariaDB / MySQL", &["mariadb-server", "mysql-server", "mariadb", "mysql", "mariadb-server-core", "mysql-server-core-8.0"], &["/etc/mysql", "/etc/my.cnf", "/etc/my.cnf.d"])
        .dump(&[("server options", &["my_print_defaults", "--mysqld"])])
        .restart()
        .doc("my_print_defaults(1)"),
    p("postgresql", "PostgreSQL", &["postgresql", "postgresql-common", "postgresql-server"], &["/etc/postgresql"]).doc("pg_ctl(1): reload rereads postgresql.conf and pg_hba.conf"),
    p("redis", "Redis", &["redis-server", "redis", "valkey"], &["/etc/redis", "/etc/redis.conf", "/etc/valkey"]).restart(),
    p("memcached", "Memcached", &["memcached"], &["/etc/memcached.conf", "/etc/sysconfig/memcached"]).restart(),
    // Debian: package and unit php8.2-fpm, program php-fpm8.2; RHEL: php-fpm throughout
    p(
        "php-fpm",
        "PHP-FPM",
        &[
            "php-fpm", "php7.4-fpm", "php8.0-fpm", "php8.1-fpm", "php8.2-fpm", "php8.3-fpm", "php8.4-fpm", "php8.5-fpm", "php-fpm7.4", "php-fpm8.0", "php-fpm8.1", "php-fpm8.2", "php-fpm8.3", "php-fpm8.4", "php-fpm8.5",
        ],
        &["/etc/php-fpm.conf", "/etc/php-fpm.d", "/etc/php/7.4/fpm", "/etc/php/8.0/fpm", "/etc/php/8.1/fpm", "/etc/php/8.2/fpm", "/etc/php/8.3/fpm", "/etc/php/8.4/fpm", "/etc/php/8.5/fpm"],
    )
    .check(&["{exec}", "-t"])
    .doc("php-fpm(8): -t tests the configuration; {exec} is the service's own program (php-fpm8.2)"),
    p("exim", "Exim", &["exim4", "exim4-daemon-light", "exim4-daemon-heavy", "exim4-base", "exim"], &["/etc/exim4", "/etc/exim", "/etc/exim.conf"])
        .check(&["{exec}", "-bV"])
        .doc("exim(8): -bV reads the configuration, reports errors and prints the version; Debian builds it from update-exim4.conf.conf (update-exim4.conf)"),
    p("varnish", "Varnish Cache", &["varnish", "varnishd"], &["/etc/varnish", "/etc/default/varnish"])
        .check(&["varnishd", "-C", "-f", "/etc/varnish/default.vcl"])
        .doc("varnishd(1): -C compiles the VCL and prints the C code, failing on errors"),
    p("rabbitmq", "RabbitMQ", &["rabbitmq-server"], &["/etc/rabbitmq"]).restart().doc("rabbitmq.conf: read at start; rabbitmqctl(8)"),
    p("cups", "CUPS print server", &["cups", "cups-daemon", "cupsd"], &["/etc/cups"]).check(&["cupsd", "-t"]).doc("cupsd(8): -t tests the configuration files"),
    p("cron", "cron", &["cron", "cronie"], &["/etc/crontab", "/etc/cron.d"]).doc("cron rereads its files every minute"),
    p("nfs", "NFS server", &["nfs-kernel-server", "nfs-utils", "nfs-server"], &["/etc/exports", "/etc/exports.d", "/etc/nfs.conf"]),
    p("unattended-upgrades", "Unattended upgrades", &["unattended-upgrades"], &["/etc/apt/apt.conf.d/50unattended-upgrades", "/etc/apt/apt.conf.d/20auto-upgrades"])
        .dump(&[("apt-config dump", &["apt-config", "dump"])])
        .doc("apt-config(8)"),
    p("auditd", "Linux audit daemon", &["auditd", "audit"], &["/etc/audit"]).dump(&[("loaded rules", &["auditctl", "-l"])]).doc("auditctl(8): -l lists the loaded rules"),
];

/// The profile with this id. Apps store the id rather than the profile (see `App::profile`).
pub fn profile(id: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.id == id)
}

/// The first profile that knows any of these names (package, unit stems, program names).
/// Empty names never match: an app no package owns passes an empty package name.
fn profile_for(names: &[&str]) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| names.iter().any(|n| !n.is_empty() && p.names.contains(n)))
}

// ------------------------------------------------------------------------------- types

/// One systemd service of an app, with the properties discovery reads. Every string comes
/// from systemctl and is sanitized (control and bidi characters replaced) before it is kept.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Unit {
    /// The unit's full name (nginx.service, getty@tty1.service).
    pub name: String,
    /// The ACTIVE column of `systemctl list-units`: active, reloading, inactive, failed,
    /// activating or deactivating.
    pub active: String,
    /// The SUB column: the state particular to services (running, exited, dead, ...).
    pub sub: String,
    /// The enablement state from `systemctl list-unit-files` (enabled, disabled, static,
    /// indirect, ...); an instance has its template's state; empty when neither is listed.
    pub enabled: String,
    /// The unit's Description=.
    pub description: String,
    /// The program ExecStart runs, and its full command line.
    pub exec: String,
    /// The command line of the first ExecStart=, as systemctl prints it (words joined by spaces).
    pub argv: String,
    /// FragmentPath: the unit file systemd loaded. Under /usr or /lib it came with a package;
    /// under /etc an administrator wrote it.
    pub fragment: String,
    /// ControlGroup: the unit's cgroup path, which finds its processes (see `ports`).
    pub cgroup: String,
    /// MainPID: the service's main process, 0 when it has none.
    pub main_pid: u32,
    /// CanReload: systemd can reload this unit (`systemctl reload` works); otherwise a change needs
    /// a restart.
    pub can_reload: bool,
    /// The files EnvironmentFile= names (/etc/default/ssh and the like), listed as configuration.
    pub env_files: Vec<String>,
    /// DropInPaths: the unit's drop-in files (`systemctl edit` writes override.conf there).
    pub dropins: Vec<String>,
    /// Started by an active socket unit on the first connection (ssh on recent Ubuntu).
    pub socket: bool,
    /// The package that ships it or owns its program; empty when no package does.
    pub package: String,
}

/// The first version (8.3) in a name.
fn version_at(s: &str) -> Option<&str> {
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    s.match_indices('.').find_map(|(i, _)| {
        let (before, after) = (s[..i].bytes().rev().take_while(u8::is_ascii_digit).count(), digits(&s[i + 1..]));
        (before > 0 && after > 0).then(|| &s[i - before..i + 1 + after])
    })
}

impl Unit {
    /// The systemctl verb that makes it read a new configuration: reload where `reload` allows
    /// it and the unit can, else restart. sshd behind a listening socket is always restarted: on
    /// SIGHUP it re-executes, tries to bind the port the socket holds and exits (Debian 12's
    /// openssh-server 9.2p1 with its ssh.socket); restarted, it takes the socket's descriptor
    /// again, and open sessions stay (its unit has KillMode=process).
    pub fn apply_verb(&self, reload: bool) -> &'static str {
        if self.socket && matches!(self.name.as_str(), "ssh.service" | "sshd.service") {
            "restart"
        } else if reload && self.can_reload {
            "reload"
        } else {
            "restart"
        }
    }

    /// Its name without .service and the instance (postgresql for postgresql@16-main.service).
    fn stem(&self) -> &str {
        self.name.trim_end_matches(".service").split('@').next().unwrap_or("")
    }

    /// The version its name or its program's carries (php8.3-fpm.service, php-fpm8.3).
    fn version(&self) -> Option<&str> {
        version_at(self.name.trim_end_matches(".service")).or_else(|| version_at(self.exec.rsplit('/').next().unwrap_or("")).filter(|_| !wrapper(&self.exec)))
    }

    /// Up: active, or in the middle of a reload (still serving).
    pub fn running(&self) -> bool {
        self.active == "active" || self.active == "reloading"
    }
}

/// How a file came to be listed as one of the app's configuration files. Serialized as the
/// lowercase variant name (`package`, `added`, `named`, `dropin`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// Shipped by the package.
    Package,
    /// In the app's directory but not shipped by a package: generated when the package was
    /// installed (sshd_config, sites-enabled links) or added by an administrator.
    Added,
    /// Named by the unit (EnvironmentFile=, its command line).
    Named,
    /// A systemd drop-in for one of the app's units.
    Dropin,
}

impl Origin {
    /// The short label shown in the file list.
    pub fn label(self) -> &'static str {
        match self {
            Origin::Package => "package",
            Origin::Added => "local",
            Origin::Named => "named by unit",
            Origin::Dropin => "unit drop-in",
        }
    }
}

/// One configuration file of an app.
#[derive(Clone, Debug, Serialize)]
pub struct Conf {
    /// The absolute path.
    pub path: String,
    /// How it was found (see `Origin`).
    pub origin: Origin,
    /// Compared with what the package shipped: Some(true) changed, Some(false) as shipped, None
    /// unknown (no package data, or not a package file).
    pub changed: Option<bool>,
    /// Listed (by a package or a unit) but not on disk. A dangling link has a target to show, so it
    /// isn't missing.
    pub missing: bool,
    /// Size in bytes (of the target, for a link); 0 when it can't be read.
    pub size: u64,
    /// A symbolic link and where it points (sites-enabled entries).
    pub link: Option<String>,
}

/// One app: the services of one package (or of one unit no package owns), with their
/// configuration files and the directories new files may go in.
#[derive(Clone, Debug, Serialize)]
pub struct App {
    /// The profile's id when one matches, else the package name, else the unit name without
    /// .service.
    pub id: String,
    /// The profile's title when one matches, else the same as `id`.
    pub title: String,
    /// The package that ships the unit file or owns the program; empty when no package does.
    pub package: String,
    /// The package's version as its package manager prints it (see `version`); empty without one.
    pub version: String,
    /// Its services that run or are enabled.
    pub units: Vec<Unit>,
    /// The id of the matching profile, if any; `App::profile` looks the profile itself up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<&'static str>,
    /// Its configuration files, sorted by path.
    pub confs: Vec<Conf>,
    /// The app's own configuration directories (where new files may go).
    pub dirs: Vec<String>,
}

impl App {
    /// The matching profile, if any.
    pub fn profile(&self) -> Option<&'static Profile> {
        self.profile.and_then(profile)
    }

    /// The commands that check its configuration: one, or one for each version of the program that
    /// runs here (PHP's versions are installed side by side, each with its own files). Empty when there
    /// is no check, or no program was found.
    pub fn checks(&self) -> Vec<Vec<String>> {
        self.checks_of(&self.units.iter().collect::<Vec<_>>(), None)
    }

    /// The checks of these services. `{exec}` (a program whose name carries the version, like
    /// php-fpm8.2, or differs by distribution, like exim4 and exim) is the service's program: its
    /// ExecStart, else what its main process runs, else the first of the profile's names on the PATH
    /// (of `version`, for a file of a version that has no service here).
    fn checks_of(&self, units: &[&Unit], version: Option<&str>) -> Vec<Vec<String>> {
        let Some(p) = self.profile().filter(|p| !p.validate.is_empty()) else { return Vec::new() };
        let exec = |units: &[&Unit], version: Option<&str>| -> Option<String> {
            // never an init script: a SysV wrapper (/etc/init.d/exim4 start) given -bV would run
            // its own command
            let prog = |e: &str| !e.is_empty() && !e.starts_with("/etc/");
            units.iter().map(|u| u.exec.clone()).find(|e| prog(e))
                .or_else(|| units.iter().filter(|u| u.main_pid > 0).filter_map(|u| std::fs::read_link(format!("/proc/{}/exe", u.main_pid)).ok()).map(|e| e.to_string_lossy().trim_end_matches(" (deleted)").to_string()).find(|e| prog(e)))
                .or_else(|| p.names.iter().find(|n| version.is_none_or(|v| n.contains(v)) && crate::util::which(n)).map(|n| n.to_string()))
        };
        // the services of each version, in their order; those without one count as one
        let mut versions: Vec<Option<&str>> = Vec::new();
        for v in units.iter().map(|u| u.version()) {
            if !versions.contains(&v) {
                versions.push(v);
            }
        }
        if versions.is_empty() {
            versions.push(version);
        }
        let mut out: Vec<Vec<String>> = Vec::new();
        for v in versions {
            let of: Vec<&Unit> = units.iter().filter(|u| u.version() == v).copied().collect();
            if let Some(argv) = p.validate.iter().map(|a| if *a == "{exec}" { exec(&of, v) } else { Some(a.to_string()) }).collect::<Option<Vec<String>>>()
                && !out.contains(&argv)
            {
                out.push(argv);
            }
        }
        out
    }

    /// The version `path` is for, by a directory named after one (/etc/php/8.3/fpm/...).
    fn version_in(path: &str) -> Option<&str> {
        path.split('/').find(|c| version_at(c) == Some(c))
    }

    /// The services that read `path`: all of them, but for a file of one version, that version's (none,
    /// when it doesn't run here), and in an app made of several packages (Redis and Valkey), those of the
    /// one whose directory it is in.
    fn readers(&self, path: &str) -> Vec<&Unit> {
        let all: Vec<&Unit> = self.units.iter().collect();
        if let Some(v) = App::version_in(path).filter(|_| all.iter().any(|u| u.version().is_some())) {
            return all.into_iter().filter(|u| u.version().is_none_or(|x| x == v)).collect();
        }
        let named = |u: &Unit| path.split('/').map(|c| c.trim_end_matches(".conf")).any(|c| !c.is_empty() && (c == u.package || c == u.stem()));
        let own: BTreeSet<&str> = all.iter().filter(|u| named(u)).map(|u| u.package.as_str()).collect();
        if own.is_empty() { all } else { all.into_iter().filter(|u| own.contains(u.package.as_str())).collect() }
    }

    /// At least one of its services is up.
    pub fn running(&self) -> bool {
        self.units.iter().any(Unit::running)
    }

    /// Where a new file named `input` goes: a bare name lands in `dir`; a path, absolute or
    /// relative to the app's first directory, must end up in one of the app's directories.
    pub fn new_file_path(&self, input: &str, dir: &str) -> Result<String, String> {
        let input = input.trim();
        // no control characters, no `..` and no hidden part (a leading dot): the name can't climb
        // out of the app's directories or make a dotfile
        if input.is_empty() || input.chars().any(char::is_control) || input.split('/').any(|p| p == ".." || p.starts_with('.') && !p.is_empty() && p != ".") {
            return Err("a file name (or a path in the app's directories) without .. or hidden parts".into());
        }
        let path = if input.starts_with('/') {
            input.to_string()
        } else if input.contains('/') {
            format!("{}/{input}", self.dirs.first().ok_or("this app has no configuration directory")?)
        } else {
            format!("{dir}/{input}")
        };
        // the file must go straight into a directory the walk found, not into one that doesn't exist
        let parent = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        if !self.dirs.iter().any(|d| d == parent) {
            return Err(format!("{parent} isn't one of {}'s configuration directories ({})", self.title, self.dirs.join(", ")));
        }
        Ok(path)
    }

    /// "running", "on demand" (socket-activated and idle) or "stopped".
    pub fn state(&self) -> &'static str {
        if self.running() {
            "running"
        } else if self.units.iter().any(|u| u.socket) {
            "on demand"
        } else {
            "stopped"
        }
    }

    /// Commands run after a change to its configuration: reload (or restart) each running
    /// unit, then make sure it is still running. A failure undoes the change.
    ///
    /// Beside a daemon, a one-shot unit that already ran (active, exited) is a helper, not what
    /// reads the configuration: Fedora 44's openssh-server ships ssh-host-keys-migration.service
    /// next to sshd.service, and restarting it skips on its condition and leaves it inactive,
    /// which read as a failure and undid every sshd_config edit. It is restarted only where the
    /// app has nothing else running (nftables.service, which applies its rules and exits).
    pub fn after_change(&self) -> Vec<Vec<String>> {
        self.after_change_of(&self.units.iter().collect::<Vec<_>>())
    }

    /// [`App::after_change`] for the services that read what changed.
    fn after_change_of(&self, units: &[&Unit]) -> Vec<Vec<String>> {
        // without a profile the unit's CanReload decides; a profile can say a reload isn't enough
        let reload = self.profile().is_none_or(|p| p.reload);
        let mut v = Vec::new();
        let daemons = units.iter().any(|u| u.running() && u.sub != "exited");
        for u in units.iter().filter(|u| u.running() && (!daemons || u.sub != "exited")) {
            v.push(vec!["systemctl".to_string(), u.apply_verb(reload).to_string(), u.name.clone()]);
            // is-active --quiet answers with its exit status alone. It asks right after the reload: a
            // Type=simple daemon counts as started once forked (systemd.service(5)), so one that dies on
            // the new configuration a moment later can still pass
            v.push(vec!["systemctl".to_string(), "is-active".to_string(), "--quiet".to_string(), u.name.clone()]);
        }
        v
    }
}

// ------------------------------------------------------------------------------- filters

/// Base-system units, matched by prefix: other sections cover them, and most have no
/// configuration of their own worth editing.
const PLUMBING: &[&str] = &[
    // A trailing - or @ makes an entry stand for a family (systemd-*, getty@tty1). The ssh and
    // sshd entries further down are key generation and per-connection instances (an Accept=yes
    // socket starts sshd@.service once per connection), not the daemon.
    "systemd-", "dbus", "getty@", "serial-getty@", "autovt@", "user@", "user-runtime-dir@", "polkit", "udisks", "upower", "accounts-daemon",
    "ModemManager", "NetworkManager", "networkd-dispatcher", "wpa_supplicant", "rtkit-daemon", "snapd", "packagekit", "multipathd", "lvm2", "mdmonitor",
    "mdcheck", "blk-availability", "plymouth", "apparmor", "ufw", "firewalld", "nftables", "iptables", "ip6tables", "netfilter-persistent", "kmod",
    "irqbalance", "thermald", "power-profiles-daemon", "switcheroo-control", "gdm", "sddm", "lightdm", "display-manager", "bluetooth", "colord",
    "kerneloops", "whoopsie", "apport", "motd-news", "e2scrub", "fstrim", "logrotate", "man-db", "dpkg-db-backup", "apt-daily", "cloud-", "open-vm-tools",
    "vmtoolsd", "qemu-guest-agent", "hv-", "google-", "walinuxagent", "lxcfs", "lxd-agent", "console-setup", "keyboard-setup", "setvtrgb", "finalrd", "grub",
    "ondemand", "pollinate", "secureboot-db", "ua-", "ubuntu-advantage", "esm-cache", "emergency", "rescue", "initrd-", "dracut", "selinux-", "auditd-",
    "rc-local", "sysstat-", "modprobe@", "ldconfig", "import-state", "rpc-", "rpcbind", "nfs-blkmap", "nfs-idmapd", "nfs-mountd", "nfsdcld", "gssproxy",
    "chronyd-restricted", "sshd-keygen", "ssh-keygen", "sshd@", "ssh@", "iscsid", "open-iscsi", "zfs-", "pve", "proxmox", "spiceproxy", "lxc", "libvirt", "virt",
    "tuned", "rngd", "smartd", "mcelog", "atd", "anacron", "unbound-anchor", "unbound-resolvconf", "console-getty", "container-getty",
];

/// A base-system unit: its name starts with one of the PLUMBING prefixes.
fn plumbing(unit: &str) -> bool {
    PLUMBING.iter().any(|p| unit.starts_with(p))
}

/// Base-system packages: whatever unit they ship (console-getty in a container, say) isn't an app.
fn plumbing_package(pkg: &str) -> bool {
    ["systemd", "udev", "dbus", "dbus-broker", "util-linux", "base-files", "init-system-helpers", "initscripts", "kmod", "procps", "polkitd", "policykit-1", "glibc", "libc-bin", "filesystem", "setup", "coreutils", "shadow", "passwd", "login"]
        .contains(&pkg)
        || pkg.starts_with("systemd-")
}

/// Shared /etc directories: only the package's own files in them belong to the app.
const SHARED_DIRS: &[&str] = &[
    "/etc", "/etc/default", "/etc/pam.d", "/etc/logrotate.d", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.hourly",
    "/etc/sudoers.d", "/etc/apparmor.d", "/etc/apparmor.d/local", "/etc/ufw/applications.d", "/etc/init.d", "/etc/init", "/etc/systemd/system", "/etc/sysctl.d",
    "/etc/modprobe.d", "/etc/profile.d", "/etc/security", "/etc/rsyslog.d", "/etc/logcheck/ignore.d.server", "/etc/logcheck/ignore.d.workstation",
    "/etc/logcheck/violations.ignore.d", "/etc/bash_completion.d", "/etc/X11", "/etc/xdg", "/etc/dbus-1/system.d", "/etc/insserv.conf.d", "/etc/sysconfig",
    "/etc/tmpfiles.d", "/etc/sysusers.d", "/etc/fonts", "/etc/ld.so.conf.d", "/etc/apt/apt.conf.d", "/etc/ssl", "/etc/ssl/certs", "/etc/ppp", "/etc/network",
    "/etc/firewalld/services", "/etc/selinux", "/etc/xinetd.d", "/etc/runit", "/etc/sv",
];

/// Leftovers that aren't configuration: package manager backups and editor droppings.
fn leftover(name: &str) -> bool {
    [".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-bak", ".ucf-old", ".ucf-dist", ".ucf-new", ".rpmnew", ".rpmsave", ".rpmorig", ".pacnew", ".pacsave", "~", ".swp"]
        .iter()
        .any(|s| name.ends_with(s))
}

/// Configuration roots that are the app's own: a profile's roots, or else /etc/X where X is the
/// package, the unit or the program name. A profile is exact on purpose: /etc/ssh also holds
/// the client configuration and the host's private keys, which aren't sshd configuration.
fn own_dirs(ctx: &Ctx, names: &[&str], profile: Option<&Profile>) -> Vec<String> {
    if let Some(p) = profile {
        return p.roots.iter().map(|r| r.to_string()).collect();
    }
    let mut v: Vec<String> = names
        .iter()
        // one- and two-letter names are too short to tell that /etc/NAME is this app's
        .filter(|n| n.len() > 2)
        .map(|n| format!("/etc/{n}"))
        // only directories that exist and aren't shared ones (a unit called default or network
        // mustn't claim /etc/default or /etc/network)
        .filter(|d| ctx.root.stat(d).is_some_and(|m| m.is_dir) && !SHARED_DIRS.contains(&d.as_str()))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Private keys and other secrets that sit among configuration files: listed, never shown.
pub fn secret(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    // ssh host keys (ssh_host_*_key), TLS keys, PKCS#12 bundles, Kerberos keytabs, anything under
    // a private/ directory (/etc/ssl/private), and names that mention a secret or a password
    name.ends_with("_key") || name.ends_with(".key") || name.ends_with(".p12") || name.ends_with(".pfx") || name.ends_with(".keytab") || path.contains("/private/") || name.contains("secret") || name.contains("password")
}

// ------------------------------------------------------------------------------- systemd

/// Running or enabled services: (name, active, sub, enabled, description).
fn service_list(ctx: &Ctx) -> Vec<Unit> {
    // the enablement state of each unit file: the first two words of `UNIT-FILE STATE PRESET`
    let files: BTreeMap<String, String> = ctx
        .cmd(&["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"])
        .out
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            Some((f.next()?.to_string(), f.next()?.to_string()))
        })
        .collect();
    // socket-activated services (ssh on Ubuntu 22.10 and later) are disabled and idle until a
    // connection comes in: their socket being active or enabled is what counts
    let mut sockets: BTreeSet<String> = BTreeSet::new();
    for l in ctx.cmd(&["systemctl", "list-units", "--type=socket", "--all", "--no-legend", "--plain", "--no-pager"]).out.lines() {
        // --plain leaves out the ● bullet (systemctl(1)); strip it anyway, and `*`, the bullet systemd
        // draws when the locale isn't UTF-8. Columns: UNIT LOAD ACTIVE SUB DESCRIPTION.
        let f: Vec<&str> = l.trim_start_matches(['●', '*', ' ']).split_whitespace().collect();
        if f.len() >= 3 && f[1] == "loaded" && f[2] == "active" {
            sockets.insert(f[0].trim_end_matches(".socket").to_string());
        }
    }
    let mut v = Vec::new();
    for l in ctx.cmd(&["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager"]).out.lines() {
        // the same columns as the socket list above, with the same bullet stripped
        let l = l.trim_start_matches(['●', '*', ' ']);
        let f: Vec<&str> = l.split_whitespace().collect();
        // skip units that didn't load (not-found, bad-setting, error, masked)
        if f.len() < 4 || f[1] != "loaded" {
            continue;
        }
        let name = f[0].to_string();
        // an instance (getty@tty1.service) has no unit file of its own: its template's
        // (getty@.service) state applies
        let template = name.split_once('@').map(|(p, _)| format!("{p}@.service"));
        let enabled = files.get(&name).or_else(|| template.as_ref().and_then(|t| files.get(t))).cloned().unwrap_or_default();
        let active = f[2].to_string();
        // ssh.socket starts ssh.service: a socket and its service share the name
        let socket = sockets.contains(name.trim_end_matches(".service"));
        // keep what is up or reloading, enabled (`enabled` or `enabled-runtime`) or waiting on its
        // socket; drop base-system units
        if !(active == "active" || active == "reloading" || enabled.starts_with("enabled") || socket) || plumbing(&name) {
            continue;
        }
        // `show` fills in the remaining fields
        v.push(Unit { name: sanitize(&name), active: sanitize(&active), sub: sanitize(f[3]), enabled: sanitize(&enabled), description: sanitize(&f[4..].join(" ")), socket, ..Default::default() });
    }
    v
}

/// The program and command line in a `systemctl show` ExecStart= value:
/// `{ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; master_process on; ; ignore_errors=no ; ... }`.
pub fn parse_exec(v: &str) -> (String, String) {
    // path= runs to the next ` ;`
    let path = v.split("path=").nth(1).and_then(|r| r.split(" ;").next()).unwrap_or("").trim().to_string();
    // argv[] can itself contain ` ; ` (nginx's `-g daemon on; master_process on;`), so it runs to
    // ` ; ignore_errors=`, the field systemctl prints after it
    let argv = v.split("argv[]=").nth(1).map(|r| r.split(" ; ignore_errors=").next().unwrap_or(r)).unwrap_or("").trim().to_string();
    (path, argv)
}

/// Fill in properties from one `systemctl show` call for all of them.
fn show(ctx: &Ctx, units: &mut [Unit]) {
    // one systemctl call per 60 units keeps each command line short
    for chunk in units.chunks_mut(60) {
        // `--` ends the options, so no unit name can be taken for one
        let mut argv = vec!["systemctl", "show", "-p", "Id,ExecStart,FragmentPath,ControlGroup,MainPID,CanReload,EnvironmentFiles,DropInPaths", "--"];
        let names: Vec<String> = chunk.iter().map(|u| u.name.clone()).collect();
        argv.extend(names.iter().map(String::as_str));
        let out = ctx.cmd(&argv).out;
        let mut props: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        let mut cur: Vec<(String, String)> = Vec::new();
        // One block of KEY=VALUE lines per unit, blocks separated by a blank line; the empty line
        // chained on closes the last block. Blocks are filed under their Id=, so the order of the
        // output doesn't matter.
        for l in out.lines().chain(std::iter::once("")) {
            if l.is_empty() {
                if let Some((_, id)) = cur.iter().find(|(k, _)| k == "Id") {
                    props.insert(id.clone(), std::mem::take(&mut cur));
                }
                cur.clear();
            } else if let Some((k, v)) = l.split_once('=') {
                cur.push((k.to_string(), v.to_string()));
            }
        }
        for u in chunk.iter_mut() {
            let Some(p) = props.get(&u.name) else { continue };
            for (k, v) in p {
                match k.as_str() {
                    // a unit with several ExecStart= commands (Type=oneshot) prints one line for
                    // each: the first one names the program
                    "ExecStart" if u.exec.is_empty() => {
                        let (path, argv) = parse_exec(v);
                        u.exec = sanitize(&path);
                        u.argv = sanitize(&argv);
                    }
                    "FragmentPath" => u.fragment = sanitize(v),
                    "ControlGroup" => u.cgroup = sanitize(v),
                    "MainPID" => u.main_pid = v.parse().unwrap_or(0),
                    "CanReload" => u.can_reload = v == "yes",
                    // one line per file, `PATH (ignore_errors=yes|no)`: the path is the first word
                    "EnvironmentFiles" => u.env_files.extend(v.split_whitespace().next().map(sanitize)),
                    // one line, the paths separated by spaces
                    "DropInPaths" => u.dropins = v.split_whitespace().map(sanitize).collect(),
                    _ => {}
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------- packages

/// Shells, interpreters and launch wrappers: the program a unit runs through them is the app,
/// not them.
fn wrapper(exec: &str) -> bool {
    let name = exec.rsplit('/').next().unwrap_or(exec);
    ["sh", "bash", "dash", "zsh", "ksh", "env", "nohup", "su", "sudo", "runuser", "setpriv", "start-stop-daemon", "daemon", "chpst", "true", "sleep"].contains(&name)
        // interpreters also with a version suffix (python3, python3.12, perl5.36), but not other
        // names that only start the same way (pythonista)
        || ["python", "perl", "ruby", "node", "java", "php", "lua", "tclsh"].iter().any(|i| name.starts_with(i) && name[i.len()..].chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// The /usr-merged twin of a path: /sbin/x and /usr/sbin/x are the same file on most systems,
/// but the package database knows only one of them.
fn twin(p: &str) -> Option<String> {
    match p.strip_prefix("/usr") {
        Some(rest) if ["/bin/", "/sbin/", "/lib/", "/lib64/"].iter().any(|d| rest.starts_with(d)) => Some(rest.to_string()),
        _ if ["/bin/", "/sbin/", "/lib/", "/lib64/"].iter().any(|d| p.starts_with(d)) => Some(format!("/usr{p}")),
        _ => None,
    }
}

/// The path with the links in its directory followed, as the package database has it: Fedora 42 made
/// /usr/sbin a link to bin, and rpm then says /usr/bin/nginx for /usr/sbin/nginx. (The file itself may
/// be a link a package owns.)
fn real_path(ctx: &Ctx, p: &str) -> Option<String> {
    let (dir, name) = p.rsplit_once('/')?;
    let root = std::fs::canonicalize(&ctx.root.0).ok()?;
    let real = std::fs::canonicalize(ctx.root.p(if dir.is_empty() { "/" } else { dir })).ok()?;
    let dir = real.strip_prefix(&root).ok()?.to_str()?;
    Some(if dir.is_empty() { format!("/{name}") } else { format!("/{dir}/{name}") })
}

/// Which package owns each program.
pub fn owners(ctx: &Ctx, paths: &[String]) -> BTreeMap<String, String> {
    let mut asked: Vec<String> = Vec::new();
    // ask under both spellings: the database knows the file by the one its package used
    for p in paths {
        asked.push(p.clone());
        asked.extend(twin(p));
        asked.extend(real_path(ctx, p));
    }
    asked.sort();
    asked.dedup();
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    if asked.is_empty() {
        return found;
    }
    let refs: Vec<&str> = asked.iter().map(String::as_str).collect();
    match ctx.family {
        Family::Debian => {
            let mut argv = vec!["dpkg-query", "-S"];
            argv.extend(&refs);
            // `pkg[:arch][, pkg...]: PATH` per path (dpkg-query(1)). A diverted path's `diversion by PKG
            // from:/to:` lines come before its owner line and are skipped (the strings are localized,
            // which is why run() sets LC_ALL=C.UTF-8). dpkg-query exits 1 when a path has no owner:
            // expected here, the rest of the output is complete.
            for l in ctx.cmd(&argv).out.lines().filter(|l| !l.starts_with("diversion")) {
                if let Some((pkgs, path)) = l.split_once(": ") {
                    // the first owner, without the :arch dpkg adds for Multi-Arch: same packages
                    // (libc6:amd64)
                    let pkg = pkgs.split(',').next().unwrap_or("").trim().split(':').next().unwrap_or("").to_string();
                    found.insert(path.trim().to_string(), pkg);
                }
            }
        }
        Family::Rhel => {
            // every file of each owning package with the package's name, of which the asked ones are
            // kept: one NAME per path can't be paired with the paths, since a file two packages own
            // prints two and a missing one none
            for (pkg, f) in rpm_files_of(ctx, &refs) {
                if asked.binary_search(&f).is_ok() {
                    found.entry(f).or_insert(pkg);
                }
            }
        }
        Family::Arch => {
            let mut argv = vec!["pacman", "-Qo"];
            argv.extend(&refs);
            // `PATH is owned by PKG VERSION`; unowned and missing paths report on stderr
            for l in ctx.cmd(&argv).out.lines() {
                if let Some((path, rest)) = l.split_once(" is owned by ") {
                    found.insert(path.trim().to_string(), rest.split_whitespace().next().unwrap_or("").to_string());
                }
            }
        }
        Family::Other => {}
    }
    // each path's owner, found under its own spelling, its twin's or its real one
    paths.iter().filter_map(|p| found.get(p).or_else(|| twin(p).and_then(|t| found.get(&t))).or_else(|| real_path(ctx, p).and_then(|t| found.get(&t))).map(|o| (p.clone(), o.clone()))).collect()
}

/// (package, file) for every file of the packages that own these paths. `[...]` repeats for each
/// file, and `=` gives the tags that have one value in every line (rpm(8), QUERY FORMATS).
fn rpm_files_of(ctx: &Ctx, paths: &[&str]) -> Vec<(String, String)> {
    let mut argv = vec!["rpm", "-qf", "--qf", "[%{=NAME}\\t%{FILENAMES}\\n]"];
    argv.extend(paths);
    // `file X is not owned by any package` has no tab
    ctx.cmd(&argv).out.lines().filter_map(|l| l.split_once('\t')).map(|(p, f)| (p.to_string(), f.to_string())).collect()
}

/// The packages with the app's programs, where they are named for the app: on RHEL 9 and Fedora
/// nginx's configuration comes from nginx-core, which has /usr/sbin/nginx, while the unit is the
/// nginx metapackage's and /etc/nginx is nginx-filesystem's. A program from a package named for
/// something else (`ExecStart=/bin/sh ...` is bash's) adds nothing. `owner`: what [`owners`] said.
fn program_packages(owner: &BTreeMap<String, String>, units: &[Unit], names: &[&str]) -> BTreeSet<String> {
    units.iter().filter_map(|u| owner.get(&u.exec)).filter(|p| names.iter().any(|n| !n.is_empty() && p.starts_with(n))).cloned().collect()
}

/// The packages that own each of these directories, asked for all of them at once: nginx's files
/// come from nginx-common, not from the nginx package that has the program.
fn dir_owners(ctx: &Ctx, dirs: &BTreeSet<String>) -> BTreeMap<String, BTreeSet<String>> {
    let dirs: Vec<&str> = dirs.iter().map(String::as_str).filter(|d| ctx.root.stat(d).is_some_and(|m| m.is_dir)).collect();
    let mut v: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if dirs.is_empty() {
        return v;
    }
    let mut add = |dir: &str, pkg: &str| {
        // not packages that own /etc subdirectories for everyone (filesystem layouts)
        if !pkg.is_empty() && !["base-files", "filesystem", "setup", "systemd", "systemd-udev"].contains(&pkg) {
            v.entry(dir.to_string()).or_default().insert(pkg.to_string());
        }
    };
    match ctx.family {
        Family::Debian => {
            let mut argv = vec!["dpkg-query", "-S"];
            argv.extend(&dirs);
            // a directory often has several owners, and all of them count
            for l in ctx.cmd(&argv).out.lines().filter(|l| !l.starts_with("diversion")) {
                if let Some((pkgs, dir)) = l.split_once(": ") {
                    for p in pkgs.split(',') {
                        add(dir.trim(), p.trim().split(':').next().unwrap_or(""));
                    }
                }
            }
        }
        Family::Rhel => {
            for (pkg, f) in rpm_files_of(ctx, &dirs) {
                if dirs.contains(&f.as_str()) {
                    add(&f, &pkg);
                }
            }
        }
        Family::Arch => {
            let mut argv = vec!["pacman", "-Qo"];
            argv.extend(&dirs);
            // `/etc/nginx/ is owned by nginx 1.28.0-1`
            for l in ctx.cmd(&argv).out.lines() {
                if let Some((dir, rest)) = l.split_once(" is owned by ") {
                    add(dir.trim().trim_end_matches('/'), rest.split_whitespace().next().unwrap_or(""));
                }
            }
        }
        Family::Other => {}
    }
    v
}

/// What the package database knows of a package.
#[derive(Default, Debug, PartialEq)]
pub struct PackageData {
    /// The installed version as its package manager prints it: dpkg's includes the epoch
    /// (1:9.6p1-3ubuntu13), rpm's is VERSION-RELEASE without it.
    pub version: String,
    /// Its configuration files: path -> changed from what it shipped (None: can't tell).
    pub confs: BTreeMap<String, Option<bool>>,
}

/// The version and configuration files of packages, in one query for all of them (a few on the
/// RHEL family and Debian): asking for each on its own took 3 seconds on a machine with 20 apps.
pub fn package_data(ctx: &Ctx, pkgs: &BTreeSet<String>) -> BTreeMap<String, PackageData> {
    let mut v: BTreeMap<String, PackageData> = BTreeMap::new();
    if pkgs.is_empty() {
        return v;
    }
    let ask = |argv: &[&str]| {
        let mut argv = argv.to_vec();
        argv.extend(pkgs.iter().map(String::as_str));
        ctx.cmd(&argv).out
    };
    let mut cur = String::new();
    match ctx.family {
        Family::Debian => {
            // `P nginx-common\t1.24.0-2ubuntu7`, then its conffiles, a line each:
            // " /etc/nginx/nginx.conf 7bf8fa5df7d3a3d8ce1c9d9fb85f4bb5" (and maybe " obsolete")
            let out = ask(&["dpkg-query", "-W", "-f=P ${Package}\\t${Version}\\n${Conffiles}\\n"]);
            let mut listed: Vec<(String, String, String)> = Vec::new();
            for l in out.lines() {
                if let Some((name, version)) = l.strip_prefix("P ").and_then(|l| l.split_once('\t')) {
                    // a package installed for two architectures is listed twice: the first counts
                    cur = name.to_string();
                    v.entry(cur.clone()).or_insert_with(|| PackageData { version: sanitize(version.trim()), ..Default::default() });
                    continue;
                }
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() >= 2 && f[0].starts_with('/') && !f[2..].contains(&"obsolete") {
                    listed.push((cur.clone(), f[0].to_string(), f[1].to_string()));
                }
            }
            // hash the files that are still there: md5sum prints `HASH  PATH` (two spaces) per file
            let present: Vec<&str> = listed.iter().map(|(_, p, _)| p.as_str()).filter(|p| ctx.exists(p)).collect();
            let mut sums: BTreeMap<String, String> = BTreeMap::new();
            // a command line holds 2 MB
            for some in present.chunks(2000) {
                let mut argv = vec!["md5sum", "--"];
                argv.extend(some);
                for l in ctx.cmd(&argv).out.lines() {
                    if let Some((sum, path)) = l.split_once("  ") {
                        sums.insert(path.to_string(), sum.to_string());
                    }
                }
            }
            // a file md5sum couldn't read, or one that's gone, has no hash: changed stays None (unknown)
            for (pkg, path, shipped) in listed {
                let changed = sums.get(&path).map(|s| *s != shipped);
                v.entry(pkg).or_default().confs.insert(path, changed);
            }
        }
        Family::Rhel => {
            // `nginx-core\t1.20.1-32.el9`, then a line for each file: a tab, its flags, a tab, its
            // path. `c` is a %config file, as rpm -qc lists them: %ghost ones too (firewalld.conf, `cg`).
            let out = ask(&["rpm", "-q", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n[\\t%{FILEFLAGS:fflags}\\t%{FILENAMES}\\n]"]);
            let mut of: BTreeMap<String, String> = BTreeMap::new();
            for l in out.lines() {
                match l.strip_prefix('\t').map(|f| f.split_once('\t')) {
                    Some(Some((flags, path))) if flags.contains('c') => {
                        // each counts as unchanged unless rpm -V says otherwise
                        v.entry(cur.clone()).or_default().confs.insert(path.to_string(), Some(false));
                        of.insert(path.to_string(), cur.clone());
                    }
                    Some(_) => {}
                    // `package X is not installed` has no tab
                    None => {
                        if let Some((name, version)) = l.split_once('\t') {
                            cur = name.to_string();
                            v.entry(cur.clone()).or_insert_with(|| PackageData { version: sanitize(version.trim()), ..Default::default() });
                        }
                    }
                }
            }
            // "S.5....T.  c /etc/nginx/nginx.conf": 5 is the content digest
            // (rpm(8), VERIFY). `missing` stands in for the nine characters when the file is gone; a `?`
            // (the test couldn't run, say on a file unreadable without root) counts as unchanged here.
            // It reads every file of all of them, which takes minutes on a slow disk.
            let o = ctx.cmd_metadata(&["rpm", "-V"].into_iter().chain(pkgs.iter().map(String::as_str)).collect::<Vec<_>>());
            if o.code == 124 {
                // out of time: only what it had come to is known
                v.values_mut().flat_map(|d| d.confs.values_mut()).for_each(|c| *c = None);
            }
            for l in o.out.lines() {
                let Some(path) = l.find(" /").map(|i| l[i + 1..].trim_end()) else { continue };
                let flags = l.split_whitespace().next().unwrap_or("");
                if let Some(e) = of.get(path).and_then(|p| v.get_mut(p)).and_then(|d| d.confs.get_mut(path)) {
                    *e = Some(flags.as_bytes().get(2) == Some(&b'5') || flags == "missing");
                }
            }
        }
        Family::Arch => {
            // "Name            : nginx", "Version         : 1.28.0-1", then
            // "Backup Files    : /etc/nginx/nginx.conf [modified]" with indented continuation lines
            let mut inside = false;
            for l in ask(&["pacman", "-Qii"]).lines() {
                if !l.starts_with([' ', '\t'])
                    && let Some((k, val)) = l.split_once(" : ").or_else(|| l.split_once(" :"))
                {
                    match k.trim() {
                        "Name" => {
                            cur = val.trim().to_string();
                            v.entry(cur.clone()).or_default();
                        }
                        "Version" => v.entry(cur.clone()).or_default().version = sanitize(val.trim()),
                        _ => {}
                    }
                    inside = k.trim() == "Backup Files";
                }
                if inside {
                    let t = l.split_once(" : ").map(|(_, r)| r).unwrap_or(l).trim();
                    if let Some((path, state)) = t.rsplit_once(' ')
                        && path.starts_with('/')
                    {
                        // pacman also prints [unreadable] (it couldn't hash the file), [missing] and
                        // [unknown]; anything but [modified] counts as unchanged here
                        v.entry(cur.clone()).or_default().confs.insert(path.to_string(), Some(state == "[modified]"));
                    }
                }
            }
        }
        Family::Other => {}
    }
    v
}

// ------------------------------------------------------------------------------- configuration files

/// Files under a configuration root, depth-first, skipping leftovers. Symbolic links are listed
/// (with their target) but not followed into directories.
fn walk(ctx: &Ctx, root: &str, out: &mut Vec<(String, Option<String>)>, dirs: &mut Vec<String>, depth: u32) {
    let meta = std::fs::symlink_metadata(ctx.root.p(root));
    let Ok(meta) = meta else { return };
    // a link is listed with its target and never followed: it could lead out of /etc or loop
    if meta.file_type().is_symlink() {
        out.push((root.to_string(), std::fs::read_link(ctx.root.p(root)).ok().map(|t| sanitize(&t.to_string_lossy()))));
        return;
    }
    if !meta.is_dir() {
        out.push((root.to_string(), None));
        return;
    }
    // bounds against very deep or very large trees
    if depth > 4 || out.len() > 2000 {
        return;
    }
    // each directory walked is one where new files may go (App::dirs)
    dirs.push(root.trim_end_matches('/').to_string());
    // leftovers (.dpkg-old, .rpmnew, editor backups) are left out
    for n in ctx.list(root).into_iter().filter(|n| !leftover(n)) {
        walk(ctx, &format!("{}/{n}", root.trim_end_matches('/')), out, dirs, depth + 1);
    }
}

/// Paths in a command line that are existing configuration files: an argument that is a path
/// under /etc, or one with a configuration-like extension.
fn named_files(ctx: &Ctx, argv: &str) -> Vec<String> {
    // split on = too, so `--config=/etc/myapp/config.yaml` gives up its path
    argv.split([' ', '='])
        // absolute paths that aren't programs or libraries
        .filter(|a| a.starts_with('/') && !a.starts_with("/usr/") && !a.starts_with("/bin/") && !a.starts_with("/sbin/"))
        .filter(|a| a.starts_with("/etc/") || [".conf", ".cfg", ".yaml", ".yml", ".toml", ".json", ".ini", ".cnf"].iter().any(|e| a.ends_with(e)))
        // that exist and aren't directories (stat follows links)
        .filter(|a| ctx.root.stat(a).is_some_and(|m| !m.is_dir))
        .map(str::to_string)
        .collect()
}

/// Every configuration file of an app, with how it was found: the packages' own files first,
/// then everything in the app's directories, then the files its units name and their drop-ins.
/// A file found more than one way keeps the first origin. The directories walked are added to
/// `all_dirs`.
fn confs(ctx: &Ctx, pkg_confs: &BTreeMap<String, Option<bool>>, dirs: &[String], units: &[Unit], all_dirs: &mut Vec<String>) -> Vec<Conf> {
    let mut found: BTreeMap<String, (Origin, Option<bool>, Option<String>)> = BTreeMap::new();
    for (path, changed) in pkg_confs {
        if path.starts_with("/etc/init.d/") || path.starts_with("/etc/init/") {
            continue; // SysV and upstart scripts: systemd runs the unit
        }
        found.insert(path.clone(), (Origin::Package, *changed, None));
    }
    for d in dirs {
        let mut files = Vec::new();
        walk(ctx, d, &mut files, all_dirs, 0);
        for (f, link) in files {
            // a package file met in the walk gains its link target; anything else there was added
            // locally
            found.entry(f).and_modify(|e| e.2 = link.clone()).or_insert((Origin::Added, None, link));
        }
    }
    // the files the units read (EnvironmentFile=, paths on the command line), and their drop-ins
    // in /etc (those under /usr or /run come with packages or exist only at run time)
    for u in units {
        for f in u.env_files.iter().cloned().chain(named_files(ctx, &u.argv)) {
            found.entry(f).or_insert((Origin::Named, None, None));
        }
        for f in u.dropins.iter().filter(|f| f.starts_with("/etc/")) {
            found.entry(f.clone()).or_insert((Origin::Dropin, None, None));
        }
    }
    found
        .into_iter()
        .map(|(path, (origin, changed, link))| {
            // missing: listed but not there; a dangling link still has a target to show
            let meta = ctx.root.stat(&path);
            Conf { missing: meta.is_none() && link.is_none(), size: meta.map_or(0, |m| m.len), path: sanitize(&path), origin, changed, link }
        })
        .collect()
}

// ------------------------------------------------------------------------------- discovery

/// Every app: running or enabled services grouped by the package that owns their program,
/// with their configuration. Services with no configuration to show are left out.
pub fn discover(ctx: &Ctx) -> Vec<App> {
    let mut units = service_list(ctx);
    // no systemd (a container without it), or nothing that runs or is enabled
    if units.is_empty() {
        return vec![];
    }
    // ExecStart, the unit file, the cgroup and the rest, in a few batched calls
    show(ctx, &mut units);
    // The package that ships the unit file is the app's; failing that (a unit an administrator
    // wrote), the package that owns its program, unless that program is a shell or another
    // interpreter or wrapper, which says nothing about the app.
    let vendor = |f: &str| f.starts_with("/usr/") || f.starts_with("/lib/");
    let mut asked: Vec<String> = units.iter().map(|u| u.fragment.clone()).filter(|f| vendor(f)).collect();
    asked.extend(units.iter().filter(|u| u.exec.starts_with('/')).map(|u| u.exec.clone()));
    let owner = owners(ctx, &asked);
    // group by package, or by unit name for programs no package owns
    let mut groups: BTreeMap<String, (String, Vec<Unit>)> = BTreeMap::new();
    for mut u in units {
        let pkg = owner.get(&u.fragment).filter(|_| vendor(&u.fragment)).or_else(|| owner.get(&u.exec).filter(|_| !wrapper(&u.exec))).cloned().unwrap_or_default();
        let stem = u.name.trim_end_matches(".service").split('@').next().unwrap_or("").to_string();
        u.package = pkg.clone();
        let key = if pkg.is_empty() { stem } else { pkg.clone() };
        groups.entry(key).or_insert_with(|| (pkg, Vec::new())).1.push(u);
    }
    // what each group goes by and its directories, so that the package manager is asked about all
    // of them at once
    struct Group {
        key: String,
        /// The packages its units are from (empty for a unit no package owns).
        pkgs: Vec<String>,
        units: Vec<Unit>,
        names: Vec<String>,
        prof: Option<&'static Profile>,
        dirs: Vec<String>,
    }
    let groups: Vec<Group> = groups
        .into_iter()
        .filter(|(_, (pkg, _))| !plumbing_package(pkg))
        .map(|(key, (pkg, units))| {
            // every name the app goes by, to match a profile and to find /etc/NAME directories
            let mut names: Vec<String> = vec![pkg.clone(), key.clone()];
            names.extend(units.iter().map(|u| u.name.trim_end_matches(".service").split('@').next().unwrap_or("").to_string()));
            names.extend(units.iter().map(|u| u.exec.rsplit('/').next().unwrap_or("").to_string()));
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let prof = profile_for(&refs);
            let dirs = own_dirs(ctx, &refs, prof);
            Group { key, pkgs: vec![pkg], units, names, prof, dirs }
        })
        .collect();
    // Two packages can go by one profile: a version each (php8.1-fpm and php8.3-fpm), or two programs that
    // are alike (Redis and Valkey). They are one app, with the services of both.
    let mut one: Vec<Group> = Vec::new();
    for g in groups {
        match g.prof.and_then(|p| one.iter_mut().find(|o| o.prof.is_some_and(|q| q.id == p.id))) {
            Some(o) => {
                o.units.extend(g.units);
                o.names.extend(g.names);
                o.pkgs.extend(g.pkgs);
            }
            None => one.push(g),
        }
    }
    let groups = one;
    let by_dir = dir_owners(ctx, &groups.iter().flat_map(|g| g.dirs.iter().cloned()).collect());
    // sibling packages that own its directories carry configuration too (nginx-common for nginx)
    let packages: Vec<BTreeSet<String>> = groups
        .iter()
        .map(|g| {
            let names: Vec<&str> = g.names.iter().map(String::as_str).collect();
            let mut pkgs = program_packages(&owner, &g.units, &names);
            pkgs.extend(g.dirs.iter().filter_map(|d| by_dir.get(d.trim_end_matches('/'))).flatten().cloned());
            pkgs.extend(g.pkgs.iter().filter(|p| !p.is_empty()).cloned());
            pkgs
        })
        .collect();
    let data = package_data(ctx, &packages.iter().flatten().cloned().collect());
    let mut apps = Vec::new();
    for (Group { key, pkgs: of, units, prof, dirs, .. }, pkgs) in groups.into_iter().zip(packages) {
        let mut pkg_confs = BTreeMap::new();
        for p in pkgs.iter().filter_map(|p| data.get(p)) {
            pkg_confs.extend(p.confs.clone());
        }
        let mut all_dirs = Vec::new();
        let confs = confs(ctx, &pkg_confs, &dirs, &units, &mut all_dirs);
        // a service is an app when it has configuration to show beyond its packaging defaults
        let useful = confs.iter().any(|c| !c.missing && !c.path.starts_with("/etc/default/") && !c.path.starts_with("/etc/logrotate.d/") && !c.path.starts_with("/etc/pam.d/"));
        if !useful && prof.is_none() {
            continue;
        }
        // a matched profile names the app; otherwise the package or the unit name does
        let id = prof.map(|p| p.id.to_string()).unwrap_or_else(|| key.clone());
        let title = prof.map(|p| p.title.to_string()).unwrap_or_else(|| key.clone());
        all_dirs.sort();
        all_dirs.dedup();
        // (each package once, and its version)
        let each = |f: &dyn Fn(&String) -> String| of.iter().map(f).filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", ");
        apps.push(App { id, title, version: each(&|p| data.get(p).map(|d| d.version.clone()).unwrap_or_default()), package: each(&String::clone), units, profile: prof.map(|p| p.id), confs, dirs: all_dirs });
    }
    // (a package named like another's profile: keep the first)
    let mut seen = BTreeSet::new();
    apps.retain(|a| seen.insert(a.id.clone()));
    // listed by title, ignoring case
    apps.sort_by_key(|a| a.title.to_lowercase());
    apps
}

/// The processes of an app: those whose /proc/PID/cgroup puts them in one of the app's units'
/// cgroups, or in one below it.
pub fn app_pids(app: &App) -> BTreeSet<i32> {
    let groups: Vec<&str> = app.units.iter().map(|u| u.cgroup.as_str()).filter(|c| !c.is_empty()).collect();
    let mut pids = BTreeSet::new();
    if !groups.is_empty() {
        // /proc/PID/cgroup lines are `ID:CONTROLLERS:PATH` (cgroups(7)); splitn keeps any colon in
        // the path itself. A process in the unit's cgroup, or in one below it, is the unit's.
        for pid in crate::sys::proc::pids() {
            let cg = crate::util::read(&format!("/proc/{pid}/cgroup"));
            let inside = cg.lines().filter_map(|l| l.splitn(3, ':').nth(2)).any(|path| groups.iter().any(|g| path == *g || path.starts_with(&format!("{g}/"))));
            if inside {
                pids.insert(pid);
            }
        }
    }
    pids
}

/// Listening sockets of an app's processes ("tcp 0.0.0.0:80"). A process belongs to the app
/// when /proc/PID/cgroup puts it in one of the app's units, which works on cgroup v2, on v1
/// (the name=systemd hierarchy) and inside containers whose /sys/fs/cgroup is a different view.
pub fn ports(app: &App) -> Vec<String> {
    let pids = app_pids(app);
    let mut inodes = BTreeSet::new();
    // each socket a process holds is an fd link to `socket:[INODE]` (proc_pid_fd(5)); another
    // user's fds need root to read, so an unprivileged run sees fewer ports
    for pid in pids {
        if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
            for e in rd.flatten() {
                if let Some(i) = std::fs::read_link(e.path()).ok().and_then(|t| t.to_string_lossy().strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok()) {
                    inodes.insert(i);
                }
            }
        }
    }
    // look the inodes up in /proc/net/{tcp,tcp6,udp,udp6}: TCP sockets in LISTEN, and every UDP
    // socket (UDP has no listening state, so a client socket shows too)
    let mut v: Vec<String> = crate::sys::proc::sockets()
        .into_iter()
        .filter(|s| inodes.contains(&s.inode) && (s.state == "LISTEN" || s.proto.starts_with("udp")))
        .map(|s| format!("{} {}", s.proto, s.local))
        .collect();
    // a socket-activated service listens through systemd until its first connection
    for u in app.units.iter().filter(|u| u.socket) {
        let sock = format!("{}.socket", u.name.trim_end_matches(".service"));
        for l in crate::util::run(&["systemctl", "show", "-p", "Listen", "--", &sock]).out.lines() {
            // one `Listen=ADDRESS (TYPE)` line per address the socket unit listens on
            if let Some(addr) = l.strip_prefix("Listen=") {
                v.push(format!("{} (systemd, {sock})", sanitize(addr)));
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

// ------------------------------------------------------------------------------- changes

/// Single-quote a word for /bin/sh: each ' becomes '\'' (close the quote, an escaped quote,
/// reopen). The same as `sys::keep::sq`.
fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A string made safe for a unit name: ASCII letters and digits stay, anything else becomes
/// `-`, at most 40 characters.
fn slug(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect::<String>().trim_matches('-').chars().take(40).collect()
}

/// sshd's privilege separation directory.
const SSHD_DIR: &str = "/run/sshd";

/// The step that makes `dir` for sshd's check when it is missing: sshd -t refuses to run without it, and
/// systemd creates it only while sshd runs (socket-activated sshd is idle most of the time).
fn run_dir(app: &App, dir: &str) -> Option<Step> {
    (app.id == "sshd" && !std::path::Path::new(dir).exists()).then(|| Step::Mkdir { path: dir.into(), mode: 0o755 })
}

/// The steps every configuration change ends with: the app's own check of the configuration
/// (a failure undoes the change before anything reloads), then reloading or restarting its
/// running units and making sure they stay up (a failure undoes the change and reloads again).
fn finish(app: &App, plan: &mut Plan) {
    plan.steps.extend(run_dir(app, SSHD_DIR));
    // the services that read what the plan changes (all of them where it runs a tool instead)
    let paths: Vec<String> = plan.steps.iter().filter_map(|s| if let Step::Write { path, .. } | Step::Remove { path } | Step::Unlink { path } | Step::Symlink { path, .. } = s { Some(path.clone()) } else { None }).collect();
    let mut units: Vec<&Unit> = Vec::new();
    let mut checks: Vec<Vec<String>> = Vec::new();
    for (some, version) in if paths.is_empty() { vec![(app.units.iter().collect(), None)] } else { paths.iter().map(|p| (app.readers(p), App::version_in(p))).collect::<Vec<_>>() } {
        checks.extend(app.checks_of(&some, version));
        units.extend(some);
    }
    let mut seen = BTreeSet::new();
    checks.retain(|c| seen.insert(c.clone()));
    // the check is the last step: if it fails, the write is undone and nothing reloads
    match checks.as_slice() {
        [] if !app.checks().is_empty() => plan.notes.push(format!("the {} that reads this file isn't here, so nothing checks it", app.title)),
        [] => plan.notes.push(format!("{} has no configuration check, so a mistake shows only when it reloads: if it doesn't stay up, the change is undone", app.title)),
        c => {
            plan.notes.push(format!("{} check{} the configuration first; if {} fails, nothing is reloaded and the change is undone", c.iter().map(|a| a.join(" ")).collect::<Vec<_>>().join(" and "), if c.len() == 1 { "s" } else { "" }, if c.len() == 1 { "it" } else { "one" }));
            plan.steps.extend(checks.into_iter().map(|argv| Step::Check { argv }));
        }
    }
    // then reload or restart what runs, and make sure it stays up (App::after_change)
    let concerned: Vec<&Unit> = app.units.iter().filter(|u| units.iter().any(|x| x.name == u.name)).collect();
    plan.after = app.after_change_of(&concerned);
    if plan.after.is_empty() {
        plan.notes.push(format!("{} isn't running: the change takes effect when it starts", app.title));
    } else if plan.after.iter().any(|a| a.get(1).is_some_and(|v| v == "restart")) {
        plan.notes.push("this restarts the service (it can't reload): connections in progress are dropped".into());
    }
}

/// The lockout guard for apps like sshd: before the change, a timer that puts the old file back
/// after 180 seconds unless the change is kept. The timer checks the file still holds this
/// change, so it does nothing once the change was rolled back some other way.
fn guard(app: &App, plan: &mut Plan, path: &str, new: &str, existed: bool) {
    // an idle socket-activated sshd reads the new file on the next connection: same risk
    if !app.profile().is_some_and(|p| p.keep) || !(app.running() || app.units.iter().any(|u| u.socket)) {
        return;
    }
    // a new unit name each time: systemd-run won't start a unit whose name is already loaded,
    // and the time in the name keeps two guards on one file apart
    let unit = format!("ctrlpanel-keep-{}-{}", slug(path), crate::util::now_epoch());
    // after the file goes back, reload what runs now; an idle socket-activated sshd reads the
    // restored file on its next connection
    let reload: Vec<String> = app.units.iter().filter(|u| u.running()).map(|u| {
        let (verb, name) = (if u.apply_verb(true) == "reload" { "reload-or-restart" } else { "restart" }, sq(&u.name));
        // (refused after five starts in ten seconds, systemd's limit, until that is reset; for a
        // socket that starts it too)
        format!("{{ systemctl {verb} {name} || {{ systemctl reset-failed {name} $(systemctl show -p TriggeredBy --value {name}); systemctl {verb} {name}; }}; }}")
    }).collect();
    // undo only while the file still holds exactly this change; hashing stdin keeps the file
    // name out of sha256sum's output, so cut gets the bare hash
    let still = format!("[ \"$(sha256sum < {} | cut -d' ' -f1)\" = {} ]", sq(path), crate::engine::sha256(new.as_bytes()));
    let mut restore = if existed {
        // keep the original in /run/ctrlpanel (0700, root only): cp -p keeps its mode, ACLs, owner
        // and times, and rolling this change back deletes the copy; a kept change leaves it there
        // until the next boot clears /run. The timer puts it back with a rename, never by writing
        // into the file sshd reads (sys::keep::restore).
        let orig = format!("/run/ctrlpanel/{unit}.orig");
        plan.steps.push(Step::Mkdir { path: "/run/ctrlpanel".into(), mode: 0o700 });
        plan.steps.push(Step::run_undo(&["cp", "-p", "--", path, &orig], &["rm", "-f", "--", &orig]));
        format!("{still} && {}", crate::sys::keep::restore(&orig, path))
    } else {
        // a new file: undoing it removes the file
        format!("{still} && rm -f -- {}", sq(path))
    };
    for r in reload {
        restore.push_str(&format!(" && {r}"));
    }
    // A transient timer and service (systemd-run(1)): --on-active=N fires once, N seconds
    // from now, and AccuracySec=1s stops systemd from letting it slip by up to a minute, the
    // default (systemd.timer(5)). Transient units live under /run like the copy, so a reboot
    // inside the window keeps the change. Unlike sys::keep, no step stops this timer when the
    // change fails later on: the hash test then makes it do nothing, unless the same content is
    // written again within the window (for a new file the old timer would then remove it).
    plan.steps.push(Step::Guard {
        argv: vec![
            "systemd-run".into(),
            format!("--unit={unit}"),
            format!("--on-active={}", crate::sys::keep::TIMER_SECS),
            "--timer-property=AccuracySec=1s".into(),
            format!("--description=ctrlpanel: undo the change to {path} unless it is kept"),
            "/bin/sh".into(),
            "-c".into(),
            restore,
        ],
    });
    plan.keep = Some(Keep { secs: 180, unit: format!("{unit}.timer") });
    plan.notes.push(format!("a bad {} setting can cut off remote access: keep the change within 180 seconds, or it is undone by itself, even if this session drops", app.title));
}

/// Write a configuration file (new or changed), check it, and reload.
pub fn edit_plan(app: &App, path: &str, content: &str, existed: bool) -> Plan {
    let mut plan = Plan::new(format!("{} {path}", if existed { "Edit" } else { "Create" }), format!("app:{}", app.id));
    // the guard is armed before the file is written
    guard(app, &mut plan, path, content, existed);
    // 0644 is for a new file only: an existing file keeps its mode and owner (the engine's Write)
    plan.steps.push(Step::Write { path: path.to_string(), content: content.to_string(), mode: 0o644 });
    finish(app, &mut plan);
    // a new nginx file is read only where an include covers it: Arch's nginx.conf includes no
    // conf.d, so a file there passes nginx -t, is reloaded, and changes nothing
    if !existed && app.id == "nginx" {
        let o = crate::util::run(&["nginx", "-T"]);
        if o.ok() && !nginx_includes(&o.out, path) {
            plan.notes.push(format!("nginx won't read {path}: no include in its configuration covers it (nginx -T). Add one to /etc/nginx/nginx.conf, for example `include {}/*.conf;` in the http block", path.rsplit_once('/').map_or("/etc/nginx", |(d, _)| d)));
        }
    }
    plan
}

/// Several files of the app written in one change, then checked and reloaded once.
pub fn edit_many_plan(app: &App, title: &str, files: &[(String, String)]) -> Plan {
    let mut plan = Plan::new(title, format!("app:{}", app.id));
    plan.steps.extend(files.iter().map(|(path, content)| Step::Write { path: path.clone(), content: content.clone(), mode: 0o644 }));
    finish(app, &mut plan);
    plan
}

/// Whether an `include` in nginx's effective configuration (`nginx -T`) covers `path`. Relative
/// patterns are under /etc/nginx (the configuration prefix); `*` matches within a name.
fn nginx_includes(dump: &str, path: &str) -> bool {
    let glob = |pat: &str, s: &str| -> bool {
        let parts: Vec<&str> = pat.split('*').collect();
        if parts.len() == 1 {
            return pat == s;
        }
        let (first, last) = (parts[0], parts[parts.len() - 1]);
        if !s.starts_with(first) || !s.ends_with(last) || s.len() < first.len() + last.len() {
            return false;
        }
        // the middle parts in order, and no wildcard crossing a directory
        let mut rest = &s[first.len()..s.len() - last.len()];
        for mid in &parts[1..parts.len() - 1] {
            match rest.find(mid) {
                Some(i) => rest = &rest[i + mid.len()..],
                None => return false,
            }
        }
        !s[first.len()..s.len() - last.len()].contains('/')
    };
    dump.lines()
        .map(|l| l.trim())
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("include").filter(|r| r.starts_with(char::is_whitespace)))
        .map(|r| r.trim().trim_end_matches(';').trim().trim_matches(|c| c == '"' || c == '\''))
        .any(|pat| {
            let full = if pat.starts_with('/') { pat.to_string() } else { format!("/etc/nginx/{pat}") };
            glob(&full, path)
        })
}

/// Remove a file an administrator added (package files stay: the package would put them back).
pub fn remove_plan(app: &App, c: &Conf) -> Result<Plan, String> {
    // Package files are edited, not removed. rpm puts a missing config file back on the next
    // upgrade (rpmfilesDecideFate, unless %config(missingok)); dpkg keeps a deleted conffile
    // deleted unless --force-confmiss (dpkg(1)), so on Debian the message overstates it.
    if c.origin == Origin::Package {
        return Err(format!("{} belongs to the {} package; edit it instead (the package manager would restore a removed file)", c.path, app.package));
    }
    let mut plan = Plan::new(format!("Remove {}", c.path), format!("app:{}", app.id));
    // a link is unlinked, leaving its target alone; a file is removed
    if c.link.is_some() {
        plan.steps.push(Step::Unlink { path: c.path.clone() });
    } else {
        plan.steps.push(Step::Remove { path: c.path.clone() });
    }
    finish(app, &mut plan);
    Ok(plan)
}

/// For a file in a `*-available` directory: its `*-enabled` link, and whether it exists.
pub fn enabled_link(ctx_root: &crate::fsys::Root, path: &str) -> Option<(String, bool)> {
    let (dir, name) = path.rsplit_once('/')?;
    let base = dir.strip_suffix("-available")?;
    let link = format!("{base}-enabled/{name}");
    // symlink_metadata: the link counts even when its target is gone
    let on = std::fs::symlink_metadata(ctx_root.p(&link)).is_ok();
    Some((link, on))
}

/// Turn a site, conf or module on or off: Apache's own a2en*/a2dis* tools where they exist,
/// a link in the matching `*-enabled` directory otherwise (nginx).
pub fn toggle_plan(app: &App, root: &crate::fsys::Root, path: &str) -> Result<Plan, String> {
    let (link, on) = enabled_link(root, path).ok_or("only files in a *-available directory can be turned on or off")?;
    let name = path.rsplit('/').next().unwrap_or(path);
    let dir = path.rsplit('/').nth(1).unwrap_or("");
    let mut plan = Plan::new(format!("Turn {} {}", if on { "off" } else { "on" }, path), format!("app:{}", app.id));
    // Debian's Apache layout has tools for this (a2enmod(8) and its siblings): besides the links,
    // they keep apache2's internal state database in step
    let a2 = match dir {
        "sites-available" => Some("site"),
        "conf-available" => Some("conf"),
        "mods-available" => Some("mod"),
        _ => None,
    };
    match a2 {
        Some(kind) if app.id == "apache2" => {
            // they take the name without .conf (a module's .load and .conf go together); -q keeps them
            // quiet
            let stem = name.trim_end_matches(".conf").trim_end_matches(".load");
            let (en, dis) = (format!("a2en{kind}"), format!("a2dis{kind}"));
            let (run, undo) = if on { (dis.as_str(), en.as_str()) } else { (en.as_str(), dis.as_str()) };
            plan.steps.push(Step::run_undo(&[run, "-q", stem], &[undo, "-q", stem]));
        }
        // otherwise (nginx) the link in *-enabled is the switch
        _ if on => plan.steps.push(Step::Unlink { path: link }),
        _ => plan.steps.push(Step::Symlink { path: link, target: path.to_string() }),
    }
    finish(app, &mut plan);
    Ok(plan)
}

/// Make the app's own commands runnable: sshd -t and -T need /run/sshd, which only exists
/// while sshd runs. Creating it empty is what systemd does at start (RuntimeDirectory=sshd).
pub fn prepare(app: &App) {
    use std::os::unix::fs::PermissionsExt;
    if app.id == "sshd" && crate::util::is_root() && std::fs::create_dir("/run/sshd").is_ok() {
        // create_dir applies the umask: set 0755 outright, the mode systemd would use (the default
        // of RuntimeDirectoryMode=, systemd.exec(5))
        let _ = std::fs::set_permissions("/run/sshd", std::fs::Permissions::from_mode(0o755));
    }
}

/// Reload or restart the app's running units (or start them).
pub fn service_plan(app: &App, verb: &str) -> Plan {
    // the title starts with the verb, capitalized (the verbs are ASCII words)
    let mut plan = Plan::new(format!("{} {}", verb[..1].to_uppercase() + &verb[1..], app.title), format!("app:{}", app.id));
    for u in &app.units {
        // a reload that wouldn't apply the configuration (no reload support, or the profile says it
        // needs a restart) becomes a restart
        let v = match verb {
            "reload" => u.apply_verb(app.profile().is_none_or(|p| p.reload)),
            v => v,
        };
        // only start touches units that aren't running
        if verb != "start" && !u.running() {
            continue;
        }
        plan.steps.push(Step::run(&["systemctl", v, &u.name]));
    }
    // check the configuration first: reloading or restarting on a broken file can take the
    // service down
    if verb == "reload" || verb == "restart" {
        plan.steps.splice(0..0, run_dir(app, SSHD_DIR).into_iter().chain(app.checks().into_iter().map(|argv| Step::Check { argv })));
    }
    plan
}

/// Discovery and plans against a temporary root and scripted command output (`Ctx::fake`).
#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsys::Root;

    /// The check a reload starts with gets the directory it needs, as the one after an edit does:
    /// with ssh.socket listening and sshd idle there is no /run/sshd, and sshd -t failed on that
    /// ("Missing privilege separation directory") with nothing wrong in the configuration.
    #[test]
    fn a_reload_makes_what_its_check_needs() {
        let named = |id: &'static str| App { id: id.into(), title: id.into(), package: String::new(), version: String::new(), units: vec![], profile: Some(id), confs: vec![], dirs: vec![] };
        let app = named("sshd");
        assert!(matches!(run_dir(&app, "/run/ctrlpanel-test-no-such-dir"), Some(Step::Mkdir { mode: 0o755, .. })));
        assert!(run_dir(&app, "/run").is_none(), "it exists");
        assert!(run_dir(&named("nginx"), "/run/ctrlpanel-test-no-such-dir").is_none());
        let first = service_plan(&app, "reload").steps.into_iter().next();
        assert_eq!(matches!(first, Some(Step::Mkdir { .. })), !std::path::Path::new("/run/sshd").exists(), "{first:?}");
    }

    /// A throwaway root holding these files; the tag and the process id keep parallel tests and
    /// separate runs apart.
    fn tree(tag: &str, files: &[(&str, &str)]) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-apps-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    /// ExecStart= values keep nginx's `;` inside argv, an empty value gives empty strings, and the
    /// /usr-merge twins work both ways.
    #[test]
    fn exec_start_values() {
        let (p, a) = parse_exec("{ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; master_process on; ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }");
        assert_eq!(p, "/usr/sbin/nginx");
        assert_eq!(a, "/usr/sbin/nginx -g daemon on; master_process on;");
        assert_eq!(parse_exec(""), (String::new(), String::new()));
        assert_eq!(twin("/sbin/sshd").as_deref(), Some("/usr/sbin/sshd"));
        assert_eq!(twin("/usr/sbin/sshd").as_deref(), Some("/sbin/sshd"));
        assert_eq!(twin("/opt/x/bin/y"), None);
    }

    /// Every profile has a unique id, names, and roots under /etc; sshd has the lockout guard.
    #[test]
    fn profiles_are_consistent() {
        let mut ids = BTreeSet::new();
        for p in &PROFILES {
            assert!(ids.insert(p.id), "duplicate profile {}", p.id);
            assert!(!p.names.is_empty() && !p.roots.is_empty(), "{}", p.id);
            assert!(p.roots.iter().all(|r| r.starts_with("/etc/")), "{}", p.id);
        }
        assert!(profile("sshd").unwrap().keep, "sshd changes need the lockout guard");
    }

    /// Ubuntu with nginx (two units from one package), sshd (its sshd_config isn't a dpkg
    /// conffile), a locally written service, and plumbing that must not show.
    fn ubuntu(tag: &str) -> (Root, Vec<(&'static str, i32, &'static str)>) {
        let root = tree(
            tag,
            &[
                ("/etc/nginx/nginx.conf", "events {}\nhttp { include /etc/nginx/sites-enabled/*; }\n"),
                ("/etc/nginx/mime.types", "types {}\n"),
                ("/etc/nginx/sites-available/default", "server { listen 80; }\n"),
                ("/etc/nginx/sites-available/shop", "server { listen 8080; }\n"),
                ("/etc/nginx/sites-available/default.dpkg-dist", "server {}\n"),
                ("/etc/nginx/conf.d/gzip.conf", "gzip on;\n"),
                ("/etc/default/nginx", "# defaults\n"),
                ("/etc/logrotate.d/nginx", "/var/log/nginx/*.log {}\n"),
                ("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n"),
                ("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication no\n"),
                ("/etc/ssh/ssh_config", "Host *\n"),
                ("/etc/default/ssh", "SSHD_OPTS=\n"),
                ("/etc/pam.d/sshd", "@include common-auth\n"),
                ("/etc/myapp/config.yaml", "port: 9000\n"),
                ("/etc/systemd/system/myapp.service.d/override.conf", "[Service]\nEnvironment=X=1\n"),
                ("/etc/default/myapp", "OPTS=\n"),
                ("/etc/default/unrelated", "x\n"),
            ],
        );
        std::fs::create_dir_all(root.p("/etc/nginx/sites-enabled")).unwrap();
        // the enabled site is a link, as nginx's packaging makes it
        std::os::unix::fs::symlink("/etc/nginx/sites-available/default", root.p("/etc/nginx/sites-enabled/default")).unwrap();
        let cmds = vec![
            ("systemctl list-units --type=socket --all --no-legend --plain --no-pager", 0, "dbus.socket loaded active running D-Bus System Message Bus Socket\nssh.socket loaded active listening OpenBSD Secure Shell server socket\n"),
            ("systemctl list-unit-files --type=service --no-legend --no-pager", 0, "nginx.service enabled enabled\nssh.service disabled enabled\nmyapp.service enabled enabled\nsystemd-journald.service static -\ndbus.service static -\ncron.service disabled enabled\nnginx-debug.service disabled enabled\n"),
            (
                "systemctl list-units --type=service --all --no-legend --plain --no-pager",
                0,
                "nginx.service loaded active running A high performance web server\nssh.service loaded inactive dead OpenBSD Secure Shell server\nmyapp.service loaded active running My app\nsystemd-journald.service loaded active running Journal Service\ndbus.service loaded active running D-Bus System Message Bus\ncron.service loaded inactive dead Regular background program processing daemon\nnginx-debug.service loaded inactive dead nginx debug\n",
            ),
            (
                "systemctl show -p Id,ExecStart,FragmentPath,ControlGroup,MainPID,CanReload,EnvironmentFiles,DropInPaths -- nginx.service ssh.service myapp.service",
                0,
                "Id=nginx.service\nExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; master_process on; ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\nFragmentPath=/usr/lib/systemd/system/nginx.service\nControlGroup=/system.slice/nginx.service\nMainPID=812\nCanReload=yes\nDropInPaths=\n\nId=ssh.service\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\nFragmentPath=/usr/lib/systemd/system/ssh.service\nMainPID=700\nCanReload=yes\nEnvironmentFiles=/etc/default/ssh (ignore_errors=yes)\nDropInPaths=\n\nId=myapp.service\nExecStart={ path=/opt/myapp/bin/myapp ; argv[]=/opt/myapp/bin/myapp --config=/etc/myapp/config.yaml ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\nFragmentPath=/etc/systemd/system/myapp.service\nMainPID=900\nCanReload=no\nEnvironmentFiles=/etc/default/myapp (ignore_errors=no)\nDropInPaths=/etc/systemd/system/myapp.service.d/override.conf\n",
            ),
            (
                // exit 1: some of the paths have no owner (dpkg-query(1)); a diversion line is mixed in
                "dpkg-query -S /lib/systemd/system/nginx.service /lib/systemd/system/ssh.service /opt/myapp/bin/myapp /sbin/nginx /sbin/sshd /usr/lib/systemd/system/nginx.service /usr/lib/systemd/system/ssh.service /usr/sbin/nginx /usr/sbin/sshd",
                1,
                "nginx: /usr/lib/systemd/system/nginx.service\nnginx: /usr/sbin/nginx\nopenssh-server: /usr/lib/systemd/system/ssh.service\nopenssh-server: /usr/sbin/sshd\ndiversion by x from: /usr/sbin/sshd\n",
            ),
            ("dpkg-query -W -f=P ${Package}\\t${Version}\\n${Conffiles}\\n nginx openssh-server", 0, "P nginx\t1.24.0-2ubuntu7\n\nP openssh-server\t1:9.6p1-3ubuntu13\n /etc/default/ssh 500e3cf069fe9a7b9936108eb9d9c035\n /etc/init.d/ssh 3649a6fe8c18ad1d5245fd91737de507\n /etc/pam.d/sshd 8b4c7a12b031424b2a9946881da59812\n /etc/ssh/moduli 5c8ee5ebf7a1ea4ac0ffb9fb4d9e6ef0 obsolete\n"),
            // /etc/pam.d/sshd's hash differs from the shipped one: changed
            ("md5sum -- /etc/default/ssh /etc/pam.d/sshd", 0, "500e3cf069fe9a7b9936108eb9d9c035  /etc/default/ssh\nffffffffffffffffffffffffffffffff  /etc/pam.d/sshd\n"),
        ];
        (root, cmds)
    }

    /// On the scripted Ubuntu: which apps show, their files and each file's origin, link targets,
    /// the commands after a change, where new files may go, and which programs count as wrappers.
    #[test]
    fn discovery_on_a_debian_system() {
        let (root, cmds) = ubuntu("discovery");
        let ctx = Ctx::fake(root, Family::Debian, &cmds);
        let apps = discover(&ctx);
        let ids: Vec<&str> = apps.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["myapp", "nginx", "sshd"], "plumbing, and disabled services that aren't running, are left out");
        let nginx = &apps[1];
        assert_eq!((nginx.package.as_str(), nginx.version.as_str(), nginx.title.as_str()), ("nginx", "1.24.0-2ubuntu7", "nginx"));
        let paths: Vec<&str> = nginx.confs.iter().map(|c| c.path.as_str()).collect();
        assert!(paths.contains(&"/etc/nginx/conf.d/gzip.conf") && paths.contains(&"/etc/nginx/sites-available/shop"), "{paths:?}");
        assert!(!paths.iter().any(|p| p.ends_with(".dpkg-dist")), "package manager leftovers are skipped");
        let enabled = nginx.confs.iter().find(|c| c.path == "/etc/nginx/sites-enabled/default").unwrap();
        assert_eq!(enabled.link.as_deref(), Some("/etc/nginx/sites-available/default"));
        assert_eq!(nginx.after_change(), [vec!["systemctl", "reload", "nginx.service"], vec!["systemctl", "is-active", "--quiet", "nginx.service"]]);

        let ssh = &apps[2];
        assert_eq!(ssh.title, "OpenSSH server");
        let get = |p: &str| ssh.confs.iter().find(|c| c.path == p).unwrap_or_else(|| panic!("no {p} in {:?}", ssh.confs.iter().map(|c| &c.path).collect::<Vec<_>>()));
        assert_eq!(get("/etc/ssh/sshd_config").origin, Origin::Added, "from the profile: not a conffile");
        assert_eq!(get("/etc/ssh/sshd_config.d/50-cloud-init.conf").origin, Origin::Added);
        assert_eq!((get("/etc/default/ssh").origin, get("/etc/default/ssh").changed), (Origin::Package, Some(false)));
        assert_eq!(get("/etc/pam.d/sshd").changed, Some(true));
        assert!(!ssh.confs.iter().any(|c| c.path.starts_with("/etc/init.d/") || c.path == "/etc/ssh/moduli"), "SysV scripts and obsolete conffiles are skipped");
        assert!(!ssh.confs.iter().any(|c| c.path == "/etc/default/unrelated"), "shared directories hold other packages' files");
        assert!(!ssh.confs.iter().any(|c| c.path == "/etc/ssh/ssh_config"), "the profile's roots are exact: client config isn't sshd's");
        assert!(secret("/etc/ssh/ssh_host_ed25519_key") && secret("/etc/nginx/ssl/shop.key") && !secret("/etc/nginx/nginx.conf"));
        assert!(!ssh.running() && ssh.after_change().is_empty(), "socket-activated and idle: the next connection starts it with the new configuration");
        // socket-activated and running: restarted, never reloaded (a SIGHUP'd sshd tries to bind
        // the socket's port and exits); a plain sshd is reloaded
        let mut up = ssh.clone();
        for u in up.units.iter_mut().filter(|u| u.name == "ssh.service") {
            (u.active, u.sub, u.can_reload, u.socket) = ("active".into(), "running".into(), true, true);
        }
        assert_eq!(up.after_change()[0], ["systemctl", "restart", "ssh.service"]);
        // (where this runs without an sshd, its directory is made before the check)
        assert_eq!(service_plan(&up, "reload").steps.iter().filter(|s| !matches!(s, Step::Mkdir { .. })).map(Step::describe).collect::<Vec<_>>(), ["sshd -t", "systemctl restart ssh.service"], "checked first, then restarted");
        for u in up.units.iter_mut() {
            u.socket = false;
        }
        assert_eq!(up.after_change()[0], ["systemctl", "reload", "ssh.service"]);
        // a one-shot helper that already ran (Fedora 44's ssh-host-keys-migration.service) is
        // left alone next to a daemon; on its own it is restarted (it applies the change by running)
        let mut helper = up.clone();
        let mut mig = helper.units[0].clone();
        (mig.name, mig.active, mig.sub, mig.can_reload, mig.socket) = ("ssh-host-keys-migration.service".into(), "active".into(), "exited".into(), false, false);
        helper.units.push(mig);
        assert_eq!(helper.after_change(), [vec!["systemctl", "reload", "ssh.service"], vec!["systemctl", "is-active", "--quiet", "ssh.service"]]);
        helper.units.retain(|u| u.name != "ssh.service");
        assert_eq!(helper.after_change()[0], ["systemctl", "restart", "ssh-host-keys-migration.service"], "nothing else running");

        let my = &apps[0];
        assert_eq!(my.package, "");
        let origins: BTreeMap<&str, Origin> = my.confs.iter().map(|c| (c.path.as_str(), c.origin)).collect();
        assert_eq!(origins.get("/etc/myapp/config.yaml"), Some(&Origin::Added), "its own /etc directory");
        assert_eq!(origins.get("/etc/default/myapp"), Some(&Origin::Named));
        assert_eq!(origins.get("/etc/systemd/system/myapp.service.d/override.conf"), Some(&Origin::Dropin));
        assert_eq!(my.after_change(), [vec!["systemctl", "restart", "myapp.service"], vec!["systemctl", "is-active", "--quiet", "myapp.service"]], "no reload support: restart");
        // new files: a name lands next to the selected file; a path must stay in the app's directories
        assert!(nginx.dirs.contains(&"/etc/nginx/conf.d".to_string()) && nginx.dirs.contains(&"/etc/nginx".to_string()), "{:?}", nginx.dirs);
        assert_eq!(nginx.new_file_path("zz.conf", "/etc/nginx/conf.d").unwrap(), "/etc/nginx/conf.d/zz.conf");
        assert_eq!(nginx.new_file_path("conf.d/zz.conf", "/x").unwrap(), "/etc/nginx/conf.d/zz.conf");
        assert!(nginx.new_file_path("/etc/cron.d/x", "/etc/nginx").is_err() && nginx.new_file_path("../passwd", "/etc/nginx").is_err() && nginx.new_file_path(".hidden", "/etc/nginx").is_err());
        assert!(wrapper("/bin/sh") && wrapper("/usr/bin/python3.12") && wrapper("/usr/bin/env") && !wrapper("/usr/sbin/nginx") && !wrapper("/usr/bin/pythonista"));
    }

    /// The plans: nginx writes, then checks; sshd gets the guard with its hash test; package files
    /// can't be removed; nginx sites toggle with a link; a reload checks first, and restarts a unit
    /// that can't reload.
    #[test]
    fn plans_check_reload_and_guard() {
        let (root, cmds) = ubuntu("plans");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &cmds);
        let apps = discover(&ctx);
        let (nginx, ssh, my) = (&apps[1], &apps[2], &apps[0]);
        let plan = edit_plan(nginx, "/etc/nginx/conf.d/gzip.conf", "gzip off;\n", true);
        let steps: Vec<String> = plan.steps.iter().map(Step::describe).collect();
        assert_eq!(steps, ["write /etc/nginx/conf.d/gzip.conf", "nginx -t"], "{steps:?}");
        assert_eq!(plan.after.len(), 2);
        assert!(plan.keep.is_none());
        // sshd: the guard comes first, and it checks the file still holds this change
        let plan = edit_plan(ssh, "/etc/ssh/sshd_config", "Port 22\n", true);
        let keep = plan.keep.as_ref().expect("sshd edits wait for confirmation");
        assert_eq!(keep.secs, 180);
        let Step::Guard { argv } = &plan.steps[2] else { panic!("{:?}", plan.steps) };
        let script = argv.last().unwrap();
        assert!(script.contains(&crate::engine::sha256(b"Port 22\n")) && script.contains("cp -p -- '/run/ctrlpanel/") && script.contains("mv -f -- \"$t\" '/etc/ssh/sshd_config'"), "{script}");
        assert!(!script.contains("reload-or-restart") && !script.ends_with("&& "), "socket-activated and idle: only the file goes back: {script}");
        assert!(matches!(plan.steps.last(), Some(Step::Check { argv }) if argv == &["sshd", "-t"]));
        // removing: only files an administrator added
        let pkg = ssh.confs.iter().find(|c| c.path == "/etc/default/ssh").unwrap();
        assert!(remove_plan(ssh, pkg).is_err());
        let added = my.confs.iter().find(|c| c.path == "/etc/myapp/config.yaml").unwrap();
        assert!(matches!(remove_plan(my, added).unwrap().steps[0], Step::Remove { .. }));
        // nginx sites: a link in sites-enabled
        let on = toggle_plan(nginx, &root, "/etc/nginx/sites-available/shop").unwrap();
        assert!(matches!(&on.steps[0], Step::Symlink { path, target } if path == "/etc/nginx/sites-enabled/shop" && target == "/etc/nginx/sites-available/shop"));
        let off = toggle_plan(nginx, &root, "/etc/nginx/sites-available/default").unwrap();
        assert!(matches!(&off.steps[0], Step::Unlink { path } if path == "/etc/nginx/sites-enabled/default"));
        assert!(toggle_plan(nginx, &root, "/etc/nginx/nginx.conf").is_err());
        // a reload checks the configuration first
        let r = service_plan(nginx, "reload");
        assert_eq!(r.steps.iter().map(Step::describe).collect::<Vec<_>>(), ["nginx -t", "systemctl reload nginx.service"]);
        assert_eq!(service_plan(my, "reload").steps.iter().map(Step::describe).collect::<Vec<_>>(), ["systemctl restart myapp.service"]);
    }

    /// Units as the scripted systemctl shows them, all enabled and running: (unit, program).
    fn running(root: &Root, units: &[(&str, &str)], owners: &str) -> Ctx {
        let names: Vec<&str> = units.iter().map(|u| u.0).collect();
        let list: String = names.iter().map(|n| format!("{n} loaded active running x\n")).collect();
        let files: String = names.iter().map(|n| format!("{n} enabled enabled\n")).collect();
        let show: Vec<String> = units.iter().map(|(n, e)| format!("Id={n}\nExecStart={{ path={e} ; argv[]={e} --nodaemonize ; ignore_errors=no ; }}\nFragmentPath=/usr/lib/systemd/system/{n}\nMainPID=1\nCanReload=yes\n")).collect();
        let mut asked: Vec<String> = units.iter().flat_map(|(n, e)| [format!("/usr/lib/systemd/system/{n}"), format!("/lib/systemd/system/{n}"), e.to_string(), e.trim_start_matches("/usr").to_string()]).collect();
        asked.sort();
        Ctx::fake(root.clone(), Family::Debian, &[
            ("systemctl list-unit-files --type=service --no-legend --no-pager", 0, &files),
            ("systemctl list-units --type=service --all --no-legend --plain --no-pager", 0, &list),
            (&format!("systemctl show -p Id,ExecStart,FragmentPath,ControlGroup,MainPID,CanReload,EnvironmentFiles,DropInPaths -- {}", names.join(" ")), 0, &show.join("\n")),
            (&format!("dpkg-query -S {}", asked.join(" ")), 1, owners),
        ])
    }

    /// Two PHP versions side by side are two packages of one profile, and only the first one's service
    /// was kept: a change to 8.3's pools was checked by 8.1's program, and 8.1 was reloaded.
    #[test]
    fn each_php_version_checks_and_reloads_its_own() {
        let root = tree("php", &[("/etc/php/8.1/fpm/pool.d/www.conf", "[www]\n"), ("/etc/php/8.3/fpm/pool.d/www.conf", "[www]\n"), ("/etc/php/8.2/fpm/pool.d/www.conf", "[www]\n")]);
        let ctx = running(&root, &[("php8.1-fpm.service", "/usr/sbin/php-fpm8.1"), ("php8.3-fpm.service", "/usr/sbin/php-fpm8.3")], "php8.1-fpm: /usr/lib/systemd/system/php8.1-fpm.service\nphp8.1-fpm: /usr/sbin/php-fpm8.1\nphp8.3-fpm: /usr/lib/systemd/system/php8.3-fpm.service\nphp8.3-fpm: /usr/sbin/php-fpm8.3\n");
        let apps = discover(&ctx);
        assert_eq!(apps.len(), 1);
        let php = &apps[0];
        assert_eq!(php.units.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(), ["php8.1-fpm.service", "php8.3-fpm.service"]);
        let says = |p: &Plan| (p.steps.iter().map(Step::describe).collect::<Vec<_>>().join("; "), p.after.iter().map(|a| a.join(" ")).collect::<Vec<_>>().join("; "));
        let (steps, after) = says(&edit_plan(php, "/etc/php/8.3/fpm/pool.d/www.conf", "[www]\npm = static\n", true));
        assert_eq!(steps, "write /etc/php/8.3/fpm/pool.d/www.conf; /usr/sbin/php-fpm8.3 -t");
        assert_eq!(after, "systemctl reload php8.3-fpm.service; systemctl is-active --quiet php8.3-fpm.service");
        // both at once (the status page): each checks its own, and each is reloaded
        let both = edit_many_plan(php, "x", &[("/etc/php/8.1/fpm/pool.d/www.conf".into(), "a\n".into()), ("/etc/php/8.3/fpm/pool.d/www.conf".into(), "b\n".into())]);
        let (steps, after) = says(&both);
        assert_eq!(steps, "write /etc/php/8.1/fpm/pool.d/www.conf; write /etc/php/8.3/fpm/pool.d/www.conf; /usr/sbin/php-fpm8.1 -t; /usr/sbin/php-fpm8.3 -t");
        assert_eq!(after, "systemctl reload php8.1-fpm.service; systemctl is-active --quiet php8.1-fpm.service; systemctl reload php8.3-fpm.service; systemctl is-active --quiet php8.3-fpm.service");
        // a version whose service doesn't run here: nobody else's check or reload stands in for it
        let (_, after) = says(&edit_plan(php, "/etc/php/8.2/fpm/pool.d/www.conf", "[www]\n", true));
        assert_eq!(after, "");
        // the whole app: both
        assert_eq!(service_plan(php, "reload").steps.iter().map(Step::describe).collect::<Vec<_>>(), ["/usr/sbin/php-fpm8.1 -t", "/usr/sbin/php-fpm8.3 -t", "systemctl reload php8.1-fpm.service", "systemctl reload php8.3-fpm.service"]);
        assert_eq!(php.checks(), [["/usr/sbin/php-fpm8.1", "-t"], ["/usr/sbin/php-fpm8.3", "-t"]]);
        let _ = std::fs::remove_dir_all(&root.0);
        // an app with several services of one package (exim's daemon and its helper): one check, the
        // first program's, and every service, as before
        let root = tree("exim", &[("/etc/exim4/update-exim4.conf.conf", "x\n")]);
        let ctx = running(&root, &[("exim4.service", "/usr/sbin/exim4"), ("exim4-helper.service", "/usr/sbin/exim4-helper")], "exim4-base: /usr/lib/systemd/system/exim4.service\nexim4-base: /usr/lib/systemd/system/exim4-helper.service\n");
        let (steps, after) = says(&edit_plan(&discover(&ctx)[0], "/etc/exim4/update-exim4.conf.conf", "y\n", true));
        assert_eq!(steps, "write /etc/exim4/update-exim4.conf.conf; /usr/sbin/exim4 -bV");
        assert_eq!(after.matches("systemctl reload").count(), 2);
        let _ = std::fs::remove_dir_all(&root.0);
        // two servers of one profile: each one's directory is its own
        let root = tree("redis", &[("/etc/redis/redis.conf", "x\n"), ("/etc/valkey/valkey.conf", "x\n")]);
        let ctx = running(&root, &[("redis.service", "/usr/bin/redis-server"), ("valkey.service", "/usr/bin/valkey-server")], "redis: /usr/lib/systemd/system/redis.service\nvalkey: /usr/lib/systemd/system/valkey.service\n");
        let apps = discover(&ctx);
        assert_eq!(apps[0].units.len(), 2);
        let (_, after) = says(&edit_plan(&apps[0], "/etc/valkey/valkey.conf", "y\n", true));
        assert_eq!(after, "systemctl restart valkey.service; systemctl is-active --quiet valkey.service");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// nginx -T's include lines: RHEL's and Debian's conf.d, Arch's none, relative ones.
    #[test]
    fn nginx_include_coverage() {
        let rhel = "# configuration file /etc/nginx/nginx.conf:\nhttp {\n    include             /etc/nginx/mime.types;\n    include /etc/nginx/conf.d/*.conf;\n    server {\n        include /etc/nginx/default.d/*.conf;\n    }\n}\n";
        assert!(nginx_includes(rhel, "/etc/nginx/conf.d/zz-e2e.conf"));
        assert!(nginx_includes(rhel, "/etc/nginx/default.d/a.conf"));
        assert!(!nginx_includes(rhel, "/etc/nginx/conf.d/zz-e2e.txt"), "*.conf only");
        assert!(!nginx_includes(rhel, "/etc/nginx/conf.d/sub/x.conf"), "* stays within a name");
        let arch = "# configuration file /etc/nginx/nginx.conf:\nhttp {\n    include       mime.types;\n    # include conf.d/*.conf;\n}\n";
        assert!(!nginx_includes(arch, "/etc/nginx/conf.d/zz-e2e.conf"), "a commented include doesn't count");
        assert!(nginx_includes(arch, "/etc/nginx/mime.types"), "relative to /etc/nginx");
        assert!(nginx_includes("include sites-enabled/*;", "/etc/nginx/sites-enabled/default"));
    }

    /// `rpm -V` of big packages on a slow disk can run out of time: what it hadn't come to isn't
    /// called unchanged.
    #[test]
    fn rpm_verify_cut_short_is_unknown() {
        let root = tree("rpm-cut", &[]);
        let ctx = Ctx::fake(
            root.clone(),
            Family::Rhel,
            &[
                ("rpm -q --qf %{NAME}\\t%{VERSION}-%{RELEASE}\\n[\\t%{FILEFLAGS:fflags}\\t%{FILENAMES}\\n] big nginx", 0, "big\t1-1\n\tc\t/etc/big.conf\nnginx\t2-1\n\tc\t/etc/nginx.conf\n"),
                ("rpm -V big nginx", 124, "S.5....T.  c /etc/big.conf\n"),
            ],
        );
        let d = package_data(&ctx, &["big", "nginx"].map(String::from).into());
        assert_eq!((d["big"].confs["/etc/big.conf"], d["nginx"].confs["/etc/nginx.conf"]), (Some(true), None));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// rpm's files with their flags and rpm -V, rpm -qf through the /usr-merge twin, and
    /// pacman -Qii's backup list, each for several packages at once.
    #[test]
    fn rpm_and_pacman_package_data() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        let root = tree("rpm", &[("/etc/nginx/nginx.conf", "x"), ("/etc/nginx/mime.types", "y"), ("/etc/ssh/sshd_config", "z")]);
        const QUERY: &str = "rpm -q --qf %{NAME}\\t%{VERSION}-%{RELEASE}\\n[\\t%{FILEFLAGS:fflags}\\t%{FILENAMES}\\n] ";
        const FILES: &str = "rpm -qf --qf [%{=NAME}\\t%{FILENAMES}\\n] ";
        let ctx = Ctx::fake(
            root.clone(),
            Family::Rhel,
            &[
                (
                    &format!("{QUERY}gone nginx nginx-core openssh-server"),
                    1,
                    "package gone is not installed\nnginx\t1.20.1-32.el9\nnginx-core\t1.20.1-32.el9\n\tcn\t/etc/nginx/mime.types\n\tcn\t/etc/nginx/nginx.conf\n\t\t/usr/sbin/nginx\n\tcg\t/etc/nginx/made at install\n\tg\t/run/nginx\nopenssh-server\t9.9p1-17.el9\n\tcn\t/etc/ssh/sshd_config\n",
                ),
                ("rpm -V gone nginx nginx-core openssh-server", 1, "package gone is not installed\nS.5....T.  c /etc/nginx/nginx.conf\n.......T.    /usr/share/nginx/html/index.html\n.M.......  c /etc/ssh/sshd_config\n"),
                // two packages own the first path, and the second has no owner: answers by line
                // number would give /usr/sbin/nginx to the wrong one
                (&format!("{FILES}/bin/both /sbin/nginx /usr/bin/both /usr/sbin/nginx"), 2, "one\t/usr/bin/both\none\t/usr/bin/one\ntwo\t/usr/bin/both\nfile /sbin/nginx is not owned by any package\nnginx-core\t/etc/nginx/nginx.conf\nnginx-core\t/usr/sbin/nginx\n"),
                (&format!("{FILES}/etc/nginx /etc/ssh"), 0, "nginx-filesystem\t/etc/nginx\nfilesystem\t/etc/ssh\nopenssh\t/etc/ssh\nopenssh\t/etc/ssh/moduli\n"),
            ],
        );
        let d = package_data(&ctx, &set(&["nginx", "nginx-core", "openssh-server", "gone"]));
        assert_eq!(d.keys().map(String::as_str).collect::<Vec<_>>(), ["nginx", "nginx-core", "openssh-server"]);
        assert_eq!((d["nginx"].version.as_str(), d["nginx"].confs.len()), ("1.20.1-32.el9", 0));
        let c = &d["nginx-core"].confs;
        assert_eq!((c.get("/etc/nginx/nginx.conf"), c.get("/etc/nginx/mime.types"), c.get("/etc/nginx/made at install"), c.len()), (Some(&Some(true)), Some(&Some(false)), Some(&Some(false)), 3));
        assert_eq!(d["openssh-server"].confs.get("/etc/ssh/sshd_config"), Some(&Some(false)), "its mode changed, not its content");
        let o = owners(&ctx, &["/usr/sbin/nginx".to_string(), "/usr/bin/both".to_string()]);
        assert_eq!((o["/usr/sbin/nginx"].as_str(), o["/usr/bin/both"].as_str()), ("nginx-core", "one"));
        let o = dir_owners(&ctx, &set(&["/etc/nginx", "/etc/ssh", "/etc/not-there"]));
        assert_eq!(o.into_iter().collect::<Vec<_>>(), [("/etc/nginx".to_string(), set(&["nginx-filesystem"])), ("/etc/ssh".to_string(), set(&["openssh"]))]);
        // Fedora 42 and later: /usr/sbin is a link to bin, and rpm answers with the real path
        let merged = tree("rpm-merged", &[("/usr/bin/nginx", "x")]);
        std::os::unix::fs::symlink("bin", merged.p("/usr/sbin")).unwrap();
        let ctx = Ctx::fake(merged.clone(), Family::Rhel, &[(&format!("{FILES}/sbin/nginx /usr/bin/nginx /usr/sbin/nginx"), 0, "nginx-core\t/etc/nginx/nginx.conf\nnginx-core\t/usr/bin/nginx\n")]);
        assert_eq!(owners(&ctx, &["/usr/sbin/nginx".to_string()]).get("/usr/sbin/nginx").map(String::as_str), Some("nginx-core"));
        let _ = std::fs::remove_dir_all(&merged.0);
        // RHEL 9 and Fedora: the program (and the configuration) is nginx-core's; a shell isn't
        let owner = BTreeMap::from([("/usr/sbin/nginx".to_string(), "nginx-core".to_string()), ("/bin/sh".to_string(), "bash".to_string())]);
        let u = |exec: &str| Unit { exec: exec.into(), ..Default::default() };
        assert_eq!(program_packages(&owner, &[u("/usr/sbin/nginx"), u("/bin/sh")], &["nginx", "nginx.service"]).into_iter().collect::<Vec<_>>(), ["nginx-core"]);
        let ctx = Ctx::fake(
            root,
            Family::Arch,
            &[(
                "pacman -Qii cronie nginx",
                0,
                "Name            : cronie\nVersion         : 1.7.2-1\nDepends On      : pam  run-parts\nBackup Files    : None\nInstall Date    : x\n\nName            : nginx\nVersion         : 1.28.0-1\nBackup Files    : /etc/nginx/fastcgi.conf [unmodified]\n                  /etc/nginx/nginx.conf [modified]\nInstall Date    : x\n",
            )],
        );
        let d = package_data(&ctx, &set(&["nginx", "cronie"]));
        assert_eq!((d["cronie"].version.as_str(), d["cronie"].confs.len(), d["nginx"].version.as_str()), ("1.7.2-1", 0, "1.28.0-1"));
        let c = &d["nginx"].confs;
        assert_eq!((c.get("/etc/nginx/nginx.conf"), c.get("/etc/nginx/fastcgi.conf"), c.len()), (Some(&Some(true)), Some(&Some(false)), 2));
    }
}
