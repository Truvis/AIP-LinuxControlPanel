//! One module per section of the control panel.

// one section per discovered app (nginx, sshd, ...), added after the fixed sections
mod apps;
// disk space to reclaim: package cache, unused packages, old kernels, journal, temporary files
mod cleanup;
// the overview: host facts, CPU, memory, network, pressure, disks; host name, time zone, NTP
mod dashboard;
// kernel internals: taint, security modules, mitigations, modules, preload, sysctl, cgroups
mod kernel;
// the systemd journal, filtered by priority, unit, kernel messages and boot, or followed live
mod logs;
// interfaces, listening sockets, connections, routes and DNS, the firewall and its rules
mod network;
// updates (security ones flagged), installed packages, search, install and remove
mod packages;
// processes with their namespaces, cgroup, capabilities, seccomp and open files; signals
mod processes;
// the hardening audit, its fixes, and the change history with rollback
mod security;
// systemd services, timers and sockets
mod services;
// everything that starts by itself, and boot settings
mod startup;
// mounts, block devices, disk usage and fstab
mod storage;
// accounts, groups, sudo rules, SSH keys, recent and failed logins
mod users;

use ratatui::text::{Line, Span};

// app sections are made at run time, as discovery finds the apps
pub use apps::AppView;

use crate::app::{Shared, View};
use crate::ui::*;

/// The Logs section's place in `all` (counting from 0), for views that jump there with a unit
/// to filter on.
pub const LOGS: usize = 4;

/// The fixed sections, in the order of the section bar; `LOGS` must stay in step with it.
pub fn all(sh: &Shared) -> Vec<Box<dyn View>> {
    vec![
        Box::new(dashboard::Dashboard::default()),
        Box::new(processes::Processes::default()),
        Box::new(services::Services::default()),
        Box::new(startup::Startup::default()),
        Box::new(logs::Logs::default()),
        Box::new(network::Network::default()),
        Box::new(storage::Storage::default()),
        Box::new(users::Users::default()),
        Box::new(packages::Packages::default()),
        Box::new(security::Security::new(sh)),
        Box::new(kernel::Kernel::default()),
        Box::new(cleanup::Cleanup::default()),
    ]
}

/// Detail-dialog lines from key/value pairs.
pub fn kv_lines(pairs: &[(String, String)]) -> Vec<Line<'static>> {
    pairs.iter().map(|(k, v)| kv(k, v.clone(), FG)).collect()
}

/// Lines of one color, for text panes and dialogs.
pub fn plain(lines: &[String], color: ratatui::style::Color) -> Vec<Line<'static>> {
    lines.iter().map(|l| Line::from(Span::styled(l.clone(), fg(color)))).collect()
}
