// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Users and authentication: accounts, privileged groups, sudo rules, SSH keys, logins and
//! failed SSH logins, and where accounts come from (local files, an LDAP directory through
//! SSSD). Accounts can be added, deleted, locked and unlocked, their groups and shell changed;
//! groups added and deleted; a directory joined and left.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;

use crate::app::{Act, Field, Loader, Shared, View};
use crate::security::Ctx;
use crate::sys::manage;
use crate::sys::users::{self, Account, Failed, Group};
use crate::ui::*;

/// The sub-views, cycled with v.
const SUBS: [&str; 8] = ["Accounts", "Groups", "sudo rules", "SSH keys", "Recent logins", "Failed logins", "Login environment", "Directory"];
/// The files every login reads.
const LOGIN: usize = 6;
/// Where accounts come from: nsswitch, SSSD and LDAP (see sys::directory).
const DIRECTORY: usize = 7;

/// What a login reads, and what each file is for.
fn login_files() -> Vec<(String, &'static str)> {
    let mut v: Vec<(String, &'static str)> = vec![
        ("/etc/environment".into(), "variables for every login (KEY=value, no shell syntax)"),
        ("/etc/security/limits.conf".into(), "per-user limits: open files, processes, core size (pam_limits)"),
        ("/etc/login.defs".into(), "defaults for new accounts: password aging, UID range, umask"),
        ("/etc/shells".into(), "the login shells accounts may have"),
        ("/etc/issue".into(), "shown before a console login"),
        ("/etc/issue.net".into(), "shown before an SSH login, when sshd's Banner names it"),
        ("/etc/motd".into(), "shown after a login"),
        ("/etc/default/locale".into(), "the system language and formats (localectl set-locale writes it)"),
    ];
    for (dir, ext, what) in [("/etc/security/limits.d", ".conf", "more per-user limits"), ("/etc/profile.d", ".sh", "run by login shells (sh, bash)")] {
        let mut f: Vec<String> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path().to_string_lossy().into_owned()).filter(|p| p.ends_with(ext)).collect();
        f.sort();
        v.extend(f.into_iter().map(|p| (p, what)));
    }
    v
}

/// Everything the section shows, loaded together in the background.
struct Data {
    /// Accounts from /etc/passwd, with password state from /etc/shadow when readable.
    accounts: Vec<Account>,
    /// Groups, with a note for the privileged ones.
    groups: Vec<Group>,
    /// The sudo rules in effect, as lines.
    sudo: Vec<String>,
    /// Recent logins, as lines.
    last: Vec<String>,
    /// Failed SSH logins in the last 24 hours per source, or why they can't be read.
    failed: Result<Vec<Failed>, String>,
    /// Each account's authorized_keys files: account, path, and the text or why it can't be read.
    ssh: Vec<(String, String, Result<String, String>)>,
    /// Where accounts come from, and the directory client.
    dir: crate::sys::directory::State,
}

impl Default for Data {
    /// Nothing loaded yet (failed logins start as an empty Ok).
    fn default() -> Self {
        Data { accounts: vec![], groups: vec![], sudo: vec![], last: vec![], failed: Ok(vec![]), ssh: vec![], dir: Default::default() }
    }
}

/// The Users section.
#[derive(Default)]
pub struct Users {
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The table of Accounts, Groups and Failed logins.
    table: TableView,
    /// The text of sudo rules, SSH keys and Recent logins.
    text: TextPane,
    /// Loads `Data` in the background.
    loader: Loader<Data>,
    /// What was loaded last.
    data: Data,
    /// a: show system accounts and unremarkable groups too.
    all: bool,
    /// the account a form is for
    target: String,
}

impl Users {
    /// Whether the current sub-view is a table (else a text pane).
    fn is_table(&self) -> bool {
        matches!(self.sub, 0 | 1 | 3 | 5 | LOGIN)
    }

    /// Refill the current sub-view from the loaded data.
    fn rebuild(&mut self) {
        let d = &self.data;
        match self.sub {
            0 => self.table.set_rows(
                d.accounts
                    .iter()
                    .filter(|a| self.all || a.human)
                    .map(|a| {
                        // an empty password field lets anyone in without one: red
                        let pc: Color = match a.password.as_str() {
                            "EMPTY" => RED,
                            "locked" | "disabled" => YELLOW,
                            "set" => GREEN,
                            _ => DIM,
                        };
                        TRow::new(a.name.clone(), vec![a.name.clone(), a.uid.to_string(), a.password.clone(), a.shell.clone(), a.groups.join(","), a.home.clone(), a.gecos.clone()])
                            .color(2, pc)
                            .color(0, if a.uid == 0 { RED } else if a.human { FG } else { DIM })
                    })
                    .collect(),
            ),
            1 => self.table.set_rows(
                d.groups
                    .iter()
                    .filter(|g| self.all || !g.note.is_empty() || !g.members.is_empty())
                    .map(|g| TRow::new(g.name.clone(), vec![g.name.clone(), g.gid.to_string(), g.members.join(", "), g.note.to_string()]).color(3, if g.note.contains("root") { RED } else { YELLOW }))
                    .collect(),
            ),
            5 => match &d.failed {
                Ok(v) => self.table.set_rows(v.iter().map(|f| TRow::new(f.source.clone(), vec![f.source.clone(), f.count.to_string(), f.users.join(", "), f.last.clone()]).color(1, if f.count > 20 { RED } else { YELLOW })).collect()),
                Err(e) => self.table.set_rows(vec![TRow::new("err", vec![e.clone()]).color(0, RED)]),
            },
            LOGIN => self.table.set_rows(
                login_files()
                    .into_iter()
                    .map(|(p, what)| {
                        let m = std::fs::metadata(&p).ok();
                        let size = m.as_ref().map_or("missing".into(), |m| crate::util::fmt_bytes(m.len()));
                        TRow::new(p.clone(), vec![p, size, what.to_string()]).color(1, if m.is_some() { FG } else { DIM })
                    })
                    .collect(),
            ),
            2 => self.text.set(crate::views::plain(&d.sudo, FG)),
            DIRECTORY => {
                let mut lines = crate::views::plain(&crate::sys::directory::describe(&d.dir), FG);
                let (bad, _) = crate::sys::directory::tls_problems(&d.dir);
                if !bad.is_empty() {
                    lines.push(ratatui::text::Line::from(""));
                    lines.push(heading("Needs attention"));
                    lines.extend(bad.iter().map(|b| ratatui::text::Line::from(ratatui::text::Span::styled(format!("  {b}"), fg(YELLOW)))));
                }
                lines.push(ratatui::text::Line::from(""));
                lines.push(ratatui::text::Line::from(ratatui::text::Span::styled("j joins an LDAP directory (SSSD) · x leaves one · l looks a user up · c clears SSSD's cache", fg(MUTED))));
                self.text.set(lines);
            }
            3 => {
                // a row per key; the key is the file and the fingerprint, so x knows which to remove
                let mut rows = Vec::new();
                for (user, path, text) in &d.ssh {
                    match text {
                        Ok(t) => {
                            for k in crate::sys::sshkeys::keys(t) {
                                let opt = if k.options.is_empty() { String::new() } else { crate::util::ellipsize(&k.options, 40) };
                                rows.push(
                                    TRow::new(format!("{path}\t{}", k.fingerprint), vec![user.clone(), k.kind.trim_end_matches("@openssh.com").to_string(), k.fingerprint.clone(), crate::util::sanitize(&k.comment), crate::util::sanitize(&opt), path.clone()])
                                        .color(0, if user == "root" { RED } else { FG })
                                        .color(4, YELLOW),
                                );
                            }
                        }
                        Err(e) => rows.push(TRow::new(format!("err\t{path}"), vec![user.clone(), String::new(), e.clone(), String::new(), String::new(), path.clone()]).color(2, YELLOW)),
                    }
                }
                self.table.set_rows(rows);
            }
            _ => self.text.set(crate::views::plain(&d.last, FG)),
        }
    }

    /// Offer to lock or unlock the selected account's password (`usermod -L` puts a ! in front
    /// of the hash, -U takes it off; usermod(8)). Locking root is refused here: the Security
    /// section's fix first checks another admin can log in.
    fn lock(&self, lock: bool, sh: &Shared) -> Act {
        if self.sub != 0 {
            return Act::None;
        }
        let Some(r) = self.table.selected() else { return Act::None };
        let user = r.key.clone();
        if user == "root" && lock {
            return Act::warn("lock root from the Security section instead (it checks that another admin can log in)");
        }
        Act::plan(manage::lock_plan(&Ctx::system(sh.distro.family), &user, lock))
    }
}

impl View for Users {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Users"
    }

    /// Load accounts, keys, groups, sudo rules and logins in the background.
    fn activate(&mut self, sh: &Shared) {
        let fam = sh.distro.family;
        self.loader.start(move || {
            let accounts = users::accounts();
            // root's and each person's ~/.ssh/authorized_keys (and the older authorized_keys2)
            let mut ssh = Vec::new();
            for a in accounts.iter().filter(|a| a.human || a.uid == 0) {
                for name in ["authorized_keys", "authorized_keys2"] {
                    let path = format!("{}/.ssh/{name}", a.home.trim_end_matches('/'));
                    match std::fs::read_to_string(&path) {
                        Ok(t) => ssh.push((a.name.clone(), path, Ok(t))),
                        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => ssh.push((a.name.clone(), path, Err("can't be read: root needed".to_string()))),
                        Err(_) => {}
                    }
                }
            }
            Data { groups: users::groups(), sudo: users::sudoers(), last: users::last_logins(), failed: users::failed_logins(), accounts, ssh, dir: crate::sys::directory::read(&Ctx::system(fam)) }
        });
    }

    /// Take in a finished load.
    fn poll(&mut self, _sh: &Shared) {
        if let Some(d) = self.loader.poll() {
            self.data = d;
            self.rebuild();
        }
    }

    /// The sub-view tabs (with a note when root would show more) and the current table or text.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let body = area;
        let title = if self.loader.busy() { format!("{} {}", SUBS[self.sub], spinner()) } else { SUBS[self.sub].to_string() };
        match self.sub {
            0 => self.table.render(
                f,
                body,
                &title,
                &["USER", "UID", "PASSWORD", "SHELL", "GROUPS", "HOME", "NAME"],
                &[Constraint::Length(16), Constraint::Length(7), Constraint::Length(12), Constraint::Length(18), Constraint::Min(16), Constraint::Length(20), Constraint::Length(18)],
                true,
            ),
            1 => self.table.render(f, body, &title, &["GROUP", "GID", "MEMBERS", "WHY IT MATTERS"], &[Constraint::Length(18), Constraint::Length(7), Constraint::Min(20), Constraint::Length(48)], true),
            3 => self.table.render(
                f,
                body,
                &format!("{title} (who may log in with which key)"),
                &["USER", "TYPE", "FINGERPRINT", "COMMENT", "OPTIONS", "FILE"],
                &[Constraint::Length(14), Constraint::Length(20), Constraint::Length(52), Constraint::Length(24), Constraint::Length(24), Constraint::Min(20)],
                true,
            ),
            LOGIN => self.table.render(f, body, "What every login reads (Enter: show · e: edit · n: new limits or profile.d file)", &["FILE", "SIZE", "WHAT IT IS FOR"], &[Constraint::Length(40), Constraint::Length(10), Constraint::Min(30)], true),
            5 => self.table.render(f, body, &format!("{title} (SSH, last 24 hours)"), &["SOURCE", "ATTEMPTS", "USERS TRIED", "LAST"], &[Constraint::Length(40), Constraint::Length(9), Constraint::Min(20), Constraint::Length(26)], true),
            _ => self.text.render(f, body, &title, true),
        }
    }

    /// A submitted form: a new user or group, or the selected account's groups or shell.
    fn form(&mut self, tag: &str, v: Vec<String>, sh: &Shared) -> Result<Act, String> {
        let ctx = Ctx::system(sh.distro.family);
        let get = |i: usize| v.get(i).cloned().unwrap_or_default();
        let plan = match tag {
            "user" => {
                let admin = match get(4).to_ascii_lowercase().as_str() {
                    "yes" | "y" => true,
                    "no" | "n" | "" => false,
                    a => return Err(format!("Admin is yes or no, not {a:?}")),
                };
                manage::add_user(&ctx, &get(0), &get(1), &get(2), &get(3), admin)
            }
            "group" => manage::add_group(&ctx, &get(0)),
            "groups" => manage::set_groups(&ctx, &self.target, &get(0)),
            "shell" => manage::set_shell(&ctx, &self.target, &get(0)),
            "aging" => {
                use crate::sys::aging;
                let user = self.target.clone();
                let cur = aging::parse(&crate::util::read("/etc/shadow"), &user).ok_or("/etc/shadow has no line for this account")?;
                let num = |i: usize, what: &str| -> Result<Option<i64>, String> {
                    let t = get(i);
                    if t.trim().is_empty() { Ok(None) } else { t.trim().parse::<i64>().map(Some).map_err(|_| format!("{what}: a number of days, or empty")) }
                };
                let expire = match get(4).trim() {
                    "" => None,
                    d => Some(aging::date_to_day(d).ok_or("Expires: a date as YYYY-MM-DD, or empty for never")?),
                };
                let new = aging::Aging { last: cur.last, min: num(0, "Min days")?, max: num(1, "Max days")?.or(Some(99999)), warn: num(2, "Warn days")?, inactive: num(3, "Inactive days")?, expire };
                // the form's empty "no limit" is 99999 in the file; compare like with like
                let cur_cmp = aging::Aging { max: cur.max.or(Some(99999)), ..cur.clone() };
                let force = get(5) == "yes" && cur.last != Some(0);
                let today = (crate::util::now_epoch() / 86_400) as i64;
                let me = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
                aging::plan(&user, &cur_cmp, &new, force, today, &me)
            }
            "loginfile" => {
                let name = get(1).trim().to_string();
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                    return Err("Name: letters, digits, - and _".into());
                }
                let (path, tmpl) = if get(0) == "limits" {
                    (format!("/etc/security/limits.d/{name}.conf"), "# limits.conf(5): DOMAIN TYPE ITEM VALUE (applies at the next login)
# @developers  soft  nofile  65536
# *            hard  core    0
")
                } else {
                    (format!("/etc/profile.d/{name}.sh"), "# Run by login shells (sh, bash) for every user
# export EDITOR=vim
")
                };
                if std::path::Path::new(&path).exists() {
                    return Err(format!("{path} already exists: e edits it"));
                }
                return Ok(Act::Edit { path, initial: Some(tmpl.into()) });
            }
            "ldap-join" => {
                use crate::sys::directory;
                let j = directory::join(&self.data.dir, &get(0), &get(1), &get(2), &get(3), &get(4), directory::JoinOpts { mkhomedir: get(5) == "yes", cache_credentials: get(6) == "yes" })?;
                directory::join_plan(&ctx, &self.data.dir, &j, crate::util::systemd_timer())
            }
            "ldap-leave" => crate::sys::directory::leave_plan(&ctx, &self.data.dir, &get(0), crate::util::systemd_timer()),
            "ldap-lookup" => {
                let lines = crate::sys::directory::lookup(&ctx, &get(0))?;
                return Ok(Act::Detail(format!("Look up {}", get(0).trim()), crate::views::plain(&lines, FG)));
            }
            "sshkey" => {
                use crate::sys::sshkeys;
                let user = get(0).trim().to_string();
                let (uid, gid, home) = sshkeys::owner(&user).ok_or_else(|| format!("no account named {user:?}"))?;
                let existing = std::fs::read_to_string(sshkeys::path_for(&home)).ok();
                sshkeys::add_plan(&user, uid, gid, &home, existing.as_deref(), get(1).trim())
            }
            _ => return Ok(Act::None),
        }?;
        Ok(Act::Confirm(plan))
    }

    /// v switches sub-view, a shows all, L/U lock and unlock, n adds a user or group, x deletes
    /// one, g and s change an account's groups and shell.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        match k.code {
            KeyCode::Char('a') if self.sub <= 1 => {
                self.all = !self.all;
                self.rebuild();
                Act::None
            }
            // sudo rules: /etc/sudoers in the editor; visudo -c checks it before it counts
            KeyCode::Char('e') if self.sub == 2 => Act::Edit { path: "/etc/sudoers".into(), initial: None },
            KeyCode::Char('n') if self.sub == 3 => {
                // for the selected row's account, else the person who ran sudo, else root
                let who = self.table.selected().map(|r| r.cells[0].clone()).filter(|u| !u.is_empty()).or_else(|| std::env::var("SUDO_USER").ok()).unwrap_or_else(|| "root".into());
                let people: Vec<String> = self.data.accounts.iter().filter(|a| a.human || a.uid == 0).map(|a| a.name.clone()).collect();
                let acct = if people.len() <= 10 { Field::choice("Account", &who, &people.iter().map(String::as_str).collect::<Vec<_>>(), "the account the key logs in as") } else { Field::new("Account", who, "the account the key logs in as") };
                Act::Form { title: " Add an SSH key ".into(), tag: "sshkey", fields: vec![acct, Field::new("Public key", "", "paste one line from the .pub file: ssh-ed25519 AAAA... comment (options such as from=\"10.0.0.0/8\" may go first)")] }
            }
            KeyCode::Char('x') if self.sub == 3 => {
                let Some(r) = self.table.selected() else { return Act::None };
                let Some((path, fp)) = r.key.split_once('\t').filter(|(p, _)| *p != "err") else { return Act::None };
                let user = r.cells[0].clone();
                let text = match std::fs::read_to_string(path) {
                    Ok(t) => t,
                    Err(e) => return Act::warn(format!("{path}: {e}")),
                };
                Act::plan(crate::sys::sshkeys::remove_plan(&user, path, &text, fp, crate::sys::sshkeys::session_key().as_deref()))
            }
            KeyCode::Char('b') if self.sub == 5 => {
                if !crate::util::which("fail2ban-client") {
                    return Act::info("fail2ban isn't installed: nothing bans addresses after failed logins here");
                }
                let mut lines = Vec::new();
                for (jail, ips) in crate::sys::diag::bans() {
                    lines.push(heading(&format!("{jail}: {} banned", ips.len())));
                    lines.extend(ips.iter().map(|ip| ratatui::text::Line::from(format!("  {ip}"))));
                }
                if lines.is_empty() {
                    lines.push(ratatui::text::Line::from("fail2ban answers no jails (is it running? systemctl status fail2ban)"));
                }
                Act::Detail("fail2ban bans".into(), lines)
            }
            KeyCode::Char('u') if self.sub == 5 => {
                let Some(ip) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                let jails: Vec<String> = crate::sys::diag::bans().into_iter().filter(|(_, b)| b.contains(&ip)).map(|(j, _)| j).collect();
                if jails.is_empty() {
                    return Act::info(format!("{ip} isn't banned by fail2ban"));
                }
                let mut plan: Option<crate::engine::Plan> = None;
                for j in &jails {
                    match crate::sys::diag::unban_plan(j, &ip) {
                        Ok(p) => match &mut plan {
                            Some(all) => all.steps.extend(p.steps),
                            None => plan = Some(p),
                        },
                        Err(e) => return Act::warn(e),
                    }
                }
                let mut p = plan.unwrap_or_default();
                p.title = format!("Unban {ip} ({})", jails.join(", "));
                Act::Confirm(p)
            }
            KeyCode::Enter if self.sub == LOGIN => {
                let Some(p) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                match std::fs::read_to_string(&p) {
                    Ok(t) => Act::Detail(p, crate::views::plain(&t.lines().map(crate::util::sanitize).collect::<Vec<_>>(), FG)),
                    Err(e) => Act::info(format!("{p}: {e} (e creates it)")),
                }
            }
            KeyCode::Char('e') if self.sub == LOGIN => {
                let Some(p) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                let exists = std::path::Path::new(&p).exists();
                Act::Edit { path: p, initial: if exists { None } else { Some(String::new()) } }
            }
            KeyCode::Char('n') if self.sub == LOGIN => Act::Form {
                title: " New login file ".into(),
                tag: "loginfile",
                fields: vec![Field::choice("Kind", "limits", &["limits", "profile.d"], "limits: /etc/security/limits.d/NAME.conf; profile.d: /etc/profile.d/NAME.sh"), Field::new("Name", "", "letters, digits, - and _")],
            },
            KeyCode::Char('f') if self.sub == 3 => {
                let Some(user) = self.table.selected().map(|r| r.cells[0].clone()) else { return Act::None };
                match crate::sys::sshkeys::owner(&user) {
                    Some((uid, gid, home)) => Act::Confirm(crate::sys::sshkeys::fix_plan(&user, uid, gid, &home)),
                    None => Act::warn(format!("no account named {user}")),
                }
            }
            KeyCode::Char('p') if self.sub == 0 => match self.table.selected().map(|r| r.key.clone()) {
                Some(user) => Act::Confirm(crate::sys::aging::password_plan(&user)),
                None => Act::None,
            },
            KeyCode::Char('F') if self.sub == 0 => match self.table.selected().map(|r| r.key.clone()) {
                Some(user) if crate::util::which("faillock") => Act::Confirm(crate::sys::aging::faillock_plan(&user)),
                Some(_) => Act::warn("faillock isn't installed (pam_faillock isn't in use here)"),
                None => Act::None,
            },
            KeyCode::Char('e') if self.sub == 0 => {
                use crate::sys::aging;
                let Some(user) = self.table.selected().map(|r| r.key.clone()) else { return Act::None };
                let Some(a) = aging::parse(&crate::util::read("/etc/shadow"), &user) else { return Act::warn("/etc/shadow can't be read (root needed) or has no line for this account") };
                let n = |x: Option<i64>| x.filter(|v| *v >= 0).map(|v| v.to_string()).unwrap_or_default();
                let last = match a.last {
                    Some(0) => "must change at the next login".to_string(),
                    Some(d) => format!("last changed {}", aging::day_to_date(d)),
                    None => "never changed".to_string(),
                };
                self.target = user.clone();
                Act::Form {
                    title: format!(" Password aging of {user} "),
                    tag: "aging",
                    fields: vec![
                        Field::new("Min days", n(a.min), &format!("days before it may be changed again ({last})")),
                        Field::new("Max days", if a.max == Some(99999) { String::new() } else { n(a.max) }, "days a password lasts; empty for no limit"),
                        Field::new("Warn days", n(a.warn), "days of warning before it expires"),
                        Field::new("Inactive days", n(a.inactive), "days after it expires before the account locks; empty for never"),
                        Field::new("Expires", a.expire.filter(|e| *e >= 0).map(aging::day_to_date).unwrap_or_default(), "the date the account stops working, YYYY-MM-DD; empty for never"),
                        Field::check("Change at login", a.last == Some(0), "make the next login choose a new password"),
                    ],
                }
            }
            KeyCode::Char('j') if self.sub == DIRECTORY => Act::Form {
                title: " Join an LDAP directory (SSSD) ".into(),
                tag: "ldap-join",
                fields: vec![
                    Field::new("Server", "", "the LDAP server's host name or address (host:port, or an ldap:// or ldaps:// URI)"),
                    Field::new("Search base", "", "where users and groups are: dc=example,dc=org"),
                    Field::choice("TLS", "starttls", &["starttls", "ldaps", "none"], "starttls: ldap:// then TLS; ldaps: TLS from the start; none: lookups only, in the clear (SSSD refuses logins without TLS)"),
                    Field::new("CA certificate", "", "the file of the CA that signed the server's certificate; empty for the system's trust store"),
                    Field::new("Domain name", "", "SSSD's name for it; empty: made from the search base (example.org)"),
                    Field::check("Home directories", true, "make a directory user's home directory at their first login"),
                    Field::check("Offline logins", true, "cache credentials, so users can log in while the server is away"),
                ],
            },
            KeyCode::Char('x') if self.sub == DIRECTORY => {
                let names: Vec<String> = self.data.dir.domains.iter().map(|d| d.name.clone()).collect();
                if names.is_empty() {
                    return Act::info(if self.data.dir.conf_exists && !self.data.dir.conf_readable { "sssd.conf is root's only: run as root" } else { "SSSD has no domain to leave" });
                }
                let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                Act::Form { title: " Leave a directory ".into(), tag: "ldap-leave", fields: vec![Field::choice("Domain", refs[0], &refs, "the SSSD domain to remove; its users can't log in afterwards")] }
            }
            KeyCode::Char('l') if self.sub == DIRECTORY => Act::Form { title: " Look a user up ".into(), tag: "ldap-lookup", fields: vec![Field::new("User", "", "a user name: getent passwd and id, the way logins see it")] },
            KeyCode::Char('c') if self.sub == DIRECTORY => {
                if !crate::util::which("sss_cache") {
                    return Act::info("SSSD isn't installed: there is no cache to clear");
                }
                Act::Confirm(crate::sys::directory::flush_plan())
            }
            KeyCode::Char('L') => self.lock(true, sh),
            KeyCode::Char('U') => self.lock(false, sh),
            KeyCode::Char('n') if self.sub == 0 => {
                let ctx = Ctx::system(sh.distro.family);
                Act::Form {
                    title: " New user ".into(),
                    tag: "user",
                    fields: vec![
                        Field::new("Name", "", "lower-case letters, digits, _ and -"),
                        Field::new("Full name", "", "optional"),
                        {
                            let shells = manage::shells(&ctx);
                            Field::choice("Shell", "/bin/bash", &shells.iter().map(String::as_str).collect::<Vec<_>>(), "the login shell")
                        },
                        Field::new("Groups", "", "extra groups, comma-separated (optional)"),
                        Field::check("Admin", false, &format!("may use sudo (group {})", manage::admin_group(&ctx))),
                    ],
                }
            }
            KeyCode::Char('n') if self.sub == 1 => Act::Form { title: " New group ".into(), tag: "group", fields: vec![Field::new("Name", "", "lower-case letters, digits, _ and -")] },
            KeyCode::Char('x') if self.sub <= 1 => match self.table.selected().map(|r| r.key.clone()) {
                Some(name) => {
                    let ctx = Ctx::system(sh.distro.family);
                    Act::plan(if self.sub == 0 { manage::delete_user(&ctx, &name) } else { manage::delete_group(&ctx, &name) })
                }
                None => Act::None,
            },
            KeyCode::Char('g') | KeyCode::Char('s') if self.sub == 0 => match self.table.selected().map(|r| r.key.clone()) {
                Some(name) => {
                    let ctx = Ctx::system(sh.distro.family);
                    self.target = name.clone();
                    if k.code == KeyCode::Char('g') {
                        Act::Form { title: format!(" Groups of {name} "), tag: "groups", fields: vec![Field::new("Groups", manage::groups_of(&ctx, &name).join(", "), "every supplementary group, comma-separated; empty for none")] }
                    } else {
                        let cur = self.data.accounts.iter().find(|a| a.name == name).map(|a| a.shell.clone()).unwrap_or_default();
                        Act::Form { title: format!(" Shell of {name} "), tag: "shell", fields: vec![Field::new("Shell", cur, &format!("one of {} (or a nologin shell)", manage::shells(&ctx).join(" ")))] }
                    }
                }
                None => Act::None,
            },
            code => {
                if self.is_table() {
                    self.table.nav(code);
                } else {
                    self.text.nav(code);
                }
                Act::None
            }
        }
    }

    /// The tabs.
    fn tabs(&self) -> &'static [&'static str] {
        &SUBS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.sub
    }

    /// Show tab `i`.
    fn set_tab(&mut self, i: usize, _sh: &Shared) -> Act {
        self.sub = i;
        self.table = TableView::default();
        self.text = TextPane::default();
        self.rebuild();
        Act::None
    }

    /// What needs root.
    fn tab_note(&self, sh: &Shared) -> String {
        if !sh.is_root && matches!(self.sub, 0 | 2 | 3) {
            "root shows password state, sudoers and every key".to_string()
        } else if !sh.is_root && self.sub == DIRECTORY {
            "sssd.conf is root's only".to_string()
        } else {
            String::new()
        }
    }

    /// The editor closed on a file this section shows: write it, check it, reload.
    fn edited(&mut self, path: &str, content: String, existed: bool, _sh: &Shared) -> Act {
        Act::Confirm(crate::sys::confedit::plan(path, &content, existed))
    }

    /// Toggles and buttons for the toolbar.
    fn chips(&self) -> Vec<Chip> {
        match self.sub {
            0 => vec![Chip::new("Include system accounts", KeyCode::Char('a'), self.all)],
            1 => vec![Chip::new("Include system groups", KeyCode::Char('a'), self.all)],
            2 => vec![Chip::button("✎ Edit /etc/sudoers (e)", KeyCode::Char('e'))],
            DIRECTORY => vec![Chip::button("+ Join a directory… (j)", KeyCode::Char('j')), Chip::button("✕ Leave… (x)", KeyCode::Char('x')), Chip::button("🔍 Look up a user… (l)", KeyCode::Char('l')), Chip::button("↻ Clear cache (c)", KeyCode::Char('c'))],
            _ => Vec::new(),
        }
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            0 => vec![("n", "new"), ("x", "delete"), ("p", "password"), ("e", "aging, expiry"), ("g", "groups"), ("s", "shell"), ("L/U", "lock/unlock"), ("F", "reset failed logins"), ("a", "all/people")],
            1 => vec![("n", "new group"), ("x", "delete"), ("a", "all")],
            2 => vec![("e", "edit /etc/sudoers")],
            3 => vec![("n", "add a key"), ("x", "remove"), ("f", "fix permissions")],
            LOGIN => vec![("Enter", "show"), ("e", "edit"), ("n", "new limits or profile.d file")],
            5 => vec![("b", "fail2ban bans"), ("u", "unban this address")],
            DIRECTORY => vec![("j", "join an LDAP directory"), ("x", "leave"), ("l", "look a user up"), ("c", "clear SSSD's cache")],
            _ => vec![],
        }
    }

    /// The table, for the / filter, in the table sub-views.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.is_table() { Some(&mut self.table) } else { None }
    }
}
