//! Users and authentication: accounts, privileged groups, sudo rules, SSH keys, logins and
//! failed SSH logins. Accounts can be added, deleted, locked and unlocked, their groups and
//! shell changed; groups added and deleted.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Color;

use crate::app::{Act, Field, Loader, Shared, View};
use crate::security::Ctx;
use crate::sys::manage;
use crate::engine::{Plan, Step};
use crate::sys::users::{self, Account, Failed, Group, KeyFile};
use crate::ui::*;

/// The sub-views, cycled with v.
const SUBS: [&str; 6] = ["Accounts", "Groups", "sudo rules", "SSH keys", "Recent logins", "Failed logins"];

/// Everything the section shows, loaded together in the background.
struct Data {
    /// Accounts from /etc/passwd, with password state from /etc/shadow when readable.
    accounts: Vec<Account>,
    /// Groups, with a note for the privileged ones.
    groups: Vec<Group>,
    /// The sudo rules in effect, as lines.
    sudo: Vec<String>,
    /// Each account's authorized_keys file and its keys.
    keys: Vec<KeyFile>,
    /// Recent logins, as lines.
    last: Vec<String>,
    /// Failed SSH logins in the last 24 hours per source, or why they can't be read.
    failed: Result<Vec<Failed>, String>,
}

impl Default for Data {
    /// Nothing loaded yet (failed logins start as an empty Ok).
    fn default() -> Self {
        Data { accounts: vec![], groups: vec![], sudo: vec![], keys: vec![], last: vec![], failed: Ok(vec![]) }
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
        matches!(self.sub, 0 | 1 | 5)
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
            2 => self.text.set(crate::views::plain(&d.sudo, FG)),
            3 => {
                let mut lines = Vec::new();
                for k in &d.keys {
                    lines.push(heading(&format!("{}  ({})", k.user, k.path)));
                    if let Some(e) = &k.error {
                        lines.push(ratatui::text::Line::from(ratatui::text::Span::styled(format!("  {e}"), fg(YELLOW))));
                    }
                    lines.extend(k.keys.iter().map(|l| ratatui::text::Line::from(ratatui::text::Span::styled(format!("  {l}"), fg(FG)))));
                }
                if lines.is_empty() {
                    lines.push(ratatui::text::Line::from("no authorized_keys files found"));
                }
                self.text.set(lines);
            }
            _ => self.text.set(crate::views::plain(&d.last, FG)),
        }
    }

    /// Offer to lock or unlock the selected account's password (`usermod -L` puts a ! in front
    /// of the hash, -U takes it off; usermod(8)). Locking root is refused here: the Security
    /// section's fix first checks another admin can log in.
    fn lock(&self, lock: bool) -> Act {
        if self.sub != 0 {
            return Act::None;
        }
        let Some(r) = self.table.selected() else { return Act::None };
        let user = r.key.clone();
        if user == "root" && lock {
            return Act::warn("lock root from the Security section instead (it checks that another admin can log in)");
        }
        let (a, b) = if lock { ("-L", "-U") } else { ("-U", "-L") };
        let mut plan = Plan::new(format!("{} the password of {user}", if lock { "Lock" } else { "Unlock" }), "users").step(Step::run_undo(&["usermod", a, "--", &user], &["usermod", b, "--", &user]));
        if lock {
            plan.notes.push("locking blocks password logins only; SSH keys keep working (expire the account with chage -E0 to block those)".into());
        }
        Act::Confirm(plan)
    }
}

impl View for Users {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Users"
    }

    /// Load accounts, keys, groups, sudo rules and logins in the background.
    fn activate(&mut self, _sh: &Shared) {
        self.loader.start(|| {
            let accounts = users::accounts();
            Data { keys: users::authorized_keys(&accounts), groups: users::groups(), sudo: users::sudoers(), last: users::last_logins(), failed: users::failed_logins(), accounts }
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
            KeyCode::Char('L') => self.lock(true),
            KeyCode::Char('U') => self.lock(false),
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
        if !sh.is_root && matches!(self.sub, 0 | 2 | 3) { "root shows password state, sudoers and every key".to_string() } else { String::new() }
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
            _ => Vec::new(),
        }
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            0 => vec![("n", "new"), ("x", "delete"), ("g", "groups"), ("s", "shell"), ("L/U", "lock/unlock"), ("a", "all/people")],
            1 => vec![("n", "new group"), ("x", "delete"), ("a", "all")],
            2 => vec![("e", "edit /etc/sudoers")],
            _ => vec![],
        }
    }

    /// The table, for the / filter, in the table sub-views.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.is_table() { Some(&mut self.table) } else { None }
    }
}
