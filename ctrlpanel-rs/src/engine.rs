// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The change engine. Every write the program makes, from restarting a service to a
//! hardening fix, is a [`Plan`] of [`Step`]s:
//!
//! 1. preview: the exact commands, a diff for every file, and the risk notes;
//! 2. apply: each step backs up what it touches, then acts; if any step (or a validation
//!    `Check`, or a reload in `after`) fails, the completed steps are undone in reverse;
//! 3. record: an undo manifest in `/var/lib/ctrlpanel/changes/<id>/` plus an audit line in
//!    changes.log and the journal (`logger -t ctrlpanel`), so a change can be rolled back
//!    later from the Security view or with `ctrlpanel rollback <id>`.
//!
//! One change at a time: apply and rollback hold a lock. The manifest is saved before every
//! step, naming the step in progress, so a change cut off part-way (process killed, power
//! lost) shows up in the history as interrupted and can still be rolled back. While a change
//! is applied, a hang-up (the SSH session dropping) doesn't stop it half-way, and Ctrl-C stops
//! it between steps and rolls back what was done.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fsys::{Labels, Root};
use crate::sys::fileperm::Privileges;
use crate::sys::manage::merge;
use crate::util::{actor, compact_utc, iso_utc, now_epoch, run_owned, which};

/// Which of a file's edits are a change's own, for a rollback after others have edited it too.
mod edits;

/// One action in a [`Plan`]. Each kind knows how to describe itself in the preview, how to
/// apply itself, and what to record so that a rollback can reverse it (an [`Undo`]). Paths are
/// absolute paths in the managed system and go through [`Root::p`], so the unit tests can run
/// whole plans inside a temporary directory.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum Step {
    /// Atomically write a text file; the old content is backed up. `mode` applies to new files.
    Write {
        /// The file's absolute path.
        path: String,
        /// The whole new content.
        content: String,
        /// The permission bits for a new file (an existing one keeps its own).
        mode: u32,
    },
    /// Remove a file, keeping a backup.
    Remove {
        /// The file's absolute path.
        path: String,
    },
    /// Save a file that a later step's tool rewrites itself (useradd, userdel and friends edit
    /// /etc/passwd and /etc/shadow): rollback puts the saved copy back, or removes the file if
    /// there was none. Nothing is written.
    Snapshot {
        /// The file's absolute path.
        path: String,
    },
    /// The same, for a file whose command has an undo of its own that reverses the change, but
    /// not byte for byte (grubby puts a parameter it removed back at the end of the line). The
    /// file's contents after the change are recorded too: a rollback puts the saved copy back
    /// (or removes a file the command created) only while the file is exactly as the change left
    /// it. Edited or removed since (another change, a kernel uninstalled), the command's undo
    /// stands, and later edits aren't thrown away.
    SnapshotExact {
        /// The file's absolute path.
        path: String,
    },
    /// Save a file with a line for each account or group (/etc/passwd, /etc/shadow, /etc/group...),
    /// which a later step's tool rewrites for one of them: that step's undo. A rollback takes the change
    /// to that one back, field by field, and leaves alone what somebody changed since and everybody
    /// else ([`crate::sys::manage::merge`]); it does nothing at all when the account no longer fits: the
    /// name or its ID is somebody else's now. A file without such lines (Samba's password database) is put
    /// back whole, and only while it is as the change left it.
    SnapshotLines {
        /// The file's absolute path.
        path: String,
        /// The account, or with `group` the group.
        name: String,
        /// `name` is a group's.
        group: bool,
    },
    /// Delete a file for good (clean-up). Not reversible.
    Delete {
        /// The file's absolute path.
        path: String,
    },
    /// Change a file's permission bits; the old mode is recorded.
    Chmod {
        /// The file's absolute path.
        path: String,
        /// The new permission bits (0o644...).
        mode: u32,
    },
    /// Change a file's owner and group (numeric ids); the old ones are recorded.
    Chown {
        /// The file's absolute path.
        path: String,
        /// The new owner's user ID.
        uid: u32,
        /// The new group ID.
        gid: u32,
    },
    /// Set a kernel parameter at runtime via /proc/sys; the old value is recorded.
    Sysctl {
        /// The parameter, dotted (kernel.kptr_restrict).
        key: String,
        /// The value to write.
        value: String,
    },
    /// Run a command. `undo`, if given, reverses it during rollback.
    Run {
        /// The command and its arguments (no shell).
        argv: Vec<String>,
        /// The command that reverses it; None: the step is recorded as one-way.
        undo: Option<Vec<String>>,
    },
    /// Validation: a non-zero exit aborts the plan and rolls back what was done.
    Check {
        /// The command and its arguments (no shell).
        argv: Vec<String>,
    },
    /// Verification: the command must print a line equal to `expect` (case-insensitive),
    /// e.g. `sshd -T` reporting the effective value after a config change.
    Verify {
        /// The command and its arguments (no shell).
        argv: Vec<String>,
        /// The line it must print (compared trimmed, ignoring case).
        expect: String,
    },
    /// Create a directory if it is missing; rollback removes it again only if it is empty.
    Mkdir {
        /// The directory's absolute path (missing parents are created too).
        path: String,
        /// The permission bits it is created with.
        mode: u32,
    },
    /// Create a symbolic link (e.g. `/etc/modules-load.d/x.conf -> /dev/null` to disable a
    /// vendor file). Refuses if something already exists at `path`.
    Symlink {
        /// Where the link goes (absolute).
        path: String,
        /// What it points to.
        target: String,
    },
    /// Remove a symbolic link, remembering its target so rollback can recreate it.
    Unlink {
        /// The link's absolute path.
        path: String,
    },
    /// Rename a file within the same file system (e.g. `foo.sh` to `foo.sh.ctrlpanel-off`, which
    /// /etc/profile no longer sources). Refuses if `to` exists; rollback renames it back. The
    /// inode moves, so owner, mode and content are kept, binary files included.
    Rename {
        /// The file's path now.
        from: String,
        /// Its new path, which must not exist.
        to: String,
    },
    /// A safety net started before a risky change (e.g. a timer that undoes a firewall change
    /// on its own); nothing to undo, and a failure aborts the plan.
    Guard {
        /// The command and its arguments (no shell).
        argv: Vec<String>,
    },
    /// `start` is the process start time (clock ticks after boot) seen when the plan was
    /// made; if the PID now belongs to a different process the signal isn't sent.
    Signal {
        /// The process to signal.
        pid: i32,
        /// The signal number (15 is SIGTERM, 9 SIGKILL, 1 SIGHUP; see signal(7)).
        sig: i32,
        /// The process's command name, for the preview and the record.
        label: String,
        /// Missing in serialized input means 0, which skips the start-time check.
        #[serde(default)]
        start: u64,
    },
    /// Send one command line to a local unix control socket (HAProxy's stats socket at level
    /// admin) and read its reply: any reply text is an error message, nothing means done.
    /// `undo`, if given, is sent on rollback.
    Socket {
        /// The socket's absolute path.
        path: String,
        /// The command line.
        send: String,
        /// The command that reverses it; None: one-way.
        undo: Option<String>,
    },
}

/// What a check that is a script of ctrlpanel's own looks for, in words: `sh -c SCRIPT NAME`, where NAME
/// (the script's $0) is more than one word.
fn check_name(argv: &[String]) -> Option<&str> {
    match argv {
        [sh, c, _, name] if sh == "sh" && c == "-c" && name.contains(' ') => Some(name),
        _ => None,
    }
}

impl Step {
    /// A command with no inverse. It makes the plan only partly reversible (the preview says so);
    /// reloads that should also run after a rollback belong in [`Plan::after`] instead.
    pub fn run(argv: &[&str]) -> Step {
        Step::Run { argv: owned(argv), undo: None }
    }

    /// A command and the command that reverses it, e.g. `systemctl enable --now x.timer` and
    /// `systemctl disable --now x.timer`.
    pub fn run_undo(argv: &[&str], undo: &[&str]) -> Step {
        Step::Run { argv: owned(argv), undo: Some(owned(undo)) }
    }

    /// A validation command such as `visudo -c` or `netplan generate`: a non-zero exit rolls back
    /// every step before it, so a broken configuration is never left in place.
    pub fn check(argv: &[&str]) -> Step {
        Step::Check { argv: owned(argv) }
    }

    /// Whether a rollback can reverse this step. A deletion and a signal can't be undone, and a
    /// command only when it came with an inverse; every other kind records what it replaced.
    fn reversible(&self) -> bool {
        match self {
            Step::Delete { .. } | Step::Signal { .. } => false,
            Step::Run { undo, .. } => undo.is_some(),
            Step::Socket { undo, .. } => undo.is_some(),
            _ => true,
        }
    }

    /// What a failure of this step says: the step, then why. A script of the panel's own says the reason
    /// itself, and its text, a line or two of shell or awk, would only stand in front of it.
    fn failed(&self, why: &str) -> String {
        if let Step::Run { argv, .. } | Step::Check { argv } | Step::Guard { argv } = self
            && let [sh, c, script, ..] = argv.as_slice()
            && matches!(sh.rsplit('/').next(), Some("sh" | "bash" | "awk"))
            && (c == "-c" && script.len() > 60 || c.len() > 60)
            && !why.contains("exit ")
        {
            return why.trim_start_matches("validation failed: ").to_string();
        }
        format!("{}: {why}", self.describe())
    }

    /// A one-line, shell-like description. The manifest's "step in progress", error messages and
    /// the audit log all use it.
    pub fn describe(&self) -> String {
        match self {
            Step::Write { path, .. } => format!("write {path}"),
            Step::Remove { path } | Step::Delete { path } => format!("remove {path}"),
            Step::Snapshot { path } | Step::SnapshotExact { path } | Step::SnapshotLines { path, .. } => format!("save {path}"),
            Step::Chmod { path, mode } => format!("chmod {mode:04o} {path}"),
            Step::Chown { path, uid, gid } => format!("chown {uid}:{gid} {path}"),
            Step::Sysctl { key, value } => format!("sysctl {key}={value}"),
            Step::Check { argv } if check_name(argv).is_some() => format!("check: {}", check_name(argv).unwrap_or("")),
            Step::Run { argv, .. } | Step::Check { argv } | Step::Guard { argv } => argv.join(" "),
            Step::Verify { argv, expect } => format!("{} reports \"{expect}\"", argv.join(" ")),
            Step::Mkdir { path, .. } => format!("mkdir {path}"),
            Step::Symlink { path, target } => format!("ln -s {target} {path}"),
            Step::Unlink { path } => format!("unlink {path}"),
            Step::Rename { from, to } => format!("mv {from} {to}"),
            Step::Signal { pid, sig, .. } => format!("kill -{sig} {pid}"),
            Step::Socket { path, send, .. } => format!("\"{send}\" to {path}"),
        }
    }
}

/// Turn a borrowed argument list into the owned form that steps store.
pub fn owned(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|s| s.to_string()).collect()
}

/// A change to the system: what it is called, the steps that make it, and what the preview
/// warns about. [`Engine::apply`] applies it as one unit: either every step (and every `after`
/// command) succeeds, or the completed steps are undone in reverse order.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Plan {
    /// What the change does, for the preview, the history and the audit log; the change id is
    /// made from it.
    pub title: String,
    /// Where the plan came from: a check id, a clean-up task, or a view.
    pub source: String,
    /// The actions, in order.
    pub steps: Vec<Step>,
    /// Commands run after a successful apply and again after a rollback (e.g. reloads).
    pub after: Vec<Vec<String>>,
    /// Risk and side-effect notes shown in the preview.
    pub notes: Vec<String>,
    /// Lockout guard: after applying, the change must be confirmed within `secs` or it is
    /// rolled back. `unit` is a transient systemd timer that reverts on its own if this
    /// session is cut off; confirming stops it.
    #[serde(default)]
    pub keep: Option<Keep>,
    /// Content hashes of the files the plan touches (for a file it deletes, which file it is), taken
    /// when it was previewed ([`Engine::snapshot`]); apply refuses to run if any of them changed since.
    #[serde(default)]
    pub base: Vec<(String, String)>,
    /// Running services that read the files this plan writes: once it is applied, the panel
    /// offers to restart them (a separate change, so saying no leaves the edit in place).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restart: Vec<String>,
    /// A command that needs the terminal (`passwd USER`), run once the plan is applied: the
    /// panel steps aside while it runs, so the panel never sees what is typed into it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub then_run: Vec<String>,
}

/// A lockout guard, see [`Plan::keep`]. It is stored in the change record too, so the history
/// can tell a confirmed change from one that its timer undid.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Keep {
    /// How long the person has to confirm, in seconds.
    pub secs: u64,
    /// The transient `.timer` unit (started with systemd-run) that reverts the change on its own;
    /// empty when systemd isn't running, which leaves only the countdown in this session.
    pub unit: String,
}

impl Plan {
    /// An empty plan; add to it with [`Plan::step`] and [`Plan::note`].
    pub fn new(title: impl Into<String>, source: impl Into<String>) -> Plan {
        Plan { title: title.into(), source: source.into(), ..Default::default() }
    }

    /// Append a step (builder style).
    pub fn step(mut self, s: Step) -> Plan {
        self.steps.push(s);
        self
    }

    /// Append a preview note. An empty one is dropped, so a caller can pass a note that only
    /// sometimes applies without checking it first.
    pub fn note(mut self, n: impl Into<String>) -> Plan {
        let n = n.into();
        if !n.is_empty() {
            self.notes.push(n);
        }
        self
    }

    /// True when every step can be undone; otherwise the preview warns, and the record says the
    /// change is only partly undoable.
    pub fn reversible(&self) -> bool {
        let lines = self.steps.iter().any(|s| matches!(s, Step::SnapshotLines { .. }));
        self.steps.iter().all(|s| s.reversible() || lines && matches!(s, Step::Run { .. }))
    }
}

/// The kind of a preview line. It picks the colour, in the TUI and in the command-line
/// preview alike: green additions, red removals, cyan commands, yellow warnings, dim context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pk {
    /// A heading or a plain statement ("edit /etc/x", "already up to date").
    Info,
    /// A command that will run, or an attribute change shown as one (`chmod 0600 /etc/x`).
    Cmd,
    /// A line the change adds to a file.
    Add,
    /// A line or a file the change removes.
    Del,
    /// Context: unchanged lines around an edit, folded-line markers, undo commands.
    Ctx,
    /// A risk or side effect to read before applying.
    Warn,
}

/// One line of a change preview.
#[derive(Clone, Debug)]
pub struct PreviewLine {
    /// How to colour it.
    pub kind: Pk,
    /// The text, already made safe for the terminal by `pl`.
    pub text: String,
}

/// Preview text is drawn on the terminal, and old file content can contain anything:
/// tabs are expanded and control characters neutralized.
fn pl(kind: Pk, text: impl Into<String>) -> PreviewLine {
    PreviewLine { kind, text: crate::util::sanitize(&text.into().replace('\t', "    ")) }
}

/// What a rollback has to do to reverse one completed step. The list is written to the
/// change's manifest before each following step starts, and at the end, so it outlives the
/// process that applied the change.
///
/// `File` covers writes, removals and snapshots: `existed` says whether the file was there
/// before; `backup` names the saved copy in the change directory (`<step number>.orig`);
/// `mode`, `uid` and `gid` are what it had then; `sha256_after` is the hash of what the change
/// left and `after` a copy of it, so that a rollback notices when the file was edited again
/// afterwards, and can take back this change's own lines alone.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Undo {
    /// Put a file back as it was, or remove it if the change created it (see above).
    File {
        /// The file's absolute path.
        path: String,
        /// Whether it was there before the step.
        existed: bool,
        /// The saved copy in the change directory (`<step number>.orig`); None when there was nothing to save.
        backup: Option<String>,
        /// Its permission bits before the step (0 when it didn't exist).
        mode: u32,
        /// Its owner's user ID before the step.
        uid: u32,
        /// Its group ID before the step.
        gid: u32,
        /// The hash of what the change left, hex, or "absent" where it left no file. Empty where that isn't
        /// known: a command's result in a change that was cut off, and in the records of 0.6.3 and older those
        /// of removals and snapshots.
        sha256_after: String,
        /// `Step::SnapshotExact`: `sha256_after` is filled in once the change is complete (the
        /// fingerprint: a hash, or "absent"), and a rollback restores only over exactly that.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        exact: bool,
        /// What the change left, in the change directory. None where there is no file, for one that is large or
        /// holds a private key or a password, and in the records of 0.6.3 and older.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
        /// The hash of what the step itself left, where a later step of the change made something else of the
        /// file: that one's undo, which runs first, can bring it back.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        sha256_step: String,
        /// Its SELinux context and ACL before the step, for when it is gone at the rollback. None in the
        /// records of 0.6.6 and older.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        labels: Labels,
    },
    /// Take a change to one account (or group) back out of a file: `Step::SnapshotLines`.
    Lines {
        /// The file's absolute path.
        path: String,
        /// The account, or with `group` the group.
        name: String,
        /// `name` is a group's.
        group: bool,
        /// The saved copy in the change directory.
        backup: String,
        /// The file there with its lines as the change left them; None while that isn't known: the change was
        /// cut off, or its command still runs in the terminal, or an older version made it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
        /// The whole file's fingerprint once the change was complete: of one without lines, and in the
        /// records of 0.6.2 and older.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        sha256_after: String,
        /// For a rollback: what `after` holds, or what the change is known to have left ([`Engine::settle`]).
        #[serde(skip)]
        left: Option<Vec<u8>>,
    },
    /// Restore a file's permission bits.
    Mode {
        /// The file's absolute path.
        path: String,
        /// The permission bits to put back.
        mode: u32,
    },
    /// Restore a file's owner and group.
    Owner {
        /// The file's absolute path.
        path: String,
        /// The owner's user ID to put back.
        uid: u32,
        /// The group ID to put back.
        gid: u32,
    },
    /// Give a program back the setuid and setgid bits and capabilities a change of owner or mode took.
    Privileges {
        /// The file's absolute path.
        path: String,
        /// What it had.
        of: Privileges,
    },
    /// Write a kernel parameter's old value back.
    Sysctl {
        /// The parameter, dotted.
        key: String,
        /// Its old value (tabs between numbers made spaces).
        value: String,
        /// What the step wrote (empty in records of 0.6.2 and earlier).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        set: String,
        /// The parameters it took with it, one for each interface, and what each was: the file under
        /// /proc/sys and the value.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        with: Vec<(String, String)>,
    },
    /// Run a step's inverse command.
    Run {
        /// The inverse command and its arguments.
        argv: Vec<String>,
    },
    /// Remove a directory this change created, if it is still empty.
    Rmdir {
        /// The directory's absolute path.
        path: String,
    },
    /// Remove a link this change created, if it still points where we left it.
    Unsymlink {
        /// The link's absolute path.
        path: String,
        /// Where the change made it point.
        target: String,
    },
    /// Recreate a link this change removed.
    Resymlink {
        /// The link's absolute path.
        path: String,
        /// Where it pointed.
        target: String,
    },
    /// Move a renamed file back (`from` is where it is now).
    Rename {
        /// Where the file is now (the step's `to`).
        from: String,
        /// Where it goes back to (the step's `from`).
        to: String,
    },
    /// A step that can't be undone (a deletion, a signal, a command without an inverse). It is
    /// kept so the history can say what was one-way.
    Irreversible {
        /// What was done, in words ("deleted /path", the command line).
        what: String,
    },
    /// Send a command to a control socket (the inverse of a [`Step::Socket`]).
    Socket {
        /// The socket's absolute path.
        path: String,
        /// The command line.
        send: String,
    },
}

/// One applied change, as saved in `/var/lib/ctrlpanel/changes/<id>/manifest.json` next to its
/// backups. It is rewritten before every step while the change is applied (write-ahead), once
/// more when it completes, and again when it is confirmed or rolled back.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    /// The change id and directory name: compact UTC time plus a slug of the title (`new_id`).
    pub id: String,
    /// When it was applied, ISO 8601 UTC.
    pub time: String,
    /// The plan's title.
    pub title: String,
    /// The plan's source (check id, clean-up task, or view).
    pub source: String,
    /// Who applied it: the human behind sudo when known, see [`crate::util::actor`].
    pub actor: String,
    /// What a rollback does, in the order the steps ran; it is replayed in reverse.
    pub undo: Vec<Undo>,
    /// The plan's `after` commands, run again after a rollback.
    pub after: Vec<Vec<String>>,
    /// Whether every step could be undone when it was applied.
    pub reversible: bool,
    /// When it was rolled back (ISO 8601 UTC), if it was.
    pub rolled_back: Option<String>,
    /// Creation time in nanoseconds: orders changes made within the same second (the id has
    /// one-second resolution). Records written before 0.3 have 0 and sort by id.
    #[serde(default)]
    pub created_ns: u64,
    /// While the change is being applied: the step in progress. A record that still names one
    /// when its process is gone was cut off part-way (killed, crashed, power lost).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupted: Option<String>,
    /// The applying process (PID and start time, clock ticks after boot) while it runs.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid: u64,
    /// Its start time: a PID alone could belong to another process by now.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid_start: u64,
    /// Set by [`Engine::history`]: that process is still applying it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub running: bool,
    /// What the change went ahead despite, for the person to know (a package source that
    /// didn't refresh, say).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// The plan's lockout guard, when it had one: the change had to be confirmed within `secs`,
    /// or the timer `unit` undid it (records before 0.4.3 don't say).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<Keep>,
    /// When a guarded change was confirmed ([`Engine::confirm`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<String>,
}

/// How long after a guarded change starts its confirmation is overdue: the guard's own time,
/// plus room for a slow apply. By then it was kept, rolled back, or undone by its timer.
const KEEP_GRACE_SECS: u64 = 75;

/// For `skip_serializing_if`: a finished change's manifest leaves out `pid` and `pid_start`.
fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Record {
    /// Not rolled back yet, not being applied, and at least one step can be undone (or it was
    /// interrupted: rolling it back undoes what was done and closes it).
    pub fn undoable(&self) -> bool {
        self.rolled_back.is_none() && !self.running && (self.interrupted.is_some() || self.undo.iter().any(|u| !matches!(u, Undo::Irreversible { .. })))
    }

    /// Whether `u` is about the owner or the rights of a file or a directory that this change made itself. A rollback
    /// leaves that out: what it made goes, or stays for what others have put there since, and they need it as it is.
    /// A second key in authorized_keys let nobody in any more once the file was root's.
    pub fn made_itself(&self, u: &Undo) -> bool {
        let (Undo::Owner { path, .. } | Undo::Mode { path, .. }) = u else { return false };
        self.undo.iter().any(|x| matches!(x, Undo::File { path: p, existed: false, .. } | Undo::Rmdir { path: p } if p == path))
    }

    /// A short human-readable state for the history list, as of now.
    pub fn state(&self) -> String {
        self.state_at(crate::util::now_epoch())
    }

    /// [`Record::state`] at a given time (seconds since the epoch).
    pub fn state_at(&self, now: u64) -> String {
        // The first arm that matches wins, so the order is the priority: a rollback is final; an
        // interrupted record is either still running or was cut off; a confirmed change stays
        // confirmed; a guarded one is overdue once its time plus the grace period has passed.
        match (&self.rolled_back, &self.interrupted) {
            (Some(t), _) => format!("rolled back {t}"),
            (None, Some(_)) if self.running => "being applied now".into(),
            (None, Some(s)) => format!("interrupted during: {s} (roll it back, then check that step)"),
            (None, None) if self.kept.is_some() => "applied, confirmed".into(),
            (None, None) if self.keep.as_ref().is_some_and(|k| now > self.created_ns / 1_000_000_000 + k.secs + KEEP_GRACE_SECS) => {
                "not confirmed: its safety timer undid it (roll back to finish)".into()
            }
            (None, None) if self.keep.is_some() => "applied, waiting for confirmation".into(),
            (None, None) if self.undo.iter().all(|u| matches!(u, Undo::Irreversible { .. })) => "applied (can't be undone)".into(),
            (None, None) if !self.reversible => "applied (partly undoable)".into(),
            (None, None) => "applied".into(),
        }
    }
}

/// Set when SIGINT arrives while a change is applied; apply stops before the next step.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
/// The signals that arrived while they were held (bit n for signal n).
static RECEIVED: AtomicU64 = AtomicU64::new(0);

/// The handler that `Signals::hold` installs. It only stores to atomics, which is
/// async-signal-safe (see signal-safety(7)); `& 63` keeps the shift inside the 64-bit mask.
extern "C" fn on_signal(sig: libc::c_int) {
    RECEIVED.fetch_or(1 << (sig & 63), Ordering::SeqCst);
    if sig == libc::SIGINT {
        INTERRUPTED.store(true, Ordering::SeqCst);
    }
}

/// While a change is applied or rolled back: SIGHUP (the terminal or SSH session went away)
/// and SIGTERM wait until it is complete and recorded, then end the program as they would
/// have; SIGINT (Ctrl-C) stops it between steps and rolls back what was done. Handlers,
/// unlike ignoring, are reset in the commands started meanwhile, so they still get the
/// signal. Signals the program already ignores or handles are left alone.
struct Signals {
    /// The signals whose handlers were replaced, with the dispositions to put back.
    saved: Vec<(libc::c_int, libc::sigaction)>,
}

impl Signals {
    /// Install the handlers for SIGHUP, SIGINT and SIGTERM, forgetting what an earlier hold
    /// recorded.
    fn hold() -> Signals {
        INTERRUPTED.store(false, Ordering::SeqCst);
        RECEIVED.store(0, Ordering::SeqCst);
        let mut saved = Vec::new();
        for sig in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
            // SAFETY: sigaction with valid pointers to initialized structs; the handler only
            // stores to an atomic, which is async-signal-safe.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                // Only a signal at its default action is taken over. One that is ignored (SIGHUP under
                // nohup(1)) or that already has a handler keeps its behaviour.
                if libc::sigaction(sig, std::ptr::null(), &mut old) != 0 || old.sa_sigaction != libc::SIG_DFL {
                    continue;
                }
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
                // SA_RESTART: a system call the signal interrupts (a read from a command's pipe, a wait) is
                // restarted rather than failing with EINTR in the middle of a step; see signal(7).
                sa.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut sa.sa_mask);
                if libc::sigaction(sig, &sa, std::ptr::null_mut()) == 0 {
                    saved.push((sig, old));
                }
            }
        }
        Signals { saved }
    }
}

impl Drop for Signals {
    /// Put the saved dispositions back, then deliver a hang-up or termination that arrived while
    /// they were held.
    fn drop(&mut self) {
        for (sig, old) in &self.saved {
            // SAFETY: restores the disposition saved by hold().
            unsafe { libc::sigaction(*sig, old, std::ptr::null_mut()) };
        }
        // The change is complete and recorded: a hang-up or termination that arrived meanwhile
        // now takes effect (Ctrl-C already did, by stopping the change).
        let got = RECEIVED.swap(0, Ordering::SeqCst);
        for (sig, _) in &self.saved {
            if *sig != libc::SIGINT && got & (1 << sig) != 0 {
                // SAFETY: raise(3) with a signal number whose default action was just restored.
                unsafe { libc::raise(*sig) };
            }
        }
    }
}

/// Run `f`, which writes something and looks at [`stopped`] between its steps: Ctrl-C, a hang-up and a
/// termination wait until it has tidied up after itself.
pub fn held<T>(f: impl FnOnce() -> T) -> T {
    let _held = Signals::hold();
    f()
}

/// Whether a signal asked what runs under [`held`] to stop.
pub fn stopped() -> bool {
    RECEIVED.load(Ordering::SeqCst) != 0
}

/// Start time (clock ticks after boot) of a running process, if it exists.
///
/// It is field 22 (starttime) of /proc/PID/stat, see proc_pid_stat(5). A PID is reused once
/// its process is gone, so a PID together with its start time is what identifies a process.
fn process_start(pid: u64) -> Option<u64> {
    crate::sys::proc::stat(pid).map(|s| s.6)
}

/// The lock of the change in progress. It is let go of explicitly: a command that another thread starts
/// has a copy of the descriptor until it runs its own program, and closing this one alone would leave
/// the lock with that copy for as long.
struct Held(fs::File);

impl Drop for Held {
    fn drop(&mut self) {
        // SAFETY: flock on a descriptor we own.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// What a rollback does with a file ([`Engine::back`]).
enum Back {
    /// It is as the change left it, or as it was before: the backup goes back.
    Copy,
    /// The record doesn't say what the change left, and the file isn't as it was before it: the backup goes
    /// back, and the file as it is now is kept, as nobody can tell whether it was edited since.
    Unknown,
    /// Edited since: this change's own lines are taken back, which leaves this; None: no file.
    Own(Option<Vec<u8>>),
    /// The same, but some of its lines are gone, and that they were only taken out is likely, not certain.
    Nearly(Option<Vec<u8>>),
    /// Edited since, and what is whose isn't clear: the backup goes back over the edits.
    Over,
}

/// What becomes of the edits made to a file since the change that is rolled back ([`Engine::edited_since`]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Since {
    /// They stay.
    Stays,
    /// They stay, but for what a later change had set or removed again that this one had.
    Again,
    /// They stay, and nothing else is to do: none of the change's lines is left there.
    Undone,
    /// They stay, and what stood there before the change comes back, though its own lines are gone already: that has
    /// to be looked at.
    Nearly,
    /// They go, and the file as it is now is kept with the change.
    Lost,
    /// Somebody removed the file: it comes back.
    Removed,
    /// The record doesn't say what the change left, so edits, if there are any, go; the file as it is now is
    /// kept with the change.
    Unknown,
}

/// Applies, records and rolls back plans against a [`Root`].
pub struct Engine {
    /// The file system the changes go to: `/` normally, a temporary directory in the tests.
    pub root: Root,
    /// `--dry-run`: preview and report, but change nothing (apply returns a "dry-run" record).
    pub dry_run: bool,
}

/// What stands for the hash of a file that isn't there.
const ABSENT: &str = "absent";

/// A file's hash, or [`ABSENT`] for no file.
fn fingerprint_of(data: Option<&[u8]>) -> String {
    data.map_or_else(|| ABSENT.to_string(), sha256)
}

/// How an [`Engine::identity`] starts, which tells it from a content hash in [`Plan::base`].
const INODE: &str = "inode ";

/// Lower-case hex SHA-256, used to notice files that changed under a plan or after a change.
pub fn sha256(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Pairs of kernel parameters of which one counts at a time: writing one makes the other read 0
/// (admin-guide/sysctl/vm: "the other appears as 0 when read").
const PAIRS: [(&str, &str); 3] = [("vm.dirty_ratio", "vm.dirty_bytes"), ("vm.dirty_background_ratio", "vm.dirty_background_bytes"), ("vm.overcommit_ratio", "vm.overcommit_kbytes")];

/// The other one of a pair.
fn twin(key: &str) -> Option<&'static str> {
    PAIRS.iter().find_map(|(a, b)| if *a == key { Some(*b) } else if *b == key { Some(*a) } else { None })
}

/// The /proc/sys file of a sysctl key (kernel.kptr_restrict is /proc/sys/kernel/kptr_restrict).
/// Every dot becomes a slash, which is right for the fixed keys of the hardening catalog. A key
/// naming an interface with a dot in its name (a VLAN such as eth0.100) would need the slash
/// rule of sysctl.d(5), which this doesn't implement.
pub fn sysctl_path(key: &str) -> String {
    format!("/proc/sys/{}", key.replace('.', "/"))
}

impl Engine {
    /// An engine for `root`; with `dry_run` it changes nothing.
    pub fn new(root: Root, dry_run: bool) -> Engine {
        Engine { root, dry_run }
    }

    /// /var/lib/ctrlpanel: the lock, changes.log and the change directories. Kept at mode 0700
    /// because the backups in it can hold secrets.
    pub fn state_dir(&self) -> PathBuf {
        self.root.p("/var/lib/ctrlpanel")
    }

    /// One directory per change, holding its manifest and the backups of the files it touched.
    fn changes_dir(&self) -> PathBuf {
        self.state_dir().join("changes")
    }

    // ------------------------------------------------------------------ preview

    /// Remember what the files look like now, so apply can detect edits made after the preview.
    pub fn snapshot(&self, plan: &mut Plan) {
        plan.base.clear();
        for s in &plan.steps {
            if let Step::Write { path, .. } | Step::Remove { path } | Step::Delete { path } | Step::Snapshot { path } | Step::SnapshotExact { path } | Step::SnapshotLines { path, .. } = s
                && !plan.base.iter().any(|(p, _)| p == path)
            {
                let now = if matches!(s, Step::Delete { .. }) { self.identity(path) } else { self.fingerprint(path) };
                plan.base.push((path.clone(), now));
            }
        }
    }

    /// The file's content hash, or "absent" when it doesn't exist, so a file that appears after
    /// the preview counts as a change too.
    fn fingerprint(&self, path: &str) -> String {
        fingerprint_of(self.root.read(path).ok().as_deref())
    }

    /// Which file a path to be deleted is: the inode, its size and its times, as stat(2) gives them,
    /// changed by any write to it and by another file in its place. Its contents aren't read: a crash
    /// dump can be gigabytes, and they don't matter for a file that goes.
    fn identity(&self, path: &str) -> String {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(self.root.p(path)).map_or_else(|_| format!("{INODE}none"), |m| format!("{INODE}{}:{} size {} times {}.{} {}.{}", m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()))
    }

    /// Everything the plan will do, line by line: a diff for each file written, the commands,
    /// the current value next to each attribute or kernel parameter it changes, then the `after`
    /// commands, the lockout guard and the notes. Nothing is changed.
    pub fn preview(&self, plan: &Plan) -> Vec<PreviewLine> {
        let mut out = Vec::new();
        let steps = self.armed(&plan.steps).unwrap_or(Cow::Borrowed(&plan.steps));
        // Content written by earlier steps of this plan, by path: a second write to the same file is
        // shown as a diff against the first one, not against what is on disk now.
        let mut pending: HashMap<&str, &str> = HashMap::new();
        for step in steps.iter() {
            match step {
                // a private key (imported or exported) is never put on the screen: what it is, not what it says
                Step::Write { path, content, mode } if is_private_key(content) || pending.get(path.as_str()).is_some_and(|c| is_private_key(c)) => {
                    let verb = if pending.insert(path, content).is_some() || self.root.exists(path) { "replace" } else { "create" };
                    out.push(pl(Pk::Info, format!("{verb} {path} (mode {mode:04o}): a private key, {} lines, not shown", content.trim_end().lines().count())));
                }
                // nor is what the panel keeps because it can hold a password
                Step::Write { path, content, mode } if secret_file(path) => {
                    let verb = if pending.insert(path, content).is_some() || self.root.exists(path) { "replace" } else { "create" };
                    out.push(pl(Pk::Info, format!("{verb} {path} (mode {mode:04o}): it can hold a password, {} line(s), not shown", content.lines().count())));
                }
                Step::Write { path, content, mode } => match pending.insert(path, content).map(str::to_string).or_else(|| self.root.read_string(path)) {
                    Some(old) if is_private_key(&old) => out.push(pl(Pk::Info, format!("replace {path}: it holds a private key now (not shown)"))),
                    Some(old) if old == *content => out.push(pl(Pk::Info, format!("{path}: already up to date"))),
                    // a share's password can stand in fstab, next to the line that changes
                    Some(old) if path == "/etc/fstab" => {
                        out.push(pl(Pk::Info, format!("edit {path}")));
                        out.extend(diff(&hide_passwords(&old), &hide_passwords(content)));
                    }
                    Some(old) => {
                        out.push(pl(Pk::Info, format!("edit {path}")));
                        out.extend(diff(&old, content));
                    }
                    None => {
                        out.push(pl(Pk::Info, format!("create {path} (mode {mode:04o})")));
                        out.extend(content.lines().map(|l| pl(Pk::Add, format!("+ {l}"))));
                    }
                },
                Step::Remove { path } => out.push(pl(Pk::Del, format!("remove {path} (a backup is kept)"))),
                Step::Snapshot { path } => out.push(pl(Pk::Ctx, format!("save {path} (a rollback puts it back as it is now)"))),
                Step::SnapshotExact { path } => out.push(pl(Pk::Ctx, format!("save {path} (a rollback puts it back as it is now, unless it changes again first)"))),
                Step::SnapshotLines { path, name, .. } => {
                    let back = if crate::sys::manage::has_lines(path) { format!("takes this change to {name} back, and touches nobody else") } else { "puts it back as it is now, unless it changes again first".into() };
                    out.push(pl(Pk::Ctx, format!("save {path} (a rollback {back})")));
                }
                Step::Delete { path } => out.push(pl(Pk::Del, format!("delete {path} (not reversible)"))),
                Step::Chmod { path, mode } => {
                    let now = self.root.stat(path).map(|m| format!("{:04o}", m.mode)).unwrap_or_else(|| "missing".into());
                    out.push(pl(Pk::Cmd, format!("chmod {mode:04o} {path}   (now {now})")));
                }
                Step::Chown { path, uid, gid } => {
                    let now = self.root.stat(path).map(|m| format!("{}:{}", m.uid, m.gid)).unwrap_or_default();
                    out.push(pl(Pk::Cmd, format!("chown {uid}:{gid} {path}   (now {now})")));
                }
                Step::Sysctl { key, value } => {
                    let now = self.root.read_string(&sysctl_path(key)).map(|s| s.trim().to_string());
                    let now = now.unwrap_or_else(|| "not present".into());
                    out.push(pl(Pk::Cmd, format!("sysctl -w {key}={value}   (now {now})")));
                }
                Step::Run { argv, undo } => {
                    out.push(pl(Pk::Cmd, format!("$ {}", shell_quote(argv))));
                    if let Some(u) = undo {
                        out.push(pl(Pk::Ctx, format!("  undo: {}", shell_quote(u))));
                    }
                }
                Step::Check { argv } => out.push(pl(Pk::Cmd, format!("{}   (must succeed or everything is rolled back)", check_name(argv).map_or_else(|| format!("$ {}", shell_quote(argv)), |n| format!("check: {n}"))))),
                Step::Guard { argv } => out.push(pl(Pk::Cmd, format!("$ {}   (safety net)", shell_quote(argv)))),
                Step::Verify { argv, expect } => {
                    out.push(pl(Pk::Cmd, format!("$ {}   (must report \"{expect}\" or everything is rolled back)", shell_quote(argv))))
                }
                // A directory that already exists is left as it is, so there is nothing to show.
                Step::Mkdir { path, mode } => {
                    if !self.root.exists(path) {
                        out.push(pl(Pk::Cmd, format!("mkdir -m {mode:04o} {path}")));
                    }
                }
                Step::Symlink { path, target } => out.push(pl(Pk::Cmd, format!("ln -s {target} {path}"))),
                Step::Unlink { path } => {
                    let to = fs::read_link(self.root.p(path)).map(|t| t.to_string_lossy().into_owned()).unwrap_or_else(|_| "?".into());
                    out.push(pl(Pk::Cmd, format!("remove the link {path} (-> {to}; rollback recreates it)")));
                }
                Step::Signal { pid, sig, label, .. } => out.push(pl(Pk::Cmd, format!("kill -{sig} {pid}   ({label})"))),
                Step::Socket { path, send, undo } => out.push(pl(Pk::Cmd, format!("send \"{send}\" to {path}{}", undo.as_ref().map(|u| format!("   (rollback: \"{u}\")")).unwrap_or_default()))),
                Step::Rename { from, to } => out.push(pl(Pk::Cmd, format!("mv {from} {to}   (rollback renames it back)"))),
            }
        }
        for a in &plan.after {
            out.push(pl(Pk::Cmd, format!("$ {}   (after applying, and again after a rollback)", shell_quote(a))));
        }
        if let Some(k) = &plan.keep {
            // without systemd there is no timer unit: a note below says the change then stays
            let timer = if k.unit.is_empty() { String::new() } else { format!(" (and {} undoes it even if this session drops)", k.unit) };
            out.push(pl(Pk::Warn, format!("! you will have {}s to confirm that you can still connect; otherwise it is undone{timer}", k.secs)));
        }
        if !plan.reversible() {
            out.push(pl(Pk::Warn, "! some steps can't be undone automatically"));
        }
        for n in &plan.notes {
            out.push(pl(Pk::Warn, format!("! {n}")));
        }
        out
    }

    // ------------------------------------------------------------------ apply

    /// Apply a plan and record it: take the lock, check that nothing changed since the preview,
    /// then run the steps in order, saving the manifest before each one. A failed step or `after`
    /// command, or Ctrl-C, undoes everything done so far and returns the error; the failure is
    /// logged and no change directory is left behind.
    pub fn apply(&self, plan: &Plan) -> Result<Record, String> {
        // The record as it will be saved; the id and the process fields are filled in once the
        // lock is held.
        let base = Record {
            id: String::new(),
            time: iso_utc(now_epoch()),
            title: plan.title.clone(),
            source: plan.source.clone(),
            actor: actor(),
            undo: Vec::new(),
            after: plan.after.clone(),
            reversible: plan.reversible(),
            rolled_back: None,
            created_ns: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64),
            interrupted: None,
            pid: 0,
            pid_start: 0,
            running: false,
            keep: plan.keep.clone(),
            kept: None,
            warnings: Vec::new(),
        };
        // A dry run stops here: it takes no lock and touches nothing.
        if self.dry_run {
            return Ok(Record { id: "dry-run".into(), ..base });
        }
        let _lock = self.lock()?;
        // Signal dispositions are process-wide, so only a change to the real system takes them
        // over; the unit tests run in parallel threads of one process.
        let _signals = self.root.is_real().then(Signals::hold);
        // The preview showed a diff against these contents; applying over a file that someone edited
        // since could throw that edit away unseen.
        if let Some((path, _)) = plan.base.iter().find(|(p, h)| if h.starts_with(INODE) { self.identity(p) != *h } else { self.fingerprint(p) != *h }) {
            return Err(format!("{path} changed after the preview, so nothing was applied; preview the change again"));
        }
        let steps = self.armed(&plan.steps)?;
        let id = self.new_id(&plan.title);
        let dir = self.changes_dir().join(&id);
        fs::create_dir_all(&dir).map_err(|e| format!("can't create {}: {e}", dir.display()))?;
        // The backups can hold secrets (a copy of /etc/shadow), so the state directory is root-only.
        let _ = fs::set_permissions(self.state_dir(), fs::Permissions::from_mode(0o700));
        let pid = u64::from(std::process::id());
        // The applying process, so `history` can tell a change in progress from one cut off part-way.
        let mut rec = Record { id, pid, pid_start: process_start(pid).unwrap_or(0), ..base };
        WARNINGS.with(|v| v.borrow_mut().clear());
        // Write-ahead: the manifest is saved before each step, naming it, with the undo entries of
        // every step before it. If the process dies, the record says how far it got.
        let save = |rec: &Record| -> Result<(), String> {
            let json = serde_json::to_vec_pretty(rec).map_err(|e| e.to_string())?;
            write_private(&dir.join("manifest.json"), &json).map_err(|e| format!("can't save the undo manifest: {e}"))
        };
        // Ctrl-C is checked between steps: the step running when it arrives finishes or fails on its
        // own (a command gets the signal too), and the next one doesn't start.
        let stopped = || if INTERRUPTED.load(Ordering::SeqCst) { Err("stopped by Ctrl-C".to_string()) } else { Ok(()) };
        // `i` names the step's backup file (`<i>.orig`), unique within the change.
        for (i, step) in steps.iter().enumerate() {
            rec.interrupted = Some(step.describe());
            if let Err(e) = stopped().and_then(|_| save(&rec)).and_then(|_| self.do_step(step, &dir, i, &mut rec.undo)) {
                // Undo what this change did so far, then delete its directory, backups included: the change
                // never happened, apart from the "failed" log line. Undo problems go into the error (the
                // backups are deleted even then).
                let rb = self.undo_all(&rec.undo, &dir);
                let _ = fs::remove_dir_all(&dir);
                self.log(&serde_json::json!({"event": "failed", "title": plan.title, "source": plan.source, "step": step.describe(), "error": e}));
                return Err(format!("{}{rb}", step.failed(&e)));
            }
        }
        // The `after` commands (reloads, daemon-reload) run once every step is done. One that fails
        // means the new configuration didn't take, so the change is undone like a failed step.
        for argv in &plan.after {
            rec.interrupted = Some(argv.join(" "));
            let o = stopped().and_then(|_| save(&rec)).map(|_| run_after(argv));
            let reason = match &o {
                Ok(o) if o.ok() => continue,
                Ok(o) => o.reason(),
                Err(e) => e.clone(),
            };
            let rb = self.undo_all(&rec.undo, &dir);
            // Run them again, so the services pick up the restored configuration.
            for a in &plan.after {
                let _ = run_after(a);
            }
            let _ = fs::remove_dir_all(&dir);
            self.log(&serde_json::json!({"event": "failed", "title": plan.title, "step": argv.join(" "), "error": reason}));
            return Err(format!("{} failed: {reason}{rb}", argv.join(" ")));
        }
        // Ctrl-C during the last `after` command: undone all the same.
        if let Err(e) = stopped() {
            let rb = self.undo_all(&rec.undo, &dir);
            for a in &plan.after {
                let _ = run_after(a);
            }
            let _ = fs::remove_dir_all(&dir);
            self.log(&serde_json::json!({"event": "failed", "title": plan.title, "source": plan.source, "error": e}));
            return Err(format!("{e}{rb}"));
        }
        // (not an account's lines while passwd is still to run: what that leaves is known when it ends)
        self.note_what_is_left(&mut rec.undo, &dir, plan.then_run.is_empty());
        // Complete: the final manifest names no step in progress and no process.
        rec.warnings = WARNINGS.with(|v| std::mem::take(&mut *v.borrow_mut()));
        rec.interrupted = None;
        rec.pid = 0;
        rec.pid_start = 0;
        save(&rec).map_err(|e| format!("the change was applied, but {e}"))?;
        self.log(&serde_json::json!({"event": "applied", "id": rec.id, "title": rec.title, "source": rec.source, "actor": rec.actor, "reversible": rec.reversible}));
        Ok(rec)
    }

    /// The steps, with the safety timer's script looking for what is really written. It holds the hash of each
    /// file's text in the plan and undoes nothing over another; but a line that isn't UTF-8 is written as it
    /// was in the file ([`as_it_was_written`]), so the file that is written has a hash of its own. The timer
    /// then never fired: a lockout stayed. Err where such a line can't be written.
    fn armed<'a>(&self, steps: &'a [Step]) -> Result<Cow<'a, [Step]>, String> {
        let mut steps = Cow::Borrowed(steps);
        if !steps.iter().any(|s| matches!(s, Step::Guard { .. })) {
            return Ok(steps);
        }
        for n in 0..steps.len() {
            let Step::Write { path, content, .. } = &steps[n] else { continue };
            let Ok(old) = self.root.read(path) else { continue };
            let data = as_it_was_written(&old, content).map_err(|e| format!("{path} {e}"))?;
            if data != content.as_bytes() {
                let (text, real) = (sha256(content.as_bytes()), sha256(&data));
                for s in steps.to_mut() {
                    if let Step::Guard { argv } = s {
                        argv.iter_mut().for_each(|a| *a = a.replace(&text, &real));
                    }
                }
            }
        }
        Ok(steps)
    }

    /// Record what the change left. Of a file: its fingerprint, and a copy where the one of the step that
    /// wrote it isn't it any more, or a command of the change wrote it (for a path with several steps, after
    /// the last of them). Of an account, with `lines`: its own lines, in the change's root-only directory as
    /// they can hold its password.
    fn note_what_is_left(&self, undo: &mut [Undo], dir: &Path, lines: bool) {
        let mut seen = HashSet::new();
        for (n, u) in undo.iter_mut().enumerate().rev() {
            match u {
                Undo::File { path, exact: true, sha256_after, .. } => *sha256_after = self.fingerprint(path),
                Undo::File { path, sha256_after, after, sha256_step, .. } if seen.insert(path.clone()) => {
                    let now = self.root.read(path).ok();
                    if fingerprint_of(now.as_deref()) != *sha256_after {
                        let to = after.take().unwrap_or_else(|| format!("u{n}.after"));
                        *sha256_step = std::mem::replace(sha256_after, fingerprint_of(now.as_deref()));
                        *after = now.and_then(|d| keep_after(dir, to, path, &d));
                    }
                }
                Undo::Lines { path, name, group, backup, after, .. } if lines && crate::sys::manage::has_lines(path) => {
                    let to = backup.replace(".orig", ".after");
                    let text = self.root.read(path).unwrap_or_default();
                    *after = write_private(&dir.join(&to), &merge::part(path, name, *group, &text)).ok().map(|_| to);
                }
                Undo::Lines { path, sha256_after, .. } if lines => *sha256_after = self.fingerprint(path),
                _ => {}
            }
        }
    }

    /// The change's command in the terminal (passwd: [`Plan::then_run`]) has ended: what the change left
    /// is what it wrote too, so it is noted again.
    pub fn terminal_done(&self, id: &str) {
        let dir = self.changes_dir().join(id);
        let manifest = dir.join("manifest.json");
        let Ok(_lock) = self.lock() else { return };
        let Some(mut rec) = fs::read(&manifest).ok().and_then(|b| serde_json::from_slice::<Record>(&b).ok()) else { return };
        self.note_what_is_left(&mut rec.undo, &dir, true);
        let _ = serde_json::to_vec_pretty(&rec).map(|json| write_private(&manifest, &json));
    }

    /// An exclusive lock on /var/lib/ctrlpanel/lock for the length of an apply or rollback, so
    /// two ctrlpanels (or a panel and a command) don't change the system at the same time. The
    /// kernel releases it when the process ends, however it ends. A file system without locks
    /// doesn't stop the change.
    fn lock(&self) -> Result<Option<Held>, String> {
        let _ = fs::create_dir_all(self.state_dir());
        let _ = fs::set_permissions(self.state_dir(), fs::Permissions::from_mode(0o700));
        let path = self.state_dir().join("lock");
        let f = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(&path).map_err(|e| format!("can't open {}: {e}", path.display()))?;
        // Wait up to 15 seconds for a change that is finishing (400 ms in the unit tests).
        let deadline = Instant::now() + if cfg!(test) { Duration::from_millis(400) } else { Duration::from_secs(15) };
        loop {
            // SAFETY: flock on a descriptor we own.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Some(Held(f)));
            }
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EWOULDBLOCK) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
                Some(libc::EWOULDBLOCK) => return Err("another ctrlpanel is applying or rolling back a change right now; try again when it has finished".into()),
                // Interrupted by a signal: try again.
                Some(libc::EINTR) => {}
                // Any other error: go ahead without the lock, as said above.
                _ => return Ok(None),
            }
        }
    }

    /// Apply one step and push what undoes it onto `undo` once it has taken effect (or, for a
    /// command cut short, may have). Backups go to `dir` as `<i>.orig`, written and flushed
    /// before the file they save is touched.
    fn do_step(&self, step: &Step, dir: &Path, i: usize, undo: &mut Vec<Undo>) -> Result<(), String> {
        let io = |e: std::io::Error| e.to_string();
        match step {
            Step::Write { path, content, mode } => {
                // The atomic write renames a new file over the path, which would replace the link itself
                // with a regular file (/etc/resolv.conf pointing to the systemd-resolved stub, say).
                if fs::symlink_metadata(self.root.p(path)).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(format!("{path} is a symbolic link; refusing to replace it (edit its target instead)"));
                }
                let meta = self.root.stat(path);
                let (backup, data) = match meta {
                    Some(_) => {
                        let name = format!("{i}.orig");
                        let old = self.root.read(path).map_err(io)?;
                        let data = as_it_was_written(&old, content).map_err(|e| format!("{path} {e}"))?;
                        write_private(&dir.join(&name), &old).map_err(io)?;
                        (Some(name), data)
                    }
                    None => (None, content.as_bytes().to_vec()),
                };
                // An existing file keeps its mode and owner; only a new file gets the plan's mode.
                let (m, owner) = meta.map_or((*mode, None), |mt| (mt.mode, Some((mt.uid, mt.gid))));
                let labels = self.root.labels(path);
                self.root.write_atomic(path, &data, m, owner).map_err(io)?;
                let after = keep_after(dir, format!("{i}.after"), path, &data);
                undo.push(Undo::File {
                    path: path.clone(),
                    existed: meta.is_some(),
                    backup,
                    mode: meta.map_or(0, |x| x.mode),
                    uid: meta.map_or(0, |x| x.uid),
                    gid: meta.map_or(0, |x| x.gid),
                    sha256_after: sha256(&data),
                    exact: false,
                    after,
                    sha256_step: String::new(),
                    labels,
                });
            }
            // The same backup as a write, but nothing is written here: a later command rewrites the
            // file, and what it left is noted once the change is complete ([`Engine::note_what_is_left`]).
            Step::Snapshot { path } => match (self.behind(path)?, self.root.stat(path)) {
                (path, Some(meta)) => {
                    let name = format!("{i}.orig");
                    write_private(&dir.join(&name), &self.root.read(&path).map_err(io)?).map_err(io)?;
                    undo.push(Undo::File { labels: self.root.labels(&path), path, existed: true, backup: Some(name), mode: meta.mode, uid: meta.uid, gid: meta.gid, sha256_after: String::new(), exact: false, after: None, sha256_step: String::new() });
                }
                (path, None) => undo.push(Undo::File { labels: Labels::new(), path, existed: false, backup: None, mode: 0, uid: 0, gid: 0, sha256_after: String::new(), exact: false, after: None, sha256_step: String::new() }),
            },
            Step::SnapshotExact { path } => match (self.behind(path)?, self.root.stat(path)) {
                (path, Some(meta)) => {
                    let name = format!("{i}.orig");
                    write_private(&dir.join(&name), &self.root.read(&path).map_err(io)?).map_err(io)?;
                    undo.push(Undo::File { labels: self.root.labels(&path), path, existed: true, backup: Some(name), mode: meta.mode, uid: meta.uid, gid: meta.gid, sha256_after: String::new(), exact: true, after: None, sha256_step: String::new() });
                }
                (path, None) => undo.push(Undo::File { labels: Labels::new(), path, existed: false, backup: None, mode: 0, uid: 0, gid: 0, sha256_after: String::new(), exact: true, after: None, sha256_step: String::new() }),
            },
            Step::SnapshotLines { path, name, group } => {
                if self.root.exists(path) {
                    let backup = format!("{i}.orig");
                    write_private(&dir.join(&backup), &self.root.read(path).map_err(io)?).map_err(io)?;
                    undo.push(Undo::Lines { path: path.clone(), name: name.clone(), group: *group, backup, after: None, sha256_after: String::new(), left: None });
                }
            }
            Step::Remove { path } => {
                let meta = self.root.stat(path).ok_or("file not found")?;
                let name = format!("{i}.orig");
                let data = self.root.read(path).map_err(io)?;
                write_private(&dir.join(&name), &data).map_err(io)?;
                let labels = self.root.labels(path);
                self.root.remove(path).map_err(io)?;
                undo.push(Undo::File {
                    path: path.clone(),
                    existed: true,
                    backup: Some(name),
                    mode: meta.mode,
                    uid: meta.uid,
                    gid: meta.gid,
                    sha256_after: ABSENT.into(),
                    exact: false,
                    after: None,
                    sha256_step: String::new(),
                    labels,
                });
            }
            Step::Delete { path } => {
                self.root.remove(path).map_err(io)?;
                // a file this change made and is done with (what a command read once): nothing to undo
                undo.retain(|u| !matches!(u, Undo::File { path: p, existed: false, .. } if p == path));
                undo.push(Undo::Irreversible { what: format!("deleted {path}") });
            }
            Step::Chmod { path, mode } => {
                let meta = self.root.stat(path).ok_or("file not found")?;
                let had = self.root.open_to_change(path).ok().filter(|_| meta.mode & 0o6000 != 0).and_then(|f| Privileges::of(&f));
                self.root.chmod(path, *mode).map_err(io)?;
                // a program's setuid bit goes back by itself, and only to the same program
                let rest = if had.is_some() { meta.mode & 0o1777 } else { meta.mode };
                if let Some(of) = had {
                    // (chmod takes no capabilities)
                    undo.push(Undo::Privileges { path: path.clone(), of: Privileges { caps: Vec::new(), ..of } });
                }
                undo.push(Undo::Mode { path: path.clone(), mode: rest });
            }
            Step::Chown { path, uid, gid } => {
                let meta = self.root.stat(path).ok_or("file not found")?;
                let had = self.root.open_to_change(path).ok().and_then(|f| Privileges::of(&f));
                self.root.chown(path, *uid, *gid).map_err(io)?;
                // before the owner in the list, so after it in a rollback: chown would clear them again
                if let Some(of) = had {
                    undo.push(Undo::Privileges { path: path.clone(), of });
                }
                undo.push(Undo::Owner { path: path.clone(), uid: meta.uid, gid: meta.gid });
            }
            Step::Sysctl { key, value } => self.set_sysctl(key, value, &|p, v| self.put_sysctl(p, v), undo)?,
            Step::Run { argv, undo: inverse } => {
                // Up to 30 minutes, or 4 hours for a package manager; once more after a metadata
                // refresh when the package manager's metadata was out of date.
                let o = run_step(argv, step_timeout(argv));
                if !o.ok() {
                    // Cut short (a signal, Ctrl-C, the time limit), it may have done part of its
                    // work, as a stop job systemd carries on with; `systemctl enable --now` that
                    // enabled the unit and then failed to start it has too: the rollback runs its
                    // inverse as well (both halves of those are harmless when already undone).
                    if let (true, Some(u)) = (o.code == 124 || o.code > 128 || two_part_systemctl(argv), inverse) {
                        undo.push(Undo::Run { argv: u.clone() });
                    }
                    // a package manager's error line (apt prints warnings first), and what it means
                    let all = format!("{}\n{}", o.err, o.out);
                    let why = all.lines().find(|l| l.starts_with("E: ") || l.starts_with("Error: ") || l.starts_with("error: ")).map(crate::util::sanitize).unwrap_or_else(|| o.reason());
                    return Err(match crate::sys::packages::failure_hint(&all) {
                        Some(h) => format!("{why} ({h})"),
                        None => why,
                    });
                }
                match inverse {
                    Some(u) => undo.push(Undo::Run { argv: u.clone() }),
                    // what it did to an account is undone in the lines saved before it
                    None if undo.iter().any(|u| matches!(u, Undo::Lines { .. })) => {}
                    None => undo.push(Undo::Irreversible { what: argv.join(" ") }),
                }
                // systemd 255 (Ubuntu 24.04) prints "Job for autofs.service failed" for
                // `systemctl enable --now` of a unit with a SysV script and still exits 0: ask
                // whether what it started failed (the undo above already disables it again)
                if let Some(failed) = enable_now_units(argv).into_iter().find(|u| run_owned(&["systemctl".to_string(), "is-failed".into(), "--quiet".into(), "--".into(), u.clone()]).ok()) {
                    return Err(format!("{failed} failed to start (systemctl said so but exited 0): see `systemctl status {failed}`"));
                }
            }
            // Check, Guard and Verify change nothing, so they leave no undo entry.
            Step::Check { argv } => {
                let o = run_owned(argv);
                if !o.ok() {
                    return Err(format!("validation failed: {}", o.reason()));
                }
            }
            Step::Guard { argv } => {
                let o = run_owned(argv);
                if !o.ok() {
                    return Err(format!("couldn't set up the safety net: {}", o.reason()));
                }
            }
            Step::Verify { argv, expect } => {
                let o = run_owned(argv);
                if !o.ok() {
                    return Err(format!("verification failed: {}", o.reason()));
                }
                // The command worked but reports another effective value: an earlier or overriding setting
                // (for sshd, an Include read first, or a Match block) wins over the one just written, or the
                // tool said it applied a change it didn't (grubby --set-default exits 0 when grub2-editenv
                // can't write grubenv, as on Fedora 44 with its root on overlayfs).
                if !o.out.lines().any(|l| l.trim().eq_ignore_ascii_case(expect)) {
                    let got = o.out.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("nothing");
                    return Err(format!(
                        "verification failed: {} reports \"{}\", not \"{expect}\" (an earlier or overriding setting wins, or the tool didn't apply the change)",
                        argv.join(" "),
                        crate::util::sanitize(got)
                    ));
                }
            }
            Step::Symlink { path, target } => {
                if self.root.exists(path) {
                    return Err(format!("{path} already exists"));
                }
                // Missing parent directories are created; a rollback doesn't remove them again.
                self.root.symlink(path, target).map_err(io)?;
                undo.push(Undo::Unsymlink { path: path.clone(), target: target.clone() });
            }
            Step::Unlink { path } => {
                let Some(target) = self.root.unlink_symlink(path, None).map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { format!("{path} is not a symbolic link") } else { io(e) })? else {
                    return Err(format!("{path} is not a symbolic link"));
                };
                undo.push(Undo::Resymlink { path: path.clone(), target });
            }
            Step::Rename { from, to } => {
                if fs::symlink_metadata(self.root.p(from)).is_err() {
                    return Err(format!("{from} isn't there"));
                }
                self.root.rename_noreplace(from, to).map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { format!("{to} already exists") } else { io(e) })?;
                // Reversed: a rollback moves it from `to` back to `from`.
                undo.push(Undo::Rename { from: to.clone(), to: from.clone() });
            }
            // Only a directory this step creates gets an undo entry; an existing one is left alone.
            Step::Mkdir { path, mode } => {
                if !self.root.exists(path) && self.root.mkdir(path, *mode).map_err(io)? {
                    undo.push(Undo::Rmdir { path: path.clone() });
                }
            }
            Step::Signal { pid, sig, label, start } => {
                // The PID may have been reused since the plan was made: signal it only while it still has
                // the start time seen then.
                if *start != 0 {
                    let now = crate::sys::proc::stat(pid).map(|s| s.6);
                    if now != Some(*start) {
                        return Err(format!("process {pid} has exited; the signal was not sent"));
                    }
                }
                // SAFETY: kill(2) with a pid and signal number; failure is reported via errno.
                if unsafe { libc::kill(*pid, *sig) } != 0 {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                undo.push(Undo::Irreversible { what: format!("signal {sig} to {pid} ({label})") });
            }
            Step::Socket { path, send, undo: back } => {
                let reply = crate::sys::appstats::net::unix(&self.root.p(path).to_string_lossy(), send)?;
                if !reply.trim().is_empty() {
                    return Err(format!("{path}: {}", reply.trim()));
                }
                undo.push(match back {
                    Some(b) => Undo::Socket { path: path.clone(), send: b.clone() },
                    None => Undo::Irreversible { what: format!("\"{send}\" to {path}") },
                });
            }
        }
        Ok(())
    }

    /// The file a path to be saved really is: a symbolic link there is followed, so that the rollback
    /// writes to the file behind it, as the command did, and the link stays (on RHEL 8 with UEFI,
    /// /boot/grub2/grubenv leads to the grubenv that GRUB reads). As in [`Root::at`], not a link that
    /// another account could have put there: it may lead to any file.
    fn behind(&self, path: &str) -> Result<String, String> {
        use std::os::unix::fs::MetadataExt;
        let mut p = path.to_string();
        for _ in 0..40 {
            let real = self.root.p(&p);
            let Some(m) = fs::symlink_metadata(&real).ok().filter(|m| m.file_type().is_symlink()) else { return Ok(p) };
            let dir = p.rsplit_once('/').map_or("", |(d, _)| d);
            let owners = [Some(m.uid()), self.root.stat(&format!("{dir}/")).map(|d| d.uid)];
            if let Some(uid) = owners.into_iter().flatten().find(|u| *u != 0 && *u != crate::util::euid()) {
                return Err(format!("{path} is a symbolic link that the account with uid {uid} controls: not followed, as it could point at any file on the system"));
            }
            let to = fs::read_link(&real).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
            p = if to.starts_with('/') { to } else { format!("{dir}/{to}") };
        }
        Err(format!("{path} is a symbolic link that leads in a circle"))
    }

    /// Write a kernel parameter's file.
    fn put_sysctl(&self, path: &str, value: &str) -> Result<(), String> {
        fs::write(self.root.p(path), format!("{value}\n")).map_err(|e| e.to_string())
    }

    /// A kernel parameter's file, its numbers separated by spaces.
    fn param(&self, path: &str) -> Option<String> {
        // Some parameters print several tab-separated numbers (kernel.printk); written back,
        // spaces between them work as well.
        self.root.read_string(path).map(|v| v.trim().replace('\t', " "))
    }

    /// What the kernel changes along with a parameter, as files under /proc/sys with their values now:
    /// the same parameter of each interface, which writing `all` can set (forwarding, disable_ipv6; in
    /// net/ipv4/devinet.c and net/ipv6/addrconf.c), and what has nothing to do with it: turning IPv4
    /// forwarding on or off turns accepting ICMP redirects off or on (inet_forward_change).
    fn along(&self, key: &str) -> (Vec<(String, String)>, Vec<(String, String)>) {
        let path = sysctl_path(key);
        let (dir, scope, name) = match path.strip_prefix("/proc/sys/net/").map(|p| p.split('/').collect::<Vec<_>>()).as_deref() {
            Some(["ipv4", "ip_forward"]) => ("/proc/sys/net/ipv4/conf", "all", "forwarding"),
            Some(["ipv4", "conf", s @ ("all" | "default"), n]) => ("/proc/sys/net/ipv4/conf", *s, *n),
            Some(["ipv6", "conf", s @ ("all" | "default"), n]) => ("/proc/sys/net/ipv6/conf", *s, *n),
            _ => return Default::default(),
        };
        let read = |p: String| self.param(&p).map(|v| (p, v));
        let each = self.root.list(dir).into_iter().filter(|i| i != scope && i != "all").filter_map(|i| read(format!("{dir}/{i}/{name}"))).collect();
        let other = if (dir, scope, name) == ("/proc/sys/net/ipv4/conf", "all", "forwarding") { read(format!("{dir}/all/accept_redirects")).into_iter().collect() } else { Vec::new() };
        (each, other)
    }

    /// Write the ones of these that aren't at their value any more.
    fn hold_params(&self, want: &[(String, String)], put: &dyn Fn(&str, &str) -> Result<(), String>) -> Result<(), String> {
        want.iter().filter(|(p, v)| self.param(p).is_some_and(|now| now != *v)).try_for_each(|(p, v)| put(p, v).map_err(|e| format!("{p}: {e}")))
    }

    /// `Step::Sysctl`, writing through `put`: the parameter alone changes, with the interfaces it is
    /// meant for, and the undo knows what it was, and theirs.
    fn set_sysctl(&self, key: &str, value: &str, put: &dyn Fn(&str, &str) -> Result<(), String>, undo: &mut Vec<Undo>) -> Result<(), String> {
        let p = sysctl_path(key);
        let old = self.param(&p).ok_or("parameter not present in this kernel")?;
        if key == "vm.overcommit_memory" && value == "2" && let Some(e) = crate::sys::tuning::Commit::read(&self.root).and_then(|c| c.refusal()) {
            return Err(e);
        }
        // 0 because its twin counts: the twin is what goes back, and makes this one 0 again
        let other = twin(key).filter(|_| old == "0").and_then(|t| self.param(&sysctl_path(t)).filter(|v| v != "0").map(|v| (t, v)));
        let (each, kept) = self.along(key);
        put(&p, value).map_err(|e| format!("{e} (read-only /proc/sys in a container?)"))?;
        let moved = each.iter().any(|(p, v)| self.param(p).is_some_and(|now| now != *v));
        undo.push(match other {
            Some((t, v)) => Undo::Sysctl { key: t.to_string(), value: v, set: String::new(), with: Vec::new() },
            None => Undo::Sysctl { key: key.to_string(), value: old, set: value.to_string(), with: if moved { each } else { Vec::new() } },
        });
        self.hold_params(&kept, put)
    }

    /// `Undo::Sysctl`, writing through `put`. An interface goes back to what it was before the change;
    /// one set to something else since keeps that, and one that came since goes with `all`.
    fn sysctl_back(&self, u: &Undo, put: &dyn Fn(&str, &str) -> Result<(), String>) -> Result<(), String> {
        let Undo::Sysctl { key, value, set, with } = u else { return Err("not a kernel parameter".into()) };
        let (each, kept) = self.along(key);
        put(&sysctl_path(key), value)?;
        let mut want = kept;
        if !with.is_empty() {
            want.extend(each.into_iter().filter_map(|(p, now)| if now == *set { with.iter().find(|(w, _)| *w == p).cloned() } else { Some((p, now)) }));
        }
        self.hold_params(&want, put)
    }

    /// Undo in reverse order; returns what was and wasn't rolled back, for the error message.
    fn undo_all(&self, undo: &[Undo], dir: &Path) -> String {
        let mut problems = Vec::new();
        for u in undo.iter().rev() {
            if let Err(e) = self.undo_one(u, dir) {
                problems.push(e);
            }
        }
        rollback_note(undo, &problems)
    }

    /// Reverse one step. Where something changed in a way it can't safely undo over (a link that
    /// points elsewhere now, a name that is taken again), it leaves it alone and says so.
    fn undo_one(&self, u: &Undo, dir: &Path) -> Result<(), String> {
        match u {
            Undo::File { path, existed: true, backup: Some(b), mode, uid, gid, labels, .. } => {
                let data = fs::read(dir.join(b)).map_err(|e| format!("{path}: backup unreadable: {e}"))?;
                self.root.write_labelled(path, &data, *mode, Some((*uid, *gid)), labels).map_err(|e| format!("{path}: {e}"))
            }
            // The change created it: remove it, if it is still there.
            Undo::File { path, existed: false, .. } => {
                if self.root.exists(path) {
                    self.root.remove(path).map_err(|e| format!("{path}: {e}"))?;
                }
                Ok(())
            }
            // A file that existed but has no backup: the engine never records that, so the manifest
            // was damaged or edited.
            Undo::File { path, .. } => Err(format!("{path}: no backup recorded")),
            Undo::Lines { path, .. } => {
                let _held = self.accounts_lock().map_err(|e| format!("{path}: {e}"))?;
                let (text, kept) = self.merged(u, dir)?;
                let meta = self.root.stat(path).ok_or_else(|| format!("{path}: no such file"))?;
                if self.root.read(path).ok().as_ref() != Some(&text) {
                    self.root.write_atomic(path, &text, meta.mode, Some((meta.uid, meta.gid))).map_err(|e| format!("{path}: {e}"))?;
                }
                // what stays as it is now is told like a problem: the person expects it to be gone
                if kept.is_empty() { Ok(()) } else { Err(kept.join("; ")) }
            }
            // 0.6.2 and older recorded a program's setuid bit with its mode, and not what the program was
            Undo::Mode { path, mode } if mode & 0o6000 != 0 && self.root.stat(path).is_some_and(|m| !m.is_dir) => {
                self.root.chmod(path, mode & 0o1777).map_err(|e| format!("{path}: {e}"))?;
                Err(format!("{path}: its setuid or setgid bit stays off, as the record doesn't say which program had it: if this is still the one, chmod {mode:o} {path}"))
            }
            Undo::Mode { path, mode } => self.root.chmod(path, *mode).map_err(|e| format!("{path}: {e}")),
            Undo::Privileges { path, of } => self.root.open_to_change(path).map_err(|e| e.to_string()).and_then(|f| of.give_back(f)).map_err(|e| format!("{path}: {e}")),
            Undo::Owner { path, uid, gid } => self.root.chown(path, *uid, *gid).map_err(|e| format!("{path}: {e}")),
            Undo::Sysctl { key, .. } => self.sysctl_back(u, &|p, v| self.put_sysctl(p, v)).map_err(|e| format!("{key}: {e}")),
            Undo::Run { argv } => {
                // As long as the step it undoes may take: reinstalling a package, or semodule
                // rebuilding the SELinux policy (a minute on a slow machine), is as slow going back.
                let o = run_step(argv, step_timeout(argv));
                if o.ok() { Ok(()) } else { Err(format!("{}: {}", argv.join(" "), o.reason())) }
            }
            // Remove the link only while it still points where this change left it; gone is fine.
            Undo::Unsymlink { path, target } => {
                match fs::read_link(self.root.p(path)) {
                    Ok(t) if t.to_string_lossy() == target.as_str() => match self.root.unlink_symlink(path, Some(target)) {
                        Ok(Some(_)) => Ok(()),
                        Ok(None) => Err(format!("{path} now points somewhere else; left alone")),
                        Err(e) => Err(format!("{path}: {e}")),
                    },
                    Ok(_) => Err(format!("{path} now points somewhere else; left alone")),
                    Err(_) => Ok(()),
                }
            }
            // Recreate the link unless something has taken its place.
            Undo::Resymlink { path, target } => {
                if self.root.exists(path) {
                    return Err(format!("{path} exists again; left alone"));
                }
                self.root.symlink(path, target).map_err(|e| format!("{path}: {e}"))
            }
            Undo::Rename { from, to } => {
                if fs::symlink_metadata(self.root.p(from)).is_err() {
                    return Err(format!("{from} is gone; nothing to move back"));
                }
                self.root.rename_noreplace(from, to).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists { format!("{to} exists again; {from} left alone") } else { format!("{from}: {e}") }
                })
            }
            Undo::Rmdir { path } => {
                // Only an empty directory we created is removed; anything else is left alone.
                let _ = self.root.rmdir(path);
                Ok(())
            }
            Undo::Irreversible { .. } => Ok(()),
            Undo::Socket { path, send } => match crate::sys::appstats::net::unix(&self.root.p(path).to_string_lossy(), send)? {
                r if r.trim().is_empty() => Ok(()),
                r => Err(format!("{path}: {}", r.trim())),
            },
        }
    }

    /// The lock the shadow tools hold while they rewrite an account file (lckpwdf(3)), and as long as they
    /// wait for it: a password set between this reading the file and writing it would be lost.
    fn accounts_lock(&self) -> Result<fs::File, String> {
        let f = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(self.root.p("/etc/.pwd.lock")).map_err(|e| format!("can't lock the account files: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            // SAFETY: all zero bytes are a valid flock (F_WRLCK is set below), about the whole file.
            let mut whole: libc::flock = unsafe { std::mem::zeroed() };
            whole.l_type = libc::F_WRLCK as libc::c_short;
            // SAFETY: a descriptor we own and a flock that outlives the call.
            if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETLK, &whole) } == 0 {
                return Ok(f);
            }
            if Instant::now() > deadline {
                return Err("another program has been changing the accounts for a while: try again when it is done".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// What taking an [`Undo::Lines`] back makes of its file, and what stays as it is now, in words. Undone
    /// at once, because a later step failed, what is there now is what the change left.
    fn merged(&self, u: &Undo, dir: &Path) -> Result<(Vec<u8>, Vec<String>), String> {
        let Undo::Lines { path, name, group, backup, left, sha256_after, .. } = u else { return Err("not an account file".into()) };
        let saved = fs::read(dir.join(backup)).map_err(|e| format!("{path}: backup unreadable: {e}"))?;
        let now = self.root.read(path).map_err(|e| format!("{path}: {e}"))?;
        if !crate::sys::manage::has_lines(path) {
            if left.is_some() && now != saved && self.fingerprint(path) != *sha256_after {
                return Err(format!("{path} changed since this change: putting {name} back as it was would undo what others changed in it too ({} holds it as it was)", dir.join(backup).display()));
            }
            return Ok((saved, Vec::new()));
        }
        let left = left.clone().unwrap_or_else(|| merge::part(path, name, *group, &now));
        merge::merge(path, name, *group, &saved, &left, &now)
    }

    /// Read what the change left of its account, for a rollback. A change that was cut off, or that 0.6.2 or an
    /// older version made (it saved the files whole), has no record of that: then what it is known to have
    /// done. Err when nobody can tell its doing from others'.
    fn settle(&self, rec: &mut Record, dir: &Path) -> Result<(), String> {
        let title = rec.undo.iter().find_map(|u| if let Undo::Run { argv } = u { merge::undone_by(argv) } else { None }).unwrap_or_else(|| rec.title.clone());
        let unknown = |path: &str, backup: &str| format!("{path} changed since, and what this change did to it isn't recorded ({} holds it as it was)", dir.join(backup).display());
        for u in &mut rec.undo {
            if let Undo::File { path, existed: true, backup: Some(b), sha256_after, .. } = u
                && crate::sys::manage::has_lines(path)
            {
                let Some((name, group)) = merge::whose(&title) else {
                    // (as it was already, so putting it back changes nothing)
                    if fs::read(dir.join(&*b)).ok() == self.root.read(path).ok() {
                        continue;
                    }
                    return Err(unknown(path, b));
                };
                *u = Undo::Lines { path: path.clone(), name: name.into(), group, backup: b.clone(), after: None, sha256_after: sha256_after.clone(), left: None };
            }
            let Undo::Lines { path, name, group, backup, after, sha256_after, left } = u else { continue };
            let read = |f: &str| fs::read(dir.join(f)).map_err(|e| format!("{path}: backup unreadable: {e}"));
            let now = self.root.read(path).map_err(|e| format!("{path}: {e}"))?;
            *left = Some(match after {
                Some(f) => read(f)?,
                None if !crate::sys::manage::has_lines(path) => Vec::new(),
                None if !sha256_after.is_empty() && self.fingerprint(path) == *sha256_after => merge::part(path, name, *group, &now),
                None => merge::left_by(&title, &rec.time, path, name, *group, &read(backup)?, &now).ok_or_else(|| unknown(path, backup))?,
            });
        }
        Ok(())
    }

    // ------------------------------------------------------------------ rollback / history

    /// Roll back a recorded change, or "latest" (the newest one that can be): restore every
    /// backup and run every inverse in reverse order, then the `after` commands, and mark it
    /// rolled back. Problems don't stop it: they are collected and returned as the error once the
    /// rest has been undone.
    pub fn rollback(&self, id: &str) -> Result<Record, String> {
        let id = if id == "latest" {
            self.history().into_iter().find(Record::undoable).map(|r| r.id).ok_or("nothing to roll back")?
        } else {
            id.to_string()
        };
        // The id becomes a directory name under changes/, so no path tricks.
        if id.contains('/') || id.contains("..") {
            return Err("invalid change id".into());
        }
        let dir = self.changes_dir().join(&id);
        let _lock = if self.dry_run { None } else { self.lock()? };
        let _signals = (self.root.is_real() && !self.dry_run).then(Signals::hold);
        let mut rec: Record = serde_json::from_slice(&fs::read(dir.join("manifest.json")).map_err(|_| format!("no change {id}"))?)
            .map_err(|e| format!("manifest unreadable: {e}"))?;
        // Still being applied: the record names a step in progress and its process is alive. This
        // process isn't applying anything while it rolls back (one change at a time), so a record
        // that names it was left by one of its own earlier applies (whose final save failed, say).
        rec.running = rec.interrupted.is_some() && rec.pid != 0 && process_start(rec.pid) == Some(rec.pid_start) && rec.pid != u64::from(std::process::id());
        if rec.rolled_back.is_some() {
            return Err(format!("{id} was already rolled back"));
        }
        if rec.running {
            return Err(format!("{id} is being applied right now (process {}); wait for it to finish", rec.pid));
        }
        if !rec.undoable() {
            return Err(format!("{id} can't be rolled back: every step was one-way (package changes, deletions, signals)"));
        }
        // An account that no longer fits is refused before anything is undone.
        let fits = |rec: &Record| rec.undo.iter().filter(|u| matches!(u, Undo::Lines { .. })).try_for_each(|u| self.merged(u, &dir).map(drop));
        self.settle(&mut rec, &dir).and_then(|_| fits(&rec)).map_err(|e| format!("{e}; nothing was changed"))?;
        if self.dry_run {
            return Ok(rec);
        }
        let mut problems = Vec::new();
        if let Some(step) = &rec.interrupted {
            problems.push(format!("this change was cut off during \"{step}\": the steps before it were undone, but check that one by hand"));
            // A backup that no saved undo entry names belongs to the step that was cut off: the process
            // died before that step's undo entry reached the manifest. Point the person to it.
            let kept: Vec<&str> = rec.undo.iter().filter_map(|u| if let Undo::File { backup: Some(b), .. } | Undo::Lines { backup: b, .. } = u { Some(b.as_str()) } else { None }).collect();
            let mut orphans: Vec<String> = fs::read_dir(&dir)
                .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".orig") && !kept.contains(&n.as_str())).collect())
                .unwrap_or_default();
            orphans.sort();
            for o in orphans {
                problems.push(format!("the original of the file it was changing is saved as {}", dir.join(o).display()));
            }
        }
        // Exact snapshots whose file changed after this change (decided before any undo runs, as
        // the commands' own undo rewrites the same files): those are left to that undo.
        let moved: Vec<String> = rec
            .undo
            .iter()
            .filter_map(|u| match u {
                Undo::File { path, exact: true, sha256_after, .. } if !sha256_after.is_empty() && self.fingerprint(path) != *sha256_after => Some(path.clone()),
                _ => None,
            })
            .collect();
        for (n, u) in rec.undo.iter().enumerate().rev() {
            if matches!(u, Undo::File { path, exact: true, .. } if moved.contains(path)) || rec.made_itself(u) {
                continue;
            }
            if let Err(e) = self.undo_later(&rec, n, u, &dir) {
                problems.push(e);
            }
        }
        for a in &rec.after {
            let o = run_after(a);
            if !o.ok() {
                problems.push(format!("{}: {}", a.join(" "), o.reason()));
            }
        }
        // Marked rolled back even when there were problems: everything else was undone, and the
        // problems are reported for the person to finish by hand.
        rec.rolled_back = Some(iso_utc(now_epoch()));
        rec.pid = 0;
        rec.pid_start = 0;
        let _ = write_private(&dir.join("manifest.json"), &serde_json::to_vec_pretty(&rec).unwrap_or_default());
        self.log(&serde_json::json!({"event": "rolled_back", "id": rec.id, "title": rec.title, "actor": actor(), "problems": problems}));
        if problems.is_empty() { Ok(rec) } else { Err(format!("rolled back with problems: {}", problems.join("; "))) }
    }

    /// What a rollback does with a file that is `now` so (None: it isn't there).
    fn back(&self, u: &Undo, dir: &Path, now: Option<&[u8]>) -> Back {
        let Undo::File { path, existed, backup, sha256_after, exact: false, after, sha256_step, .. } = u else { return Back::Copy };
        let read = |f: &Option<String>| f.as_ref().and_then(|f| fs::read(dir.join(f)).ok());
        let before = read(backup);
        // (what can't be read is undo_one's to report)
        if [sha256_after, sha256_step].contains(&&fingerprint_of(now)) || *existed != before.is_some() || before.as_deref() == now {
            return Back::Copy;
        }
        if sha256_after.is_empty() {
            // (after a removal there is nothing to lose)
            return if now.is_some() { Back::Unknown } else { Back::Copy };
        }
        let left = read(after).filter(|d| sha256(d) == *sha256_after);
        let known = left.is_some() || sha256_after == ABSENT;
        // (a link put in its place isn't the file this change wrote)
        let link = fs::symlink_metadata(self.root.p(path)).is_ok_and(|m| m.file_type().is_symlink());
        if !known || link {
            return Back::Over;
        }
        match (edits::take_back(path, before.as_deref(), left.as_deref(), now.unwrap_or_default()), now) {
            (Some(text), Some(_)) => Back::Own(text),
            // the change only added to it, and all of it is gone: it doesn't come back for that. One of the
            // system's own that was there before does
            (Some(text), None) if text.as_ref().is_none_or(Vec::is_empty) && (before.is_none() || path.contains("ctrlpanel") || path.ends_with("authorized_keys")) => Back::Own(None),
            (None, Some(now)) => edits::nearly(path, before.as_deref(), left.as_deref(), now).map_or(Back::Over, Back::Nearly),
            _ => Back::Over,
        }
    }

    /// Undo entry `n` of a change that is rolled back later. A file edited since keeps those edits where it is
    /// clear which lines are this change's, and isn't touched where none of them is left; where it isn't clear,
    /// the backup goes back, and the file as it was until then is kept beside it. Err also for what was done but
    /// the person has to know.
    fn undo_later(&self, rec: &Record, n: usize, u: &Undo, dir: &Path) -> Result<(), String> {
        let Undo::File { path, .. } = u else { return self.undo_one(u, dir) };
        let now = self.root.read(path).ok();
        // the file as it is now, beside the change's backups
        let keep = |text: &[u8]| {
            let kept = dir.join(format!("{n}.later"));
            write_private(&kept, text).map(|_| kept).map_err(|e| format!("{path} was edited after this change, and that couldn't be saved ({e}), so it is left as it is"))
        };
        let back = self.back(u, dir, now.as_deref());
        let is = now.as_deref().unwrap_or_default();
        let again = match &back {
            Back::Own(text) => self.set_again(rec, path, is, text.as_deref()),
            Back::Copy if matches!(u, Undo::File { exact: false, .. }) => self.set_again(rec, path, is, self.saved(u, dir).as_deref()),
            _ => None,
        };
        let nearly = if let Some(title) = again {
            Err(format!("{path}: a later change ({title}) had set or removed the same: look whether it is now as you want it"))
        } else if matches!(back, Back::Nearly(_)) { Err(format!("{path}: lines of this change were gone already. What was edited since stays, and what they had replaced is back: look at it")) } else { Ok(()) };
        match (back, now) {
            (Back::Copy, _) => self.undo_one(u, dir).and(nearly),
            // (no problem to report: with an older version's record it is nearly always the change's own doing)
            (Back::Unknown, text) => keep(&text.unwrap_or_default()).and_then(|_| self.undo_one(u, dir)),
            (Back::Own(text) | Back::Nearly(text), now) if text == now => nearly,
            (Back::Own(None) | Back::Nearly(None), _) => self.root.remove(path).map_err(|e| format!("{path}: {e}")).and(nearly),
            (Back::Own(Some(text)) | Back::Nearly(Some(text)), _) => {
                let meta = self.root.stat(path).ok_or_else(|| format!("{path}: no such file"))?;
                self.root.write_atomic(path, &text, meta.mode, Some((meta.uid, meta.gid))).map_err(|e| format!("{path}: {e}")).and(nearly)
            }
            (Back::Over, None) => {
                self.undo_one(u, dir)?;
                Err(format!("{path} was removed after this change, and is there again as it was before it"))
            }
            (Back::Over, Some(text)) => {
                let kept = keep(&text)?;
                self.undo_one(u, dir)?;
                Err(format!("{path} was edited after this change, and those edits went with it: the file as it was until now is {}", kept.display()))
            }
        }
    }

    /// The file as it was before a change; None where there was none, or it can't be read.
    fn saved(&self, u: &Undo, dir: &Path) -> Option<Vec<u8>> {
        let Undo::File { backup: Some(b), exact: false, .. } = u else { return None };
        fs::read(dir.join(b)).ok()
    }

    /// The title of a later change that still stands and had set again what a rollback of `rec` takes out of `path`, or
    /// had removed again what it brings back: that is `now` so and `then` so afterwards.
    fn set_again(&self, rec: &Record, path: &str, now: &[u8], then: Option<&[u8]>) -> Option<String> {
        let then = then.unwrap_or_default();
        if now == then {
            return None;
        }
        self.history().into_iter().filter(|r| r.created_ns > rec.created_ns && r.rolled_back.is_none()).find(|r| {
            let read = |f: &Option<String>| f.as_ref().and_then(|f| fs::read(self.changes_dir().join(&r.id).join(f)).ok());
            r.undo.iter().any(|u| matches!(u, Undo::File { path: p, backup, after, sha256_after, .. } if p == path && read(after).or_else(|| (sha256_after == ABSENT).then(Vec::new)).is_some_and(|a| edits::set_again(now, then, &read(backup).unwrap_or_default(), &a))))
        }).map(|r| crate::util::sanitize(&r.title))
    }

    /// The files of a change that were edited since, by their place in its undo list, with what a rollback
    /// does about that: for its preview.
    pub fn edited_since(&self, rec: &Record) -> HashMap<usize, Since> {
        let dir = self.changes_dir().join(&rec.id);
        let (mut then, mut out) = (HashMap::new(), HashMap::new());
        for (n, u) in rec.undo.iter().enumerate().rev() {
            // (account files go line by line: Engine::settle)
            let Undo::File { path, backup, exact: false, .. } = u else { continue };
            if crate::sys::manage::has_lines(path) {
                continue;
            }
            // what an entry before it finds there is what this one leaves
            let now = then.remove(path).unwrap_or_else(|| self.root.read(path).ok());
            let copy = || backup.as_ref().and_then(|b| fs::read(dir.join(b)).ok());
            let left = match self.back(u, &dir, now.as_deref()) {
                Back::Copy => {
                    let then = copy();
                    if self.set_again(rec, path, now.as_deref().unwrap_or_default(), then.as_deref()).is_some() {
                        out.insert(n, Since::Again);
                    }
                    then
                }
                Back::Unknown => {
                    out.insert(n, Since::Unknown);
                    copy()
                }
                Back::Own(text) => {
                    let again = || self.set_again(rec, path, now.as_deref().unwrap_or_default(), text.as_deref()).is_some();
                    out.insert(n, if text == now { Since::Undone } else if again() { Since::Again } else { Since::Stays });
                    text
                }
                Back::Nearly(text) => {
                    out.insert(n, Since::Nearly);
                    text
                }
                Back::Over => {
                    out.insert(n, if now.is_some() { Since::Lost } else { Since::Removed });
                    copy()
                }
            };
            then.insert(path.clone(), left);
        }
        out
    }

    /// The titles of the panel's later changes that wrote to `path` and still stand: whose doing the edits
    /// since `rec` are, as far as the panel knows.
    pub fn later_changes(&self, rec: &Record, path: &str) -> Vec<String> {
        let wrote = |r: &Record| r.undo.iter().any(|u| matches!(u, Undo::File { path: p, .. } if p == path));
        self.history().into_iter().filter(|r| r.created_ns > rec.created_ns && r.rolled_back.is_none() && wrote(r)).map(|r| r.title).collect()
    }

    /// The person confirmed a change that had a lockout guard (they can still connect, so it
    /// stays). Recorded in its manifest and logged as "kept", so the history and the journal
    /// tell a kept change from one whose safety timer undid it after the session was lost.
    pub fn confirm(&self, id: &str) -> Result<Record, String> {
        if id.contains('/') || id.contains("..") {
            return Err("invalid change id".into());
        }
        let dir = self.changes_dir().join(id);
        let _lock = self.lock()?;
        let mut rec: Record = serde_json::from_slice(&fs::read(dir.join("manifest.json")).map_err(|_| format!("no change {id}"))?)
            .map_err(|e| format!("manifest unreadable: {e}"))?;
        rec.kept = Some(iso_utc(now_epoch()));
        write_private(&dir.join("manifest.json"), &serde_json::to_vec_pretty(&rec).unwrap_or_default()).map_err(|e| format!("can't record it: {e}"))?;
        self.log(&serde_json::json!({"event": "kept", "id": rec.id, "title": rec.title, "source": rec.source, "actor": actor()}));
        Ok(rec)
    }

    /// Err when the history exists but this user can't read it: it is root-only, because the
    /// backups in it can hold secrets (a copy of /etc/shadow, for one).
    pub fn history_access(&self) -> Result<(), String> {
        match fs::read_dir(self.changes_dir()) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err("the change history is readable by root only (its backups can hold secrets): run ctrlpanel with sudo".into()),
            _ => Ok(()),
        }
    }

    /// Every recorded change, newest first. Unreadable or damaged manifests are skipped.
    pub fn history(&self) -> Vec<Record> {
        let mut recs: Vec<Record> = fs::read_dir(self.changes_dir())
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| fs::read(e.path().join("manifest.json")).ok())
                    .filter_map(|b| serde_json::from_slice(&b).ok())
                    .collect()
            })
            .unwrap_or_default();
        // Newest first. The id has one-second resolution; created_ns orders changes made within the
        // same second, and the id orders the old records that have no created_ns.
        recs.sort_by(|a: &Record, b| b.created_ns.cmp(&a.created_ns).then_with(|| b.id.cmp(&a.id)));
        for r in &mut recs {
            // Not stored: worked out each time from whether the applying process is still alive.
            r.running = r.interrupted.is_some() && r.rolled_back.is_none() && r.pid != 0 && process_start(r.pid) == Some(r.pid_start);
        }
        recs
    }

    /// A new change id: compact UTC time and a slug of the title (lower case, each run of other
    /// characters as one hyphen, at most 40 characters), with -2, -3... added if it is taken.
    fn new_id(&self, title: &str) -> String {
        let slug: String = title
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .split('-')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        let slug: String = slug.chars().take(40).collect();
        let base = format!("{}-{}", compact_utc(now_epoch()), slug);
        let mut id = base.clone();
        let mut n = 2;
        while self.changes_dir().join(&id).exists() {
            id = format!("{base}-{n}");
            n += 1;
        }
        id
    }

    /// Append an event to changes.log (one JSON object per line, root-only) and send it to the
    /// journal when this is the real system and logger(1) is installed.
    fn log(&self, event: &serde_json::Value) {
        let mut line = serde_json::json!({"time": iso_utc(now_epoch())});
        if let (Some(obj), Some(ev)) = (line.as_object_mut(), event.as_object()) {
            obj.extend(ev.clone());
        }
        let path = self.state_dir().join("changes.log");
        let _ = fs::create_dir_all(self.state_dir());
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
            use std::io::Write;
            let _ = writeln!(f, "{line}");
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        if self.root.is_real() && which("logger") {
            self.journal(&line);
        }
    }

    /// A readable MESSAGE (key=value, so plain syslog forwarding keeps the facts) plus
    /// CTRLPANEL_* fields and the full event as JSON for structured searches:
    /// `journalctl -t ctrlpanel CTRLPANEL_EVENT=applied -o json`.
    fn journal(&self, line: &serde_json::Value) {
        // A field as one line of text: each line of the entry is one field, so a value can't hold a
        // line break.
        let get = |k: &str| line.get(k).map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).unwrap_or_default().replace(['\n', '\r'], " ");
        let event = get("event");
        let mut msg = format!("{event}: {}", get("title"));
        for k in ["id", "source", "actor", "step", "error"] {
            let v = get(k);
            if !v.is_empty() {
                msg.push_str(&format!(" {k}=\"{}\"", v.replace('"', "'")));
            }
        }
        // One FIELD=value per line (see systemd.journal-fields(7)). PRIORITY 4 is warning, for
        // failures, and 5 notice; SYSLOG_FACILITY 10 is authpriv in RFC 5424's numbering, as sudo uses.
        let fields = format!(
            "MESSAGE={msg}\nPRIORITY={}\nSYSLOG_FACILITY=10\nSYSLOG_IDENTIFIER=ctrlpanel\nCTRLPANEL_EVENT={event}\nCTRLPANEL_CHANGE_ID={}\nCTRLPANEL_ACTOR={}\nCTRLPANEL_JSON={}\n",
            if event == "failed" { 4 } else { 5 },
            get("id"),
            get("actor"),
            line.to_string().replace(['\n', '\r'], " ")
        );
        // logger --journald reads the entry from a file (commands run here get no stdin); it is
        // written in the root-only state directory.
        let tmp = self.state_dir().join("journal-entry.tmp");
        let sent = write_private(&tmp, fields.as_bytes()).is_ok() && run_owned(&owned(&["logger", &format!("--journald={}", tmp.display())])).ok();
        let _ = fs::remove_file(&tmp);
        // No --journald (a logger built without systemd support, or no journal): plain syslog.
        if !sent {
            let _ = run_owned(&owned(&["logger", "-t", "ctrlpanel", "-p", "authpriv.notice", "--", &format!("{msg} {line}")]));
        }
    }
}

/// Whether the panel wrote `path` because it can hold a password: an SMB share's credentials, a crontab's
/// variables for a job run now. The preview names such a file and never shows what is in it, before or
/// after.
pub(crate) fn secret_file(path: &str) -> bool {
    path.starts_with("/etc/ctrlpanel/cifs/") || path.starts_with("/run/ctrlpanel-run-")
}

/// fstab, or the options of a line of it, with the values of the password options (mount.cifs(8):
/// password=, pass=, password2=) left out.
pub(crate) fn hide_passwords(text: &str) -> String {
    let option = |o: &str| match o.split_once('=') {
        Some((k @ ("password" | "pass" | "password2"), v)) => format!("{k}=(hidden){}", &v[v.trim_end().len()..]),
        _ => o.to_string(),
    };
    text.split_inclusive(char::is_whitespace).map(|w| w.split(',').map(option).collect::<Vec<_>>().join(",")).collect()
}

/// Whether `text` has the mark of a private key (PEM, OpenSSH or PGP armour, a PuTTY key file) or of a key
/// that OpenVPN's two ends share: the preview says one is written, never what it is.
pub fn is_private_key(text: &str) -> bool {
    ["PRIVATE KEY-----", "PRIVATE KEY ----", "PRIVATE KEY BLOCK-----", "BEGIN OpenVPN Static key", "BEGIN OpenVPN tls-crypt-v2"].iter().any(|m| text.contains(m)) || text.trim_start().starts_with("PuTTY-User-Key-File-")
}

/// Keep what a change left of `path` as `name` in its directory. Not a private key or a password: the
/// change may have been about bringing it to one place only, and a rollback takes it away from there.
fn keep_after(dir: &Path, name: String, path: &str, data: &[u8]) -> Option<String> {
    let kept = data.len() <= edits::LARGEST && !secret_file(path) && !is_private_key(&String::from_utf8_lossy(data));
    (kept && write_private(&dir.join(&name), data).is_ok()).then_some(name)
}

/// Write a root-only file atomically: a temporary file (0600 from the start), flushed to disk,
/// renamed over the old one. A manifest is never left half-written, and a backup is on disk
/// before the file it saves is replaced.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    // A temporary file left by a crash would make create_new fail.
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        // On disk before the rename, so after a crash the name never points at unwritten data.
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            // Flush the directory too, which makes the rename itself durable.
            let _ = fs::File::open(dir).and_then(|d| d.sync_all());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Display-only shell quoting.
///
/// A word made only of safe characters is shown as it is; anything else is put in single
/// quotes, each ' written as '"'"' (close, a quoted quote, reopen). The engine itself runs
/// commands as argument lists, never through a shell.
pub fn shell_quote(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if !a.is_empty() && a.chars().all(|c| c.is_alphanumeric() || "-_./:=@%+,".contains(c)) {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', r#"'"'"'"#))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The table t with t[i * (b.len() + 1) + j] the length of the longest common subsequence of a[i..] and
/// b[j..], filled in from the end. Its callers limit both sides.
fn common<T: PartialEq>(a: &[T], b: &[T]) -> Vec<u16> {
    let (n, m) = (a.len(), b.len());
    let mut t = vec![0u16; (n + 1) * (m + 1)];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i * (m + 1) + j] = if a[i] == b[j] {
                t[(i + 1) * (m + 1) + j + 1] + 1
            } else {
                t[(i + 1) * (m + 1) + j].max(t[i * (m + 1) + j + 1])
            };
        }
    }
    t
}

/// Line diff (longest common subsequence) with context folding, for previews of config edits.
pub fn diff(old: &str, new: &str) -> Vec<PreviewLine> {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // The table below has (n+1)(m+1) cells: 3000 lines a side is about 18 MB of u16, and keeps
    // every count within u16.
    if a.len() > 3000 || b.len() > 3000 {
        return vec![pl(Pk::Info, format!("  (large file: {} -> {} lines)", a.len(), b.len()))];
    }
    let (n, m) = (a.len(), b.len());
    let t = common(&a, &b);
    // Walk the table from the start: equal lines are context; otherwise take the side that keeps
    // the longer common subsequence, deleting first on a tie, so a replaced line shows - then +.
    let mut ops: Vec<(Pk, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            ops.push((Pk::Ctx, a[i]));
            i += 1;
            j += 1;
        } else if i < n && (j == m || t[(i + 1) * (m + 1) + j] >= t[i * (m + 1) + j + 1]) {
            ops.push((Pk::Del, a[i]));
            i += 1;
        } else {
            ops.push((Pk::Add, b[j]));
            j += 1;
        }
    }
    // Context is kept within two lines of a change; longer unchanged runs fold into a count.
    let near_change = |k: usize| ops[k.saturating_sub(2)..(k + 3).min(ops.len())].iter().any(|(p, _)| *p != Pk::Ctx);
    let mut out = Vec::new();
    let mut skipped = 0;
    for (k, (kind, line)) in ops.iter().enumerate() {
        if *kind == Pk::Ctx && !near_change(k) {
            skipped += 1;
            continue;
        }
        if skipped > 0 {
            out.push(pl(Pk::Ctx, format!("  … {skipped} unchanged line(s)")));
            skipped = 0;
        }
        let mark = match kind {
            Pk::Add => "+",
            Pk::Del => "-",
            _ => " ",
        };
        out.push(pl(*kind, format!("{mark} {line}")));
    }
    if skipped > 0 {
        out.push(pl(Pk::Ctx, format!("  … {skipped} unchanged line(s)")));
    }
    out
}

/// How long a Run step, or its undo, may take: a step can be a package installation from a slow
/// mirror, or an SELinux policy rebuild, and its undo is as slow.
const STEP_TIMEOUT: Duration = Duration::from_secs(1800);

/// The bytes of `new`, a text made from the file that holds `old`: a line it keeps is as it was in the file.
/// A plan reads text, where bytes that aren't UTF-8 (a Latin-1 name in a comment of /etc/fstab) are
/// replacement characters, and those were written back in their place. Err for such a line the plan changed,
/// as what it should be then isn't known.
fn as_it_was_written(old: &[u8], new: &str) -> Result<Vec<u8>, String> {
    const LOST: char = char::REPLACEMENT_CHARACTER;
    if std::str::from_utf8(old).is_ok() {
        return Ok(new.as_bytes().to_vec());
    }
    let mut raw: HashMap<String, std::collections::VecDeque<&[u8]>> = Default::default();
    for l in old.split(|b| *b == b'\n') {
        let text = String::from_utf8_lossy(l);
        if text.contains(LOST) {
            raw.entry(text.into_owned()).or_default().push_back(l);
        }
    }
    let mut out: Vec<&[u8]> = Vec::new();
    for l in new.split('\n') {
        out.push(if !l.contains(LOST) { l.as_bytes() } else { raw.get_mut(l).and_then(|q| q.pop_front()).ok_or("has characters that aren't UTF-8 in a line this changes, and they would be lost: convert the file first (iconv -f latin1 -t utf8)")? });
    }
    Ok(out.join(&b'\n'))
}

/// How long a package manager may take: a full upgrade from a slow mirror can run for hours, and
/// stopping apt or dnf halfway through installing leaves half-configured packages behind (dpkg
/// "was interrupted"), which is worse than waiting.
const PACKAGE_TIMEOUT: Duration = Duration::from_secs(4 * 3600);

/// How long a btrfs balance may take: it moves the file system's data, days of it on a big one, and
/// stopping it is a failure where nothing failed.
const BALANCE_TIMEOUT: Duration = Duration::from_secs(30 * 24 * 3600);

/// The time limit for a command: longer for package managers and a balance.
fn step_timeout(argv: &[String]) -> Duration {
    let prog = argv.first().map(|a| a.rsplit('/').next().unwrap_or(a)).unwrap_or("");
    if prog == "btrfs" && argv.get(1).is_some_and(|a| a == "balance") {
        return BALANCE_TIMEOUT;
    }
    if matches!(prog, "apt-get" | "apt" | "aptitude" | "dpkg" | "unattended-upgrade" | "dnf" | "dnf5" | "yum" | "microdnf" | "pacman" | "zypper" | "flatpak" | "snap") { PACKAGE_TIMEOUT } else { STEP_TIMEOUT }
}

/// What a rollback did, for the end of a failed change's message: everything was rolled back;
/// or nothing had run yet; or some steps can't be undone (a package upgrade, a deleted file) and
/// stay done; or undoing some failed.
fn rollback_note(undo: &[Undo], problems: &[String]) -> String {
    let kept: Vec<&str> = undo.iter().filter_map(|u| if let Undo::Irreversible { what } = u { Some(what.as_str()) } else { None }).collect();
    let undone = undo.len() - kept.len();
    let mut note = if undo.is_empty() {
        "; nothing had run before it, so there was nothing to roll back".to_string()
    } else if kept.is_empty() {
        "; everything done before it was rolled back".to_string()
    } else if undone == 0 {
        format!("; nothing was rolled back: what ran before it can't be undone ({})", kept.join("; "))
    } else {
        format!("; the rest was rolled back, apart from what can't be undone ({})", kept.join("; "))
    };
    if !problems.is_empty() {
        note.push_str(&format!("; rollback problems: {}", problems.join("; ")));
    }
    note
}

/// How long an `after` command (a reload, daemon-reload, the boot menu's regeneration, every
/// AppArmor profile reloaded) may take: more than a plain command's 30 seconds, which a big GRUB
/// menu or many profiles on a slow machine can need.
const AFTER_TIMEOUT: Duration = Duration::from_secs(300);

/// Run an `after` command. One that restarts a service meets systemd's start limit as a step does: a
/// change and its rollback within seconds left sshd stopped.
fn run_after(argv: &[String]) -> crate::util::Output {
    run_with_start_limit_retry(argv, AFTER_TIMEOUT)
}

/// Run a command that may start a unit ([`run_starting`]).
fn run_with_start_limit_retry(argv: &[String], timeout: Duration) -> crate::util::Output {
    run_starting(argv, timeout, &|argv, timeout| crate::util::run_timeout(&argv.iter().map(String::as_str).collect::<Vec<_>>(), timeout))
}

/// Run a command through `run`. systemd refuses a `systemctl start`, `restart` or `enable --now` of a unit
/// that started five times in the last ten seconds (StartLimitBurst within StartLimitIntervalSec), as quick
/// changes and rollbacks make it do; until somebody clears the counter the unit is down then, and the
/// sockets that start it with it: journald loses messages, sshd refuses connections. So the counter is
/// cleared before, whatever `systemctl reset-failed` says to that. Refused all the same, it is cleared once
/// more and the command repeated. The `try-` forms start nothing that isn't running: a unit that has failed
/// stays down, and stays among the failed ones, where the Dashboard and monitoring look for it.
fn run_starting(argv: &[String], timeout: Duration, run: &dyn Fn(&[String], Duration) -> crate::util::Output) -> crate::util::Output {
    let short = Duration::from_secs(30);
    let ask = |property: &str, unit: &str| run(&owned(&["systemctl", "show", "-p", property, "--value", "--", unit]), short).out;
    if let Some(mut reset) = start_reset(argv, &ask) {
        // (a `try-` form)
        if start_again(argv) != argv {
            let units = reset.split_off(3);
            reset.extend(units.into_iter().filter(|u| matches!(ask("ActiveState", u).trim(), "active" | "reloading")));
        }
        if reset.len() > 3 {
            let _ = run(&reset, short);
        }
    }
    let o = run(argv, timeout);
    match start_limit_reset(argv, &o, &ask) {
        Some(reset) => {
            let _ = run(&reset, short);
            run(&start_again(argv), timeout)
        }
        None => o,
    }
}

/// The command to repeat after systemd refused a start. The unit is stopped by then: `try-restart` and
/// `try-reload-or-restart` would find it so, do nothing and say that all is well, with sshd down. That
/// they tried to start it means that it ran before.
fn start_again(argv: &[String]) -> Vec<String> {
    argv.iter().map(|a| if matches!(a.as_str(), "try-restart" | "condrestart" | "try-reload-or-restart" | "reload-or-try-restart") { "restart".to_string() } else { a.clone() }).collect()
}

/// A package manager asked the mirror for a file it no longer has: its metadata was out of date
/// (a mirror replaces a package's file when a newer version comes out). The command that
/// refreshes the metadata, to run before trying once more: apt-get update, dnf with --refresh,
/// yum's expire-cache. None otherwise, and for pacman, where refreshing without upgrading would be
/// a partial upgrade.
fn stale_metadata_refresh(argv: &[String], o: &crate::util::Output) -> Option<Vec<String>> {
    let prog = argv.first().map(|a| a.rsplit('/').next().unwrap_or(a)).unwrap_or("");
    let all = format!("{}\n{}", o.err, o.out);
    let s = |v: &[&str]| Some(v.iter().map(|x| x.to_string()).collect());
    match prog {
        "apt-get" | "apt" if all.contains("Failed to fetch") && all.contains("404") && !argv.iter().any(|a| a == "update") => s(&["apt-get", "update"]),
        "dnf" | "dnf5" if all.contains("All mirrors were tried") || (all.contains("Cannot download") && all.contains("404")) => s(&["dnf", "-q", "makecache", "--refresh"]),
        "yum" if all.contains("All mirrors were tried") || all.contains("[Errno 14] HTTP Error 404") => s(&["yum", "clean", "expire-cache"]),
        _ => None,
    }
}

/// dpkg's lock was held by another package run, such as unattended-upgrades' daily one (a
/// machine that was off runs it soon after boot: its timers are Persistent=true). apt-get gives
/// up at once then; only the apt front end waits by default (Binary::apt::DPkg::Lock::Timeout
/// "-1"). The same command told to wait up to ten minutes for the lock (DPkg::Lock::Timeout,
/// apt's configure-index), to run once more; None otherwise, or when it waited already.
fn lock_wait_retry(argv: &[String], o: &crate::util::Output) -> Option<Vec<String>> {
    let prog = argv.first().map(|a| a.rsplit('/').next().unwrap_or(a)).unwrap_or("");
    let all = format!("{}\n{}", o.err, o.out);
    let held = all.contains("Could not get lock") || all.contains("Unable to acquire the dpkg frontend lock") || all.contains("Unable to lock the administration directory");
    if !matches!(prog, "apt-get" | "apt") || !held || argv.iter().any(|a| a.to_ascii_lowercase().starts_with("dpkg::lock::timeout")) {
        return None;
    }
    let mut v = vec![argv[0].clone(), "-o".to_string(), "DPkg::Lock::Timeout=600".to_string()];
    v.extend(argv[1..].iter().cloned());
    Some(v)
}

/// A forced unmount (umount -f, possibly under timeout) that found the mount busy. umount -f
/// first aborts the requests waiting on the unreachable server (the file system's umount_begin),
/// then finds the mount still held by whatever was waiting in one, such as a statfs from a
/// health check: that lets go a moment later, and the same command then unmounts it.
fn forced_umount_busy(argv: &[String], o: &crate::util::Output) -> bool {
    let all = format!("{}\n{}", o.err, o.out);
    // util-linux says "target is busy"; nfs-utils' umount.nfs and umount.nfs4, "device is busy"
    forced_umount(argv) && (all.contains("target is busy") || all.contains("device is busy"))
}

/// umount -f (or --force, or -f among other short options), possibly under timeout(1).
fn forced_umount(argv: &[String]) -> bool {
    let at = argv.iter().position(|a| a.rsplit('/').next() == Some("umount"));
    at.is_some_and(|i| argv[i + 1..].iter().any(|a| a == "-f" || a == "--force" || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))))
}

/// A forced unmount that ran out of time with its mount point already off the mount table
/// (`mounts`, /proc/self/mounts): NFS's last calls to an unreachable server, as the file system
/// goes, can outlast the unmount itself. That is an unmount done, not a failure.
fn forced_umount_done(argv: &[String], o: &crate::util::Output, mounts: &str) -> bool {
    let Some(target) = argv.last().map(|t| t.trim_end_matches('/')) else { return false };
    o.code == 124 && forced_umount(argv) && target.starts_with('/') && !mounts.lines().any(|l| l.split(' ').nth(1).is_some_and(|m| crate::sys::storage::unescape(m) == target))
}

thread_local! {
    /// Warnings of the change being applied on this thread (a change runs on one thread):
    /// collected into its record when it is done.
    static WARNINGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn warn(w: String) {
    WARNINGS.with(|v| v.borrow_mut().push(w));
}

/// `apt-get update` that failed only because some sources did (a repository that moved, lost
/// its Release file or its key) while others refreshed: apt exits 100 then, though the lists
/// that did refresh are good to use. What to tell the person, or None where it isn't that.
fn apt_update_partial(argv: &[String], o: &crate::util::Output) -> Option<String> {
    let prog = argv.first().map(|a| a.rsplit('/').next().unwrap_or(a)).unwrap_or("");
    if o.ok() || !matches!(prog, "apt-get" | "apt") || argv.last().map(String::as_str) != Some("update") {
        return None;
    }
    let u = crate::sys::packages::parse_apt_update(&format!("{}\n{}", o.out, o.err));
    if u.refreshed == 0 || u.failed.is_empty() {
        return None;
    }
    let list = u.failed.iter().map(|(src, why)| format!("{src} ({why})")).collect::<Vec<_>>().join("; ");
    let hint = u.failed.iter().find_map(|(src, _)| crate::sys::packages::moved_repo(src)).unwrap_or("Packages > Sources turns a source off, or fixes its address");
    Some(format!("{} package source{} didn't refresh and {} left out: {list}. {hint}", u.failed.len(), if u.failed.len() == 1 { "" } else { "s" }, if u.failed.len() == 1 { "is" } else { "are" }))
}

/// Run a step's command; once more, waiting for dpkg's lock, when another package run held it
/// ([`lock_wait_retry`]); and once more after refreshing the metadata when it failed only
/// because that was out of date ([`stale_metadata_refresh`]). The output says which.
fn run_step(argv: &[String], timeout: Duration) -> crate::util::Output {
    let mut o = run_with_start_limit_retry(argv, timeout);
    // one broken package source doesn't stop the change: the others refreshed
    if let Some(w) = apt_update_partial(argv, &o) {
        warn(w);
        o.code = 0;
        return o;
    }
    let mut tries = 1;
    while !o.ok() && tries < 4 && forced_umount_busy(argv, &o) {
        std::thread::sleep(Duration::from_secs(2));
        o = run_with_start_limit_retry(argv, timeout);
        tries += 1;
    }
    if !o.ok() && forced_umount_done(argv, &o, &std::fs::read_to_string("/proc/self/mounts").unwrap_or_default()) {
        o = crate::util::Output { code: 0, err: format!("({}, with the mount already off: the file system's last calls to the unreachable server outlasted the unmount)\n", o.err.trim()), out: o.out };
    }
    if tries > 1 {
        // the first line is what a failure reports (Output::reason): umount's own, then this
        let note = format!("the mount was busy: umount -f ran {tries} times, 2 s apart");
        o.err = if o.ok() { format!("({note})\n{}", o.err) } else { format!("{} ({note})\n{}", o.reason(), o.err) };
    }
    if o.ok() {
        return o;
    }
    let mut argv = argv.to_vec();
    if let Some(waiting) = lock_wait_retry(&argv, &o) {
        o = run_with_start_limit_retry(&waiting, timeout);
        o.err = format!("(another package run held dpkg's lock: this waited for it, up to 10 minutes, then ran again)\n{}", o.err);
        if o.ok() {
            return o;
        }
        argv = waiting;
    }
    match stale_metadata_refresh(&argv, &o) {
        Some(refresh) if crate::util::run_timeout(&refresh.iter().map(String::as_str).collect::<Vec<_>>(), Duration::from_secs(600)).ok() => {
            let mut again = run_with_start_limit_retry(&argv, timeout);
            again.err = format!("(the package metadata was out of date: {} refreshed it, then this ran again)\n{}", refresh.join(" "), again.err);
            again
        }
        _ => o,
    }
}

/// The `systemctl reset-failed` to run before retrying `argv`, if it failed on the start limit. What
/// systemctl says of that changes ("Job for ssh.service failed." alone, systemd 255), so systemd is asked
/// (`ask`: a property of a unit). A socket that starts the service hits a limit of its own with it,
/// and unless that is reset too the service can't start again: Ubuntu's ssh.socket.
fn start_limit_reset(argv: &[String], o: &crate::util::Output, ask: &dyn Fn(&str, &str) -> String) -> Option<Vec<String>> {
    if o.ok() {
        return None;
    }
    let reset = start_reset(argv, ask)?;
    let text = format!("{}\n{}", o.err, o.out);
    let said = text.contains("attempted too often") || text.contains("start-limit-hit");
    (said || reset[3..].iter().any(|u| ask("Result", u).contains("start-limit-hit"))).then_some(reset)
}

/// A systemctl command that does two things, so a failure can leave the first one done:
/// enable, disable, mask or unmask with --now.
fn two_part_systemctl(argv: &[String]) -> bool {
    argv.first().is_some_and(|a| a == "systemctl" || a.ends_with("/systemctl")) && argv.iter().any(|a| a == "--now") && argv.iter().any(|a| matches!(a.as_str(), "enable" | "disable" | "mask" | "unmask"))
}

/// The units `systemctl enable --now UNITS` starts (none for any other command): the words after
/// `enable` that aren't options.
fn enable_now_units(argv: &[String]) -> Vec<String> {
    if !argv.first().is_some_and(|a| a == "systemctl" || a.ends_with("/systemctl")) || !argv.iter().any(|a| a == "--now") {
        return Vec::new();
    }
    match argv.iter().position(|a| a == "enable") {
        Some(i) => argv[i + 1..].iter().filter(|a| !a.starts_with('-')).cloned().collect(),
        None => Vec::new(),
    }
}

/// `systemctl reset-failed -- UNITS` for a systemctl command that starts units, or None for anything else.
/// What triggers them (`ask`: a property of a unit) is among them: a socket has a counter of its own.
fn start_reset(argv: &[String], ask: &dyn Fn(&str, &str) -> String) -> Option<Vec<String>> {
    const STARTS: [&str; 7] = ["start", "restart", "try-restart", "condrestart", "reload-or-restart", "try-reload-or-restart", "reload-or-try-restart"];
    if !argv.first().is_some_and(|a| a == "systemctl" || a.ends_with("/systemctl")) {
        return None;
    }
    let verb = argv.iter().position(|a| STARTS.contains(&a.as_str()) || a == "enable" && argv.iter().any(|a| a == "--now"))?;
    let mut units: Vec<String> = argv[verb + 1..].iter().filter(|a| !a.starts_with('-')).cloned().collect();
    if units.is_empty() {
        return None;
    }
    let triggers: Vec<String> = units.iter().flat_map(|u| ask("TriggeredBy", u).split_whitespace().map(str::to_string).collect::<Vec<_>>()).collect();
    units.extend(triggers);
    Some(owned(&["systemctl", "reset-failed", "--"]).into_iter().chain(units).collect())
}

/// Whole plans run against a temporary root, so files, modes, links and the change history
/// are real; the commands they run are harmless ones (true, false, grep, sleep).
#[cfg(test)]
mod tests {
    /// The units `enable --now` starts, and nothing for other commands.
    #[test]
    fn enable_now_unit_names() {
        let v = |a: &[&str]| enable_now_units(&owned(a));
        assert_eq!(v(&["systemctl", "enable", "--now", "autofs"]), ["autofs"]);
        assert_eq!(v(&["systemctl", "--now", "enable", "-q", "a.timer", "b.timer"]), ["a.timer", "b.timer"]);
        assert!(v(&["systemctl", "enable", "autofs"]).is_empty(), "enable alone starts nothing");
        assert!(v(&["systemctl", "disable", "--now", "autofs"]).is_empty());
        assert!(v(&["mount", "enable", "--now"]).is_empty());
    }

    use super::*;

    /// A check of the panel's own gives its reason, not a page of shell in front of it; a command somebody
    /// knows is named, and so is a script that says nothing.
    #[test]
    fn a_failed_script_gives_its_reason() {
        let long = "true # ".to_string() + &"x".repeat(80);
        assert_eq!(Step::check(&["sh", "-c", &long]).failed("validation failed: logind isn't running"), "logind isn't running");
        assert!(Step::check(&["sh", "-c", &long]).failed("validation failed: exit 1").starts_with("sh -c true"));
        assert_eq!(Step::check(&["visudo", "-c"]).failed("validation failed: syntax error"), "visudo -c: validation failed: syntax error");
        assert_eq!(Step::check(&["sh", "-n", "/etc/x"]).failed("bad"), "sh -n /etc/x: bad");
    }

    /// A file with a Latin-1 comment keeps it when another line changes, and gets it back with a rollback.
    #[test]
    fn a_line_that_is_not_utf8_stays_as_it_is() {
        let root = temp_root("latin1");
        let old = b"# J\xf6rg's disk\n/dev/sdb1 /srv ext4 defaults 0 2\n# J\xe4rg's\n";
        root.write_atomic("/etc/fstab", old, 0o644, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let write = |from: &str, to: &str| {
            let text = root.read_string("/etc/fstab").unwrap();
            assert!(text.contains(from));
            e.apply(&Plan::new("Edit", "test").step(Step::Write { path: "/etc/fstab".into(), content: text.replace(from, to), mode: 0o644 }))
        };
        let rec = write("defaults", "noatime").unwrap();
        assert_eq!(root.read("/etc/fstab").unwrap(), b"# J\xf6rg's disk\n/dev/sdb1 /srv ext4 noatime 0 2\n# J\xe4rg's\n");
        e.rollback(&rec.id).unwrap();
        assert_eq!(root.read("/etc/fstab").unwrap(), old);
        // the line itself changed: what those bytes were meant to be isn't guessed
        let err = write("'s disk", "'s old disk").unwrap_err();
        assert!(err.contains("aren't UTF-8") && root.read("/etc/fstab").unwrap() == old, "{err}");
        let _ = fs::remove_dir_all(&root.0);
    }

    /// What a failed change's message says about its rollback.
    #[test]
    fn rollback_notes() {
        let up = Undo::Irreversible { what: "apt-get update".into() };
        let file = Undo::Run { argv: vec!["true".into()] };
        assert_eq!(rollback_note(&[], &[]), "; nothing had run before it, so there was nothing to roll back");
        assert_eq!(rollback_note(std::slice::from_ref(&file), &[]), "; everything done before it was rolled back");
        assert_eq!(rollback_note(std::slice::from_ref(&up), &[]), "; nothing was rolled back: what ran before it can't be undone (apt-get update)");
        assert!(rollback_note(&[file, up], &["x: failed".into()]).ends_with("can't be undone (apt-get update); rollback problems: x: failed"));
        assert_eq!(step_timeout(&["/usr/bin/apt-get".into(), "upgrade".into()]), PACKAGE_TIMEOUT);
        assert_eq!(step_timeout(&["systemctl".into()]), STEP_TIMEOUT);
        // a balance of a big file system takes days, and stopping it is reported as a failure
        assert!(step_timeout(&owned(&["btrfs", "balance", "start", "-dusage=50", "/"])) >= Duration::from_secs(7 * 86_400));
        assert_eq!(step_timeout(&owned(&["btrfs", "subvolume", "delete", "/x"])), STEP_TIMEOUT);
        // a 404 from out-of-date lists: refresh and run again (not for apt-get update itself)
        let out = |e: &str| crate::util::Output { code: 100, out: String::new(), err: e.into() };
        let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let e404 = out("E: Failed to fetch http://security.ubuntu.com/ubuntu/pool/main/j/jq/libjq1_1.6-2.1ubuntu3.2_amd64.deb  404  Not Found [IP: 185.125.190.83 80]");
        assert_eq!(stale_metadata_refresh(&argv(&["apt-get", "-y", "install", "jq"]), &e404), Some(argv(&["apt-get", "update"])));
        assert_eq!(stale_metadata_refresh(&argv(&["apt-get", "update"]), &e404), None);
        assert_eq!(stale_metadata_refresh(&argv(&["apt-get", "install", "x"]), &out("E: Unable to locate package x")), None);
        assert_eq!(stale_metadata_refresh(&argv(&["dnf", "-y", "install", "x"]), &out("Error: Error downloading packages:\n  x-1.0: Cannot download, all mirrors were tried")), None, "dnf says it in lower case: no 404, no match");
        assert_eq!(stale_metadata_refresh(&argv(&["dnf", "-y", "install", "x"]), &out("[MIRROR] x.rpm: Status code: 404\nError: Error downloading packages:\n  Cannot download Packages/x.rpm: All mirrors were tried")), Some(argv(&["dnf", "-q", "makecache", "--refresh"])));
        assert_eq!(stale_metadata_refresh(&argv(&["pacman", "-S", "x"]), &out("error: failed retrieving file 'x' from mirror : 404")), None);
        // dpkg's lock held by another package run (apt 2.6.2's words, Debian 12): wait for it
        let held = out("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 2089 (unattended-upgr)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?");
        assert_eq!(lock_wait_retry(&argv(&["apt-get", "-y", "install", "samba"]), &held), Some(argv(&["apt-get", "-o", "DPkg::Lock::Timeout=600", "-y", "install", "samba"])));
        assert_eq!(lock_wait_retry(&argv(&["/usr/bin/apt-get", "-y", "remove", "x"]), &held).unwrap()[..3], argv(&["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=600"])[..]);
        // it waited already (an upgrade's own options), another failure, another program: no
        assert_eq!(lock_wait_retry(&argv(&["apt-get", "-y", "-o", "DPkg::Lock::Timeout=300", "upgrade"]), &held), None);
        assert_eq!(lock_wait_retry(&argv(&["apt-get", "-y", "install", "x"]), &out("E: Unable to locate package x")), None);
        assert_eq!(lock_wait_retry(&argv(&["dnf", "-y", "install", "x"]), &held), None);
        // one source gone, the others refreshed: apt-get update's exit 100 doesn't stop the change
        let plex = crate::util::Output { code: 100, out: "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nErr:2 https://downloads.plex.tv/repo/deb public Release\n  404  Not Found\n".into(), err: "E: The repository 'https://downloads.plex.tv/repo/deb public Release' no longer has a Release file.\n".into() };
        let w = apt_update_partial(&argv(&["apt-get", "update"]), &plex).expect("a partial refresh");
        assert!(w.starts_with("1 package source didn't refresh and is left out: https://downloads.plex.tv/repo/deb public") && w.contains("repo.plex.tv"), "{w}");
        // nothing refreshed, or not an update: still a failure
        let none = crate::util::Output { code: 100, out: "Err:1 https://downloads.plex.tv/repo/deb public Release\n  404  Not Found\n".into(), err: String::new() };
        assert_eq!(apt_update_partial(&argv(&["apt-get", "update"]), &none), None);
        assert_eq!(apt_update_partial(&argv(&["apt-get", "-y", "install", "x"]), &plex), None);
        let busy = out("umount: /mnt/share: target is busy.");
        assert!(forced_umount_busy(&argv(&["timeout", "60", "umount", "-f", "/mnt/share"]), &busy));
        assert!(forced_umount_busy(&argv(&["/usr/bin/umount", "-fv", "/mnt/share"]), &busy));
        assert!(!forced_umount_busy(&argv(&["umount", "/mnt/share"]), &busy));
        assert!(!forced_umount_busy(&argv(&["umount", "-f", "/mnt/share"]), &out("umount: /mnt/share: not mounted.")));
        assert!(!forced_umount_busy(&argv(&["mount", "-f", "/mnt/share"]), &busy));
        // Fedora 44: the NFS helper's words
        assert!(forced_umount_busy(&argv(&["timeout", "60", "umount", "-f", "/mnt/sh-health"]), &out("umount.nfs4: /mnt/sh-health: device is busy")));
        let timed_out = crate::util::Output { code: 124, out: String::new(), err: "umount: timed out after 60s".into() };
        let mounts = "/dev/vda1 / ext4 rw 0 0\n127.0.0.1:/srv/b /mnt/my\\040share nfs4 rw 0 0\n";
        assert!(forced_umount_done(&argv(&["timeout", "60", "umount", "-f", "/mnt/share"]), &timed_out, mounts));
        assert!(!forced_umount_done(&argv(&["timeout", "60", "umount", "-f", "/mnt/my share"]), &timed_out, mounts));
        assert!(!forced_umount_done(&argv(&["timeout", "60", "umount", "/mnt/share"]), &timed_out, mounts));
        assert!(!forced_umount_done(&argv(&["umount", "-f", "/mnt/share"]), &busy, mounts));
    }

    /// A fresh, empty directory to use as the managed system, unique to this test and process.
    fn temp_root(tag: &str) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-engine-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Root(dir)
    }

    /// The basic promise: after a rollback, file contents, modes, a new file and a kernel
    /// parameter are all as they were, and a second rollback is refused.
    #[test]
    fn apply_and_rollback_restores_files_modes_and_sysctls() {
        let root = temp_root("rb");
        root.write_atomic("/etc/ssh/sshd_config", b"Port 22\n", 0o644, None).unwrap();
        root.write_atomic("/proc/sys/kernel/kptr_restrict", b"0\n", 0o644, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let plan = Plan::new("Harden test", "test")
            .step(Step::Write { path: "/etc/ssh/sshd_config".into(), content: "Port 22\nPermitRootLogin no\n".into(), mode: 0o600 })
            .step(Step::Write { path: "/etc/sysctl.d/99-zz-ctrlpanel-hardening.conf".into(), content: "kernel.kptr_restrict = 1\n".into(), mode: 0o644 })
            .step(Step::Chmod { path: "/etc/ssh/sshd_config".into(), mode: 0o600 })
            .step(Step::Sysctl { key: "kernel.kptr_restrict".into(), value: "1".into() });
        let rec = e.apply(&plan).unwrap();
        assert!(rec.reversible);
        assert_eq!(root.read_string("/proc/sys/kernel/kptr_restrict").unwrap().trim(), "1");
        assert_eq!(root.stat("/etc/ssh/sshd_config").unwrap().mode, 0o600);
        assert_eq!(e.history().len(), 1);
        e.rollback(&rec.id).unwrap();
        assert_eq!(root.read_string("/etc/ssh/sshd_config").unwrap(), "Port 22\n");
        assert_eq!(root.stat("/etc/ssh/sshd_config").unwrap().mode, 0o644);
        assert!(!root.exists("/etc/sysctl.d/99-zz-ctrlpanel-hardening.conf"));
        assert_eq!(root.read_string("/proc/sys/kernel/kptr_restrict").unwrap().trim(), "0");
        assert!(e.rollback(&rec.id).is_err(), "second rollback must be refused");
        let _ = fs::remove_dir_all(&root.0);
    }

    /// What a rollback of `rec` leaves of `path`, what it says, and the preview line about the file.
    fn back(e: &Engine, rec: &Record, path: &str) -> (Option<String>, String, String) {
        let shown = crate::app::undo_lines(e, rec).into_iter().find(|l| l.contains(path)).unwrap_or_default();
        let said = e.rollback(&rec.id).err().unwrap_or_default();
        (e.root.read_string(path), said, shown)
    }

    /// The panel's drop-ins hold several settings, each a change of its own. Rolling back the one that made the
    /// file removed it with all the others, password logins off among them, and said nothing; and rolling
    /// back one that removed it put the old file over the new one.
    #[test]
    fn a_rollback_takes_back_only_its_own_lines() {
        const F: &str = "/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf";
        let root = temp_root("own-lines");
        let e = Engine::new(root.clone(), false);
        let set = |title: &str, text: &str| e.apply(&Plan::new(title, "test").step(if text.is_empty() { Step::Remove { path: F.into() } } else { Step::Write { path: F.into(), content: text.into(), mode: 0o600 } })).unwrap();
        let tries = set("tries", "# Managed\nMaxAuthTries 4\n");
        let passwords = set("passwords", "# Managed\nMaxAuthTries 4\nPasswordAuthentication no\n");
        let (text, said, shown) = back(&e, &tries, F);
        assert_eq!((text.as_deref(), said.as_str()), (Some("# Managed\nPasswordAuthentication no\n"), ""));
        assert!(shown.ends_with("what was edited since stays"), "{shown}");
        assert_eq!(root.stat(F).unwrap().mode, 0o600);
        // the other one, now that the file isn't as it left it either: nothing is left of the panel's
        assert_eq!(back(&e, &passwords, F), (None, String::new(), format!("{F}: take this change's own lines back; what was edited since stays")));
        // taken out by one change, and there again since with another setting in it
        root.write_atomic(F, b"# Managed\nMaxAuthTries 4\n", 0o600, None).unwrap();
        let taken = set("take back", "");
        set("passwords", "# Managed\nPasswordAuthentication no\n");
        assert_eq!(back(&e, &taken, F).0.as_deref(), Some("# Managed\nMaxAuthTries 4\nPasswordAuthentication no\n"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Where later changes, or somebody by hand, had to do with the same line, the rollback does what it can, and says
    /// that they had.
    #[test]
    fn a_rollback_says_who_had_to_do_with_the_same_since() {
        const F: &str = "/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf";
        let root = temp_root("same-since");
        let e = Engine::new(root.clone(), false);
        let set = |title: &str, text: &str| e.apply(&Plan::new(title, "test").step(if text.is_empty() { Step::Remove { path: F.into() } } else { Step::Write { path: F.into(), content: text.into(), mode: 0o600 } })).unwrap();
        set("off", "# Managed\nPasswordAuthentication no\n");
        // set again by a later change: it goes, and that is said
        let tries = set("tries", "# Managed\nPasswordAuthentication no\nMaxAuthTries 4\n");
        set("off", "# Managed\nPasswordAuthentication no\n");
        set("tries again", "# Managed\nPasswordAuthentication no\nMaxAuthTries 4\nLogLevel VERBOSE\n");
        let (text, said, shown) = back(&e, &tries, F);
        assert_eq!(text.as_deref(), Some("# Managed\nPasswordAuthentication no\nLogLevel VERBOSE\n"));
        assert!(said.contains("a later change (tries again) had set or removed the same") && shown.starts_with("! ") && shown.contains("had set or removed the same"), "{said} {shown}");
        // the same where the file is to the byte as the first one left it, and where one was taken out twice
        for (first, last, then) in [("# Managed\nA 1\n", "", Some("# Managed\nA 1\n")), ("", "# Managed\nA 1\n", None)] {
            set("start", first);
            let one = set("one", last);
            set("two", first);
            set("three", last);
            let (text, said, shown) = back(&e, &one, F);
            assert_eq!(text.as_deref(), then, "{first:?}");
            assert!(said.contains("(three) had set or removed the same") && shown.starts_with("! "), "{first:?} {said} {shown}");
        }
        // and where a later change took it out, and somebody put it there again by hand
        set("start", "# Managed\nB 1\n");
        let one = set("one", "# Managed\nB 1\nA 1\n");
        set("two", "# Managed\nB 1\n");
        root.write_atomic(F, b"# Managed\nB 1\nA 1\nC 1\n", 0o600, None).unwrap();
        let (text, said, shown) = back(&e, &one, F);
        assert_eq!(text.as_deref(), Some("# Managed\nB 1\nC 1\n"));
        assert!(said.contains("(two) had set or removed the same") && shown.starts_with("! "), "{said} {shown}");
        // a value that was replaced and is gone since: it comes back, the others stay, and that is said
        const S: &str = "/etc/ssh/sshd_config";
        root.write_atomic(S, b"Port 22\nX11Forwarding yes\n", 0o600, None).unwrap();
        let edit = |text: &str| e.apply(&Plan::new("x", "test").step(Step::Write { path: S.into(), content: text.into(), mode: 0o600 })).unwrap();
        let x11 = edit("Port 22\nX11Forwarding no\n");
        edit("Port 22\nX11Forwarding no\nAllowAgentForwarding no\n");
        edit("Port 22\nAllowAgentForwarding no\n");
        let (text, said, shown) = back(&e, &x11, S);
        assert_eq!(text.as_deref(), Some("Port 22\nX11Forwarding yes\nAllowAgentForwarding no\n"));
        assert!(said.contains("were gone already") && shown.starts_with("! ") && shown.contains("what was edited since stays"), "{said} {shown}");
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A setting that was taken back since: rolling back the change that made it had nothing left to do, and put the
    /// old file over every later setting, password logins off among them.
    #[test]
    fn a_rollback_with_nothing_left_to_do_changes_nothing() {
        const F: &str = "/etc/ssh/sshd_config.d/01-ctrlpanel-hardening.conf";
        let root = temp_root("nothing-left");
        let e = Engine::new(root.clone(), false);
        let set = |text: &str| e.apply(&Plan::new("t", "test").step(if text.is_empty() { Step::Remove { path: F.into() } } else { Step::Write { path: F.into(), content: text.into(), mode: 0o600 } })).unwrap();
        let stays = format!("{F}: nothing of this change is left there, so it stays as it is");
        let level = set("# Managed\nLogLevel VERBOSE\n");
        let x11 = set("# Managed\nLogLevel VERBOSE\nX11Forwarding yes\n");
        set("# Managed\nLogLevel VERBOSE\nX11Forwarding yes\nPasswordAuthentication no\n");
        let last = "# Managed\nX11Forwarding yes\nPasswordAuthentication no\n";
        set(last);
        let was = fs::metadata(root.p(F)).unwrap();
        assert_eq!(back(&e, &level, F), (Some(last.into()), String::new(), stays.clone()));
        assert_eq!(std::os::unix::fs::MetadataExt::ino(&was), std::os::unix::fs::MetadataExt::ino(&fs::metadata(root.p(F)).unwrap()), "it isn't written either");
        // the others taken back too, and the file gone with the last one: it doesn't come back with LogLevel in it
        set("");
        assert_eq!(back(&e, &x11, F), (None, String::new(), stays));
        // somebody's two keys: his file and his directory stay his for the second one, whether the first is there or not
        const KEYS: &str = "/home/bob/.ssh/authorized_keys";
        const BOB: u32 = 1000;
        for gone in [false, true] {
            let add = |text: &str| Step::Write { path: KEYS.into(), content: text.into(), mode: 0o600 };
            let own = |path: &str| Step::Chown { path: path.into(), uid: BOB, gid: BOB };
            let first = Plan::new("t", "test").step(Step::Mkdir { path: "/home/bob/.ssh".into(), mode: 0o700 }).step(own("/home/bob/.ssh")).step(add("ssh-ed25519 AAAA1 a\n")).step(own(KEYS));
            let first = match e.apply(&first) {
                Ok(rec) => rec,
                Err(why) => {
                    eprintln!("skipped, only root gives files away: {why}");
                    break;
                }
            };
            e.apply(&Plan::new("t", "test").step(add("ssh-ed25519 AAAA1 a\nssh-ed25519 AAAA2 b\n"))).unwrap();
            if gone {
                root.write_atomic(KEYS, b"ssh-ed25519 AAAA2 b\n", 0o600, Some((BOB, BOB))).unwrap();
            }
            assert!(!crate::app::undo_lines(&e, &first).iter().any(|l| l.contains("chown")));
            assert_eq!(back(&e, &first, KEYS).0.as_deref(), Some("ssh-ed25519 AAAA2 b\n"));
            assert_eq!([KEYS, "/home/bob/.ssh"].map(|p| root.stat(p).unwrap().uid), [BOB, BOB]);
            root.remove("/home/bob").unwrap();
        }
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Where it isn't clear whose lines are whose, the backup goes back as it always did; but the preview says
    /// that somebody's edits go with it, and whose, and the edited file is kept. The same where the record is
    /// one of an older version, which doesn't hold what the change left.
    #[test]
    fn what_a_rollback_has_to_overwrite_is_kept_and_named() {
        const F: &str = "/etc/x.conf";
        let root = temp_root("overwritten");
        let e = Engine::new(root.clone(), false);
        let write = |title: &str, text: &str| e.apply(&Plan::new(title, "test").step(Step::Write { path: F.into(), content: text.into(), mode: 0o644 })).unwrap();
        let kept = |rec: &Record| fs::read_to_string(root.p(&format!("/var/lib/ctrlpanel/changes/{}/0.later", rec.id))).ok();
        let made = write("Make it", "A 1\n");
        write("Set A to 2", "A 2\nB 3\n");
        let (text, said, shown) = back(&e, &made, F);
        assert_eq!((text, kept(&made).as_deref()), (None, Some("A 2\nB 3\n")));
        assert!(said.contains(F) && said.contains("edited after this change") && said.ends_with("/0.later"), "{said}");
        assert!(shown.starts_with("! /etc/x.conf was edited since, also by: Set A to 2.") && shown.contains("it is removed") && shown.contains(&made.id), "{shown}");
        // a file that was there: the backup, with its mode
        root.write_atomic(F, b"A 0\n", 0o640, None).unwrap();
        let rec = write("Set A to 1", "A 1\n");
        root.write_atomic(F, b"A 7\n", 0o644, None).unwrap();
        let (text, _, shown) = back(&e, &rec, F);
        assert_eq!((text.as_deref(), root.stat(F).unwrap().mode, kept(&rec).as_deref()), (Some("A 0\n"), 0o640, Some("A 7\n")));
        assert!(shown.starts_with("! ") && !shown.contains("also by") && shown.contains("restored from the backup"), "{shown}");
        // removed by somebody since
        let rec = write("Set A to 1", "A 1\n");
        root.remove(F).unwrap();
        let (text, said, shown) = back(&e, &rec, F);
        assert!(text.as_deref() == Some("A 0\n") && said.contains("was removed after this change") && shown.starts_with("! /etc/x.conf was removed since"), "{said} {shown}");
        // the same where the change had only added a line to it
        let rec = write("Add B", "A 0\nB 1\n");
        root.remove(F).unwrap();
        let (text, said, _) = back(&e, &rec, F);
        assert!(text.as_deref() == Some("A 0\n") && said.contains("is there again"), "{said}");
        // recorded by an older version
        for (before, after) in [(Some("A 0\n"), None), (None, None)] {
            match before {
                Some(t) => root.write_atomic(F, t.as_bytes(), 0o644, None).unwrap(),
                None => root.remove(F).unwrap(),
            }
            let mut rec = write("Old", "A 1\n");
            let Undo::File { after: a, .. } = &mut rec.undo[0] else { panic!("{:?}", rec.undo) };
            *a = after;
            fs::write(root.p(&format!("/var/lib/ctrlpanel/changes/{}/manifest.json", rec.id)), serde_json::to_vec(&rec).unwrap()).unwrap();
            root.write_atomic(F, b"A 1\nB 2\n", 0o644, None).unwrap();
            let (text, said, _) = back(&e, &rec, F);
            assert_eq!((text.as_deref(), kept(&rec).as_deref()), (before, Some("A 1\nB 2\n")), "{said}");
        }
        let _ = fs::remove_dir_all(&root.0);
    }

    /// 0.6.3 and older didn't note what a removal or a command left. Whether the file is somebody's by now nobody
    /// can tell: it is kept and said, where it was overwritten without a word.
    #[test]
    fn a_record_that_does_not_know_what_it_left_keeps_the_file_that_is_there() {
        const F: &str = "/etc/exports.d/ctrlpanel.exports";
        let root = temp_root("old-record");
        let e = Engine::new(root.clone(), false);
        for (was, step, now, says) in [
            (Some("/srv/data\n"), Step::Remove { path: F.into() }, Some("/srv/other\n"), "it is restored from the backup"),
            (Some("/srv/data\n"), Step::Snapshot { path: F.into() }, Some("/srv/data\n/srv/other\n"), "it is restored from the backup"),
            (None, Step::Snapshot { path: F.into() }, Some("/srv/other\n"), "it is removed, as it didn't exist before"),
            // still removed, or put back by hand: nothing is lost
            (Some("/srv/data\n"), Step::Remove { path: F.into() }, None, ""),
            (Some("/srv/data\n"), Step::Remove { path: F.into() }, Some("/srv/data\n"), ""),
        ] {
            let put = |t: Option<&str>| match t {
                Some(t) => root.write_atomic(F, t.as_bytes(), 0o644, None).unwrap(),
                None => drop(root.remove(F)),
            };
            put(was);
            let mut rec = e.apply(&Plan::new("Old", "test").step(step)).unwrap();
            let Undo::File { sha256_after, after, .. } = &mut rec.undo[0] else { panic!("{:?}", rec.undo) };
            (*sha256_after, *after) = (String::new(), None);
            let dir = root.p(&format!("/var/lib/ctrlpanel/changes/{}", rec.id));
            fs::write(dir.join("manifest.json"), serde_json::to_vec(&rec).unwrap()).unwrap();
            put(now);
            let (text, said, shown) = back(&e, &rec, F);
            // (no problem: after a command the file is another one in any case)
            assert_eq!((text.as_deref(), said.as_str()), (was, ""), "{now:?}");
            assert_eq!(fs::read_to_string(dir.join("0.later")).ok().as_deref(), now.filter(|_| !says.is_empty()), "{now:?}");
            assert_eq!(shown.starts_with("! ") && shown.contains("older version") && shown.contains(says) && shown.contains(&rec.id), !says.is_empty(), "{shown}");
        }
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Nobody edited anything: a file that its safety timer has put back already, and one that a command of the
    /// change rewrote after the panel wrote it, are no edits. And a private key isn't kept in the history.
    #[test]
    fn what_the_change_itself_did_is_no_later_edit() {
        let root = temp_root("no-edit");
        root.write_atomic("/etc/a", b"old\n", 0o644, None).unwrap();
        root.write_atomic("/etc/gone", b"x\n", 0o644, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let write = |path: &str, content: &str| Step::Write { path: path.into(), content: content.into(), mode: 0o644 };
        let plan = Plan::new("t", "test").step(write("/etc/a", "new\n")).step(write("/etc/b", "b\n")).step(Step::Remove { path: "/etc/gone".into() });
        let rec = e.apply(&plan).unwrap();
        // what the timer does
        root.write_atomic("/etc/a", b"old\n", 0o644, None).unwrap();
        root.remove("/etc/b").unwrap();
        root.write_atomic("/etc/gone", b"x\n", 0o644, None).unwrap();
        assert!(!crate::app::undo_lines(&e, &rec).iter().any(|l| l.contains("since")));
        e.rollback(&rec.id).unwrap();
        // a command that adds to the file, and one that rewrites a saved one
        let add = |f: &str| Step::run_undo(&["sh", "-c", "echo more >> \"$1\"", "sh", root.p(f).to_str().unwrap()], &["true"]);
        let plan = Plan::new("t", "test").step(write("/etc/b", "b\n")).step(add("/etc/b")).step(Step::Snapshot { path: "/etc/a".into() }).step(add("/etc/a"));
        let rec = e.apply(&plan).unwrap();
        assert_eq!(root.read_string("/etc/b").as_deref(), Some("b\nmore\n"));
        e.rollback(&rec.id).unwrap();
        assert_eq!((root.read_string("/etc/a").as_deref(), root.exists("/etc/b")), (Some("old\n"), false));
        // one that is moved into place, and one that makes room for it: each is where it was when its turn comes
        root.write_atomic("/etc/c", b"old\n", 0o644, None).unwrap();
        let rec = e.apply(&Plan::new("t", "test").step(Step::Remove { path: "/etc/c".into() }).step(write("/etc/c.new", "new\n")).step(Step::Rename { from: "/etc/c.new".into(), to: "/etc/c".into() })).unwrap();
        assert!(!crate::app::undo_lines(&e, &rec).iter().any(|l| l.contains("since")));
        e.rollback(&rec.id).unwrap();
        assert_eq!((root.read_string("/etc/c").as_deref(), root.exists("/etc/c.new")), (Some("old\n"), false));
        // a command whose undo takes its part back before the file's turn comes
        let back = Step::run_undo(&["sh", "-c", "echo 'c 2' >> \"$1\"", "sh", root.p("/etc/c").to_str().unwrap()], &["sh", "-c", "sed -i '$d' \"$1\"", "sh", root.p("/etc/c").to_str().unwrap()]);
        let rec = e.apply(&Plan::new("t", "test").step(write("/etc/c", "a {\nb\n")).step(back)).unwrap();
        e.rollback(&rec.id).unwrap();
        assert_eq!(root.read_string("/etc/c").as_deref(), Some("old\n"));
        // the saved file, edited since the command: that edit stays
        let rec = e.apply(&plan).unwrap();
        root.write_atomic("/etc/a", b"mine 1\nold\nmore\n", 0o644, None).unwrap();
        e.rollback(&rec.id).unwrap();
        assert_eq!(root.read_string("/etc/a").as_deref(), Some("mine 1\nold\n"));
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n";
        let rec = e.apply(&Plan::new("Export", "test").step(write("/root/key", key))).unwrap();
        let dir = root.p(&format!("/var/lib/ctrlpanel/changes/{}", rec.id));
        assert_eq!(fs::read_dir(dir).unwrap().flatten().map(|f| f.file_name()).collect::<Vec<_>>(), ["manifest.json"]);
        let _ = fs::remove_dir_all(&root.0);
    }

    /// The safety timer compares a file with the hash the plan gives it. A line that isn't UTF-8 is written as it
    /// was, and the plan's text has another character there: the timer found another file, and a lockout stayed.
    #[test]
    fn the_safety_timer_knows_the_bytes_that_are_written() {
        const F: &str = "/etc/ssh/sshd_config";
        let root = temp_root("timer-latin1");
        root.write_atomic(F, b"# Zugang f\xfcr Admins\nPort 22\n", 0o600, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let new = format!("PasswordAuthentication no\n{}", root.read_string(F).unwrap());
        let mut plan = Plan::new("t", "test").step(Step::Write { path: F.into(), content: new.clone(), mode: 0o600 });
        crate::sys::keep::files(&mut plan, "t", &[crate::sys::keep::Touched { path: F.into(), new: Some(new), existed: true }], &[], "t", true);
        let steps = e.armed(&plan.steps).unwrap().into_owned();
        let script = steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last() } else { None }).unwrap();
        assert!(e.preview(&plan).iter().any(|l| l.text.contains("systemd-run") && l.text.contains(script.split_whitespace().nth(8).unwrap())), "the preview shows the same script");
        // (without the timer itself, which is this machine's)
        plan.steps.retain(|s| matches!(s, Step::Write { .. }));
        e.apply(&plan).unwrap();
        assert!(root.read(F).unwrap().contains(&0xfc));
        assert!(script.contains(&sha256(&root.read(F).unwrap())), "{script}");
        // a line that can't be written back is refused before anything is done
        let lossy = root.read_string(F).unwrap().replace("Admins", "all");
        let mut plan = Plan::new("t", "test").step(Step::Write { path: F.into(), content: lossy.clone(), mode: 0o600 });
        crate::sys::keep::files(&mut plan, "t", &[crate::sys::keep::Touched { path: F.into(), new: Some(lossy), existed: true }], &[], "t", true);
        assert!(e.apply(&plan).unwrap_err().contains("aren't UTF-8"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Runs the kernel parameter step and its undo with `put` as the kernel's side of /proc/sys, and
    /// gives what every file under /proc/sys holds after each.
    fn set_and_back(root: &Root, key: &str, value: &str, put: &dyn Fn(&str, &str) -> Result<(), String>, between: &dyn Fn()) -> (std::collections::BTreeMap<String, String>, std::collections::BTreeMap<String, String>) {
        let e = Engine::new(root.clone(), false);
        let all = || {
            let mut v = std::collections::BTreeMap::new();
            let mut dirs = vec![root.p("/proc/sys")];
            while let Some(d) = dirs.pop() {
                for f in fs::read_dir(d).unwrap().flatten() {
                    if f.path().is_dir() { dirs.push(f.path()) } else { v.insert(f.path().strip_prefix(root.p("/proc/sys")).unwrap().to_string_lossy().into_owned(), fs::read_to_string(f.path()).unwrap().trim().to_string()); }
                }
            }
            v
        };
        let mut undo = Vec::new();
        e.set_sysctl(key, value, put, &mut undo).unwrap();
        let after = all();
        between();
        for u in undo.iter().rev() {
            // as the manifest keeps it
            let u: Undo = serde_json::from_str(&serde_json::to_string(u).unwrap()).unwrap();
            let Undo::Sysctl { .. } = &u else { panic!("{u:?}") };
            e.sysctl_back(&u, put).unwrap();
        }
        (after, all())
    }

    /// The kernel's side of the parameters that take others with them: devinet.c (inet_forward_change),
    /// addrconf.c (addrconf_forward_change, addrconf_disable_change), page-writeback.c and util.c.
    fn kernel(root: &Root) -> impl Fn(&str, &str) -> Result<(), String> {
        let root = root.clone();
        move |path: &str, value: &str| {
            let name = path.trim_start_matches("/proc/sys/");
            let was = root.read_string(path).ok_or("no such parameter")?;
            let set = |k: &str, v: &str| root.write_atomic(&format!("/proc/sys/{k}"), format!("{v}\n").as_bytes(), 0o644, None).map_err(|e| e.to_string());
            set(name, value)?;
            let each = |dir: &str, what: &str| -> Result<(), String> { root.list(&format!("/proc/sys/{dir}")).iter().try_for_each(|i| set(&format!("{dir}/{i}/{what}"), value)) };
            if was.trim() == value {
                return Ok(());
            }
            match name {
                "net/ipv4/ip_forward" | "net/ipv4/conf/all/forwarding" => {
                    set("net/ipv4/ip_forward", value)?;
                    each("net/ipv4/conf", "forwarding")?;
                    set("net/ipv4/conf/all/accept_redirects", if value == "0" { "1" } else { "0" })
                }
                "net/ipv6/conf/all/forwarding" => each("net/ipv6/conf", "forwarding"),
                "net/ipv6/conf/all/disable_ipv6" => each("net/ipv6/conf", "disable_ipv6"),
                "vm/dirty_ratio" => set("vm/dirty_bytes", "0"),
                "vm/dirty_bytes" if value.parse::<u64>().unwrap() < 8192 => Err("Invalid argument".into()),
                "vm/dirty_bytes" => set("vm/dirty_ratio", "0"),
                "vm/overcommit_ratio" => set("vm/overcommit_kbytes", "0"),
                "vm/overcommit_kbytes" => set("vm/overcommit_ratio", "0"),
                _ => Ok(()),
            }
        }
    }

    /// A tree with these kernel parameters.
    fn params(tag: &str, v: &[(&str, &str)]) -> Root {
        let root = temp_root(tag);
        for (k, v) in v {
            root.write_atomic(&format!("/proc/sys/{k}"), format!("{v}\n").as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    /// Turning forwarding on or off turned ICMP redirects off or on with it (the kernel does that),
    /// and a rollback took the forwarding of single interfaces along: IPv4 and IPv6, every value the
    /// change isn't about stays, both ways.
    #[test]
    fn a_kernel_parameter_step_leaves_the_others_as_they_were() {
        let of = |root: &Root| {
            let mut v: Vec<(String, String)> = Vec::new();
            for f in ["ip_forward", "conf/all/accept_redirects", "conf/all/forwarding", "conf/default/forwarding", "conf/eth0/forwarding", "conf/eth0.100/forwarding"] {
                v.push((f.into(), root.read_string(&format!("/proc/sys/net/ipv4/{f}")).unwrap().trim().into()));
            }
            v
        };
        let v4 = |fwd: &'static str, redirects: &'static str, vlan: &'static str| [("net/ipv4/ip_forward", fwd), ("net/ipv4/conf/all/forwarding", fwd), ("net/ipv4/conf/all/accept_redirects", redirects), ("net/ipv4/conf/default/forwarding", fwd), ("net/ipv4/conf/eth0/forwarding", fwd), ("net/ipv4/conf/eth0.100/forwarding", vlan)];
        for (tag, start, to, redirects) in [("fwd-on", v4("0", "0", "1"), "1", "0"), ("fwd-off", v4("1", "0", "1"), "0", "0"), ("fwd-open", v4("0", "1", "0"), "1", "1")] {
            let root = params(tag, &start);
            let before = of(&root);
            let (after, back) = set_and_back(&root, "net.ipv4.ip_forward", to, &kernel(&root), &|| ());
            assert_eq!((after["net/ipv4/ip_forward"].as_str(), after["net/ipv4/conf/eth0/forwarding"].as_str(), after["net/ipv4/conf/all/accept_redirects"].as_str()), (to, to, redirects), "{tag}");
            assert_eq!(of(&root), before, "{tag}: {back:?}");
            let _ = fs::remove_dir_all(&root.0);
        }
        // changed by someone else in between: theirs stays
        let root = params("fwd-since", &v4("0", "1", "0"));
        let r = root.clone();
        let (_, back) = set_and_back(&root, "net.ipv4.ip_forward", "1", &kernel(&root), &|| {
            for (k, v) in [("conf/all/accept_redirects", "0"), ("conf/eth0/forwarding", "2")] {
                r.write_atomic(&format!("/proc/sys/net/ipv4/{k}"), v.as_bytes(), 0o644, None).unwrap();
            }
            // an interface made since goes with the setting
            r.write_atomic("/proc/sys/net/ipv4/conf/wg0/forwarding", b"1", 0o644, None).unwrap();
        });
        assert_eq!((back["net/ipv4/conf/all/accept_redirects"].as_str(), back["net/ipv4/conf/eth0/forwarding"].as_str(), back["net/ipv4/conf/wg0/forwarding"].as_str()), ("0", "2", "0"));
        let _ = fs::remove_dir_all(&root.0);
        // IPv6: off everywhere, and back to off on eth1 alone; forwarding the same way
        for what in ["disable_ipv6", "forwarding"] {
            let start: Vec<(String, &str)> = [("all", "0"), ("default", "0"), ("eth0", "0"), ("eth1", "1")].iter().map(|(i, v)| (format!("net/ipv6/conf/{i}/{what}"), *v)).collect();
            let root = params(&format!("v6-{what}"), &start.iter().map(|(k, v)| (k.as_str(), *v)).collect::<Vec<_>>());
            let (after, back) = set_and_back(&root, &format!("net.ipv6.conf.all.{what}"), "1", &kernel(&root), &|| ());
            assert!(after.values().all(|v| v == "1"), "{after:?}");
            assert_eq!(back, start.iter().map(|(k, v)| (k.clone(), v.to_string())).collect(), "{what}");
            let _ = fs::remove_dir_all(&root.0);
        }
    }

    /// The same on the running kernel, in a network namespace of the test's own (root only: elsewhere
    /// there is nothing to test).
    #[test]
    fn forwarding_on_the_running_kernel() {
        let root = temp_root("netns");
        std::os::unix::fs::symlink("/proc", root.0.join("proc")).unwrap();
        let r = root.clone();
        std::thread::spawn(move || {
            // SAFETY: unshare(2) for this thread alone, which ends with the test.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return;
            }
            let get = |k: &str| fs::read_to_string(format!("/proc/sys/net/ipv4/{k}")).unwrap().trim().to_string();
            let put = |k: &str, v: &str| fs::write(format!("/proc/sys/net/ipv4/{k}"), v).unwrap();
            let e = Engine::new(r, false);
            for (fwd, to) in [("0", "1"), ("1", "0")] {
                put("ip_forward", fwd);
                put("conf/all/accept_redirects", "0");
                put("conf/lo/forwarding", "1");
                let mut undo = Vec::new();
                e.set_sysctl("net.ipv4.ip_forward", to, &|p, v| fs::write(p, v).map_err(|e| e.to_string()), &mut undo).unwrap();
                assert_eq!((get("ip_forward"), get("conf/all/accept_redirects")), (to.to_string(), "0".to_string()), "{fwd} to {to}");
                for u in undo.iter().rev() {
                    e.sysctl_back(u, &|p, v| fs::write(p, v).map_err(|e| e.to_string())).unwrap();
                }
                assert_eq!((get("ip_forward"), get("conf/all/accept_redirects"), get("conf/lo/forwarding")), (fwd.to_string(), "0".to_string(), "1".to_string()), "{fwd} to {to} and back");
            }
        })
        .join()
        .unwrap();
        let _ = fs::remove_dir_all(&root.0);
    }

    /// vm.dirty_ratio reads 0 while vm.dirty_bytes counts, and setting either clears the other: the undo
    /// wrote the 0 back, which left no dirty limit at all, every writer waiting for the disk.
    #[test]
    fn undoing_one_of_a_pair_brings_the_other_back() {
        for (key, value, twin, had) in [("vm/dirty_ratio", "40", "vm/dirty_bytes", "536870912"), ("vm/dirty_bytes", "536870912", "vm/dirty_ratio", "20"), ("vm/overcommit_ratio", "80", "vm/overcommit_kbytes", "4194304")] {
            let root = params("twin", &[(key, "0"), (twin, had)]);
            let (after, back) = set_and_back(&root, &key.replace('/', "."), value, &kernel(&root), &|| ());
            assert_eq!((after[key].as_str(), after[twin].as_str()), (value, "0"));
            assert_eq!((back[key].as_str(), back[twin].as_str()), ("0", had), "{key}");
            let _ = fs::remove_dir_all(&root.0);
        }
    }

    /// Strict overcommit is refused, whoever asks, while more is committed than it would allow: with it
    /// on, not even the rollback could start.
    #[test]
    fn strict_overcommit_is_refused_where_nothing_could_start() {
        let root = params("oc", &[("vm/overcommit_memory", "0")]);
        let e = Engine::new(root.clone(), false);
        let plan = Plan::new("Strict overcommit", "test").step(Step::Sysctl { key: "vm.overcommit_memory".into(), value: "2".into() });
        root.write_atomic("/proc/meminfo", b"CommitLimit:     8236572 kB\nCommitted_AS:   11711212 kB\n", 0o644, None).unwrap();
        let err = e.apply(&plan).unwrap_err();
        assert!(err.contains("11.2 GiB") && err.contains("7.9 GiB"), "{err}");
        assert_eq!(root.read_string("/proc/sys/vm/overcommit_memory").unwrap().trim(), "0");
        root.write_atomic("/proc/meminfo", b"CommitLimit:     8236572 kB\nCommitted_AS:   1048576 kB\n", 0o644, None).unwrap();
        e.apply(&plan).unwrap();
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A guarded change reads "waiting" until confirmed and "undone by its timer" once overdue,
    /// but "confirmed" for good once kept; plain and pre-0.4.3 records are unaffected.
    #[test]
    fn a_guarded_change_shows_whether_it_was_confirmed_or_undone_by_its_timer() {
        let root = temp_root("keep");
        root.write_atomic("/etc/fw.conf", b"off\n", 0o644, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let mut plan = Plan::new("Fix: Host firewall active", "svc-firewall").step(Step::Write { path: "/etc/fw.conf".into(), content: "on\n".into(), mode: 0o644 });
        plan.keep = Some(Keep { secs: 180, unit: "ctrlpanel-fw-revert-1.timer".into() });

        let rec = e.apply(&plan).unwrap();
        let started = rec.created_ns / 1_000_000_000;
        assert_eq!(rec.keep.as_ref().map(|k| k.secs), Some(180), "the guard is kept in the record");
        assert_eq!(rec.state_at(started + 10), "applied, waiting for confirmation");
        assert_eq!(rec.state_at(started + 180 + KEEP_GRACE_SECS + 1), "not confirmed: its safety timer undid it (roll back to finish)");
        assert!(rec.undoable(), "rolling back still finishes what the timer didn't undo");

        let kept = e.confirm(&rec.id).unwrap();
        assert!(kept.kept.is_some());
        let rec = e.history().into_iter().next().unwrap();
        assert_eq!(rec.state_at(started + 10_000), "applied, confirmed", "a confirmed change never reads as undone");
        let log = fs::read_to_string(root.p("/var/lib/ctrlpanel/changes.log")).unwrap();
        assert!(log.lines().any(|l| l.contains("\"event\":\"kept\"") && l.contains(&rec.id)), "the log says it was kept: {log}");
        assert!(e.confirm("../x").is_err() && e.confirm("no-such-change").is_err());

        // A change without a guard, and records from before 0.4.3, read as they always did.
        let plain = e.apply(&Plan::new("Plain", "test").step(Step::Write { path: "/etc/fw.conf".into(), content: "x\n".into(), mode: 0o644 })).unwrap();
        assert!(plain.keep.is_none());
        assert_eq!(plain.state_at(u64::MAX / 2), "applied");
        let old: Record = serde_json::from_str(r#"{"id":"20250101T000000Z-old","time":"2025-01-01T00:00:00Z","title":"Old","source":"t","actor":"uid 0","undo":[],"after":[],"reversible":true,"rolled_back":null}"#).unwrap();
        assert!(old.keep.is_none() && old.kept.is_none());
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Write-ahead: while step 2 runs, the manifest on disk already holds step 1's undo entry and
    /// names step 2; at the end it names nothing.
    #[test]
    fn the_manifest_names_the_step_in_progress_and_is_complete_at_the_end() {
        let root = temp_root("wal");
        root.write_atomic("/etc/a.conf", b"old\n", 0o644, None).unwrap();
        let e = Engine::new(root.clone(), false);
        // Step 2 looks at the manifest while it runs: step 1's undo is in it, and it names step 2.
        let probe = format!("grep -q '\"interrupted\": \"sh -c' {0}/var/lib/ctrlpanel/changes/*/manifest.json && grep -q '\"/etc/a.conf\"' {0}/var/lib/ctrlpanel/changes/*/manifest.json", root.0.display());
        let plan = Plan::new("Write-ahead", "test").step(Step::Write { path: "/etc/a.conf".into(), content: "new\n".into(), mode: 0o644 }).step(Step::check(&["sh", "-c", &probe]));
        let rec = e.apply(&plan).unwrap();
        assert!(rec.interrupted.is_none() && rec.pid == 0);
        let text = fs::read_to_string(root.p(&format!("/var/lib/ctrlpanel/changes/{}/manifest.json", rec.id))).unwrap();
        assert!(!text.contains("interrupted") && !text.contains("\"pid\""), "{text}");
        assert_eq!(e.history()[0].state(), "applied");
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A record cut off part-way (its process gone) shows as interrupted, rolls back what it
    /// recorded, and points to the backup of the step it was in.
    #[test]
    fn an_interrupted_change_is_shown_and_rolled_back_with_a_warning() {
        let root = temp_root("cut");
        root.write_atomic("/etc/a.conf", b"old\n", 0o644, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let rec = e.apply(&Plan::new("Two files", "test").step(Step::Write { path: "/etc/a.conf".into(), content: "new\n".into(), mode: 0o644 })).unwrap();
        // Make it look cut off during a second step, by a process that is gone, with that step's backup on disk.
        let dir = root.p(&format!("/var/lib/ctrlpanel/changes/{}", rec.id));
        let mut cut = rec.clone();
        cut.interrupted = Some("write /etc/b.conf".into());
        cut.pid = 999_999_999;
        cut.pid_start = 1;
        write_private(&dir.join("manifest.json"), &serde_json::to_vec_pretty(&cut).unwrap()).unwrap();
        fs::write(dir.join("1.orig"), "b before\n").unwrap();
        let h = &e.history()[0];
        assert!(!h.running && h.undoable(), "{h:?}");
        assert!(h.state().starts_with("interrupted during: write /etc/b.conf"), "{}", h.state());
        let err = e.rollback(&rec.id).unwrap_err();
        assert!(err.contains("cut off during \"write /etc/b.conf\"") && err.contains("1.orig"), "{err}");
        assert_eq!(root.read_string("/etc/a.conf").unwrap(), "old\n", "the recorded step is undone");
        assert!(e.history()[0].rolled_back.is_some());
        // Cut off before any step finished: nothing to undo, but rolling back closes it.
        let rec2 = e.apply(&Plan::new("Nothing done", "test").step(Step::check(&["true"]))).unwrap();
        let mut cut2 = rec2.clone();
        cut2.interrupted = Some("systemctl start x.service".into());
        write_private(&root.p(&format!("/var/lib/ctrlpanel/changes/{}/manifest.json", rec2.id)), &serde_json::to_vec_pretty(&cut2).unwrap()).unwrap();
        assert!(e.rollback(&rec2.id).unwrap_err().contains("check that one by hand"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A record whose process is alive is "being applied" and can't be rolled back, not even as
    /// "latest"; once that process is gone it can.
    #[test]
    fn a_change_still_being_applied_is_not_rolled_back() {
        let root = temp_root("busy");
        let e = Engine::new(root.clone(), false);
        let rec = e.apply(&Plan::new("Busy", "test").step(Step::Mkdir { path: "/etc/busy.d".into(), mode: 0o755 })).unwrap();
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let mut cut = rec.clone();
        cut.interrupted = Some("mkdir /etc/busy.d".into());
        cut.pid = u64::from(child.id());
        cut.pid_start = process_start(cut.pid).unwrap();
        write_private(&root.p(&format!("/var/lib/ctrlpanel/changes/{}/manifest.json", rec.id)), &serde_json::to_vec_pretty(&cut).unwrap()).unwrap();
        let h = &e.history()[0];
        assert!(h.running && !h.undoable() && h.state() == "being applied now", "{h:?}");
        assert!(e.rollback(&rec.id).unwrap_err().contains("being applied right now"));
        assert!(e.rollback("latest").is_err(), "latest skips it");
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(e.history()[0].undoable(), "once that process is gone it is interrupted");
        let _ = fs::remove_dir_all(&root.0);
    }

    /// While another holds the lock, an apply fails cleanly with nothing done; a dry run doesn't
    /// need the lock.
    /// A unit that systemd refused to start again is stopped: what is repeated has to start it.
    #[test]
    fn a_refused_restart_is_repeated_as_one() {
        for v in ["try-restart", "try-reload-or-restart", "restart"] {
            assert_eq!(start_again(&owned(&["systemctl", v, "ssh.service"])), owned(&["systemctl", "restart", "ssh.service"]));
        }
        assert_eq!(start_again(&owned(&["systemctl", "enable", "--now", "x.service"])), owned(&["systemctl", "enable", "--now", "x.service"]));
    }

    #[test]
    fn one_change_at_a_time() {
        let root = temp_root("lock");
        let e = Engine::new(root.clone(), false);
        let held = e.lock().unwrap().expect("lock taken");
        let err = e.apply(&Plan::new("Second", "test").step(Step::Mkdir { path: "/etc/x.d".into(), mode: 0o755 })).unwrap_err();
        assert!(err.contains("another ctrlpanel"), "{err}");
        assert!(!root.exists("/etc/x.d"));
        drop(held);
        e.apply(&Plan::new("Second", "test").step(Step::Mkdir { path: "/etc/x.d".into(), mode: 0o755 })).unwrap();
        assert!(Engine::new(root.clone(), true).apply(&Plan::new("Dry", "test")).is_ok(), "a dry run needs no lock");
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Rewriting a file, and rolling the rewrite back, keep its POSIX ACL and (where the kernel
    /// stores one) its SELinux label.
    #[test]
    fn rewriting_a_file_keeps_its_acl_and_label() {
        let root = temp_root("xattr");
        root.write_atomic("/etc/crontab", b"0 * * * * root true\n", 0o644, None).unwrap();
        let path = std::ffi::CString::new(root.p("/etc/crontab").to_string_lossy().as_bytes()).unwrap();
        // A POSIX ACL (user:1234:r--), as setfacl stores it: version 2, then (tag, perm, id) entries.
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [(0x01u16, 6u16, u32::MAX), (0x02, 4, 1234), (0x04, 4, u32::MAX), (0x10, 4, u32::MAX), (0x20, 4, u32::MAX)] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        // SAFETY: valid path, name and buffer.
        let set = unsafe { libc::lsetxattr(path.as_ptr(), c"system.posix_acl_access".as_ptr(), acl.as_ptr().cast(), acl.len(), 0) };
        if set != 0 {
            eprintln!("skipped: this file system doesn't take ACLs ({})", std::io::Error::last_os_error());
            return;
        }
        // An SELinux label too, where this kernel stores one without SELinux (needs root).
        let label = b"system_u:object_r:system_cron_spool_t:s0\0";
        // SAFETY: valid path, name and buffer.
        let labeled = unsafe { libc::lsetxattr(path.as_ptr(), c"security.selinux".as_ptr(), label.as_ptr().cast(), label.len(), 0) } == 0;
        let e = Engine::new(root.clone(), false);
        let rec = e.apply(&Plan::new("Cron", "test").step(Step::Write { path: "/etc/crontab".into(), content: "#0 * * * * root true\n".into(), mode: 0o644 })).unwrap();
        let get = |name: &std::ffi::CStr| {
            let mut buf = vec![0u8; 256];
            // SAFETY: valid path, name and buffer.
            let n = unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
            buf.truncate(n.max(0) as usize);
            buf
        };
        assert_eq!(get(c"system.posix_acl_access"), acl, "the ACL survives the rewrite");
        assert!(!labeled || get(c"security.selinux") == label, "so does the label");
        e.rollback(&rec.id).unwrap();
        assert_eq!(get(c"system.posix_acl_access"), acl, "and the rollback");
        assert!(!labeled || get(c"security.selinux") == label);
        // one that a change removes, and one that is removed after the change: they come back with both
        for step in [Step::Remove { path: "/etc/crontab".into() }, Step::Write { path: "/etc/crontab".into(), content: "#\n".into(), mode: 0o644 }] {
            let rec = e.apply(&Plan::new("Cron", "test").step(step)).unwrap();
            let _ = root.remove("/etc/crontab");
            // (it says so when somebody else removed it)
            let _ = e.rollback(&rec.id);
            assert_eq!(root.read_string("/etc/crontab").as_deref(), Some("0 * * * * root true\n"));
            assert_eq!(get(c"system.posix_acl_access"), acl, "the ACL of a file that was gone");
            assert!(!labeled || get(c"security.selinux") == label);
        }
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A failing Check undoes the write before it, and a failed change leaves no record.
    #[test]
    fn failed_check_rolls_back_earlier_steps() {
        let root = temp_root("fail");
        root.write_atomic("/etc/a.conf", b"old\n", 0o644, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let plan = Plan::new("Will fail", "test")
            .step(Step::Write { path: "/etc/a.conf".into(), content: "new\n".into(), mode: 0o644 })
            .step(Step::check(&["false"]));
        let err = e.apply(&plan).unwrap_err();
        assert!(err.contains("validation failed"), "{err}");
        assert_eq!(root.read_string("/etc/a.conf").unwrap(), "old\n");
        assert!(e.history().is_empty());
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A replaced line shows as - then +, and an appended line as +.
    #[test]
    fn diff_marks_changes() {
        let d = diff("a\nb\nc\n", "a\nB\nc\nd\n");
        let text: Vec<String> = d.iter().map(|l| l.text.clone()).collect();
        let pos = |s: &str| text.iter().position(|t| t == s).unwrap_or_else(|| panic!("{s} missing from {text:?}"));
        assert!(pos("- b") < pos("+ B"), "deletions come first: {text:?}");
        pos("+ d");
    }

    /// Symlink and Unlink roll back: a created link is removed, a removed one comes back with its
    /// target.
    #[test]
    fn symlinks_are_created_removed_and_restored() {
        let root = temp_root("links");
        let e = Engine::new(root.clone(), false);
        let rec = e.apply(&Plan::new("mask vendor file", "t").step(Step::Symlink { path: "/etc/modules-load.d/v.conf".into(), target: "/dev/null".into() })).unwrap();
        assert_eq!(fs::read_link(root.p("/etc/modules-load.d/v.conf")).unwrap().to_string_lossy(), "/dev/null");
        e.rollback(&rec.id).unwrap();
        assert!(!root.exists("/etc/modules-load.d/v.conf"));
        std::os::unix::fs::symlink("/dev/null", root.p("/etc/modules-load.d/w.conf")).unwrap();
        let rec = e.apply(&Plan::new("unmask", "t").step(Step::Unlink { path: "/etc/modules-load.d/w.conf".into() })).unwrap();
        assert!(!root.exists("/etc/modules-load.d/w.conf"));
        e.rollback(&rec.id).unwrap();
        assert_eq!(fs::read_link(root.p("/etc/modules-load.d/w.conf")).unwrap().to_string_lossy(), "/dev/null");
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Only a systemctl command that starts units and failed on the start limit earns a
    /// reset-failed and a retry; rollbacks reset before starting anything.
    #[test]
    fn start_limit_hits_are_retried_after_reset_failed() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        let hit = crate::util::Output { code: 1, out: String::new(), err: "Job for ssh.service failed because start of the service was attempted too often.".into() };
        assert_eq!(start_limit_reset(&a(&["systemctl", "start", "ssh.service"]), &hit, &|_, _| String::new()), Some(a(&["systemctl", "reset-failed", "--", "ssh.service"])));
        assert_eq!(start_limit_reset(&a(&["/usr/bin/systemctl", "enable", "--now", "ssh.socket"]), &hit, &|_, _| String::new()), Some(a(&["systemctl", "reset-failed", "--", "ssh.socket"])));
        assert_eq!(start_limit_reset(&a(&["systemctl", "stop", "ssh.service"]), &hit, &|_, _| String::new()), None, "only starts");
        let other = crate::util::Output { code: 1, out: String::new(), err: "Unit x.service not found.".into() };
        assert_eq!(start_limit_reset(&a(&["systemctl", "start", "x.service"]), &other, &|_, _| String::new()), None);
        assert_eq!(start_limit_reset(&a(&["docker", "start", "web"]), &hit, &|_, _| String::new()), None);
        // Ubuntu 24.04 names no reason, and its ssh.socket is stopped by the limit as well
        let mute = crate::util::Output { code: 1, out: String::new(), err: "Job for ssh.service failed.\n".into() };
        let ubuntu = |p: &str, u: &str| match (p, u) { ("TriggeredBy", "ssh.service") => "ssh.socket\n", ("Result", "ssh.socket") => "service-start-limit-hit\n", ("Result", _) => "exit-code\n", _ => "" }.to_string();
        assert_eq!(start_limit_reset(&a(&["systemctl", "restart", "ssh.service"]), &mute, &ubuntu), Some(a(&["systemctl", "reset-failed", "--", "ssh.service", "ssh.socket"])));
        assert!(two_part_systemctl(&a(&["systemctl", "enable", "--now", "autofs"])) && two_part_systemctl(&a(&["/usr/bin/systemctl", "disable", "--now", "x.timer"])));
        assert!(!two_part_systemctl(&a(&["systemctl", "enable", "autofs"])) && !two_part_systemctl(&a(&["systemctl", "start", "autofs"])) && !two_part_systemctl(&a(&["echo", "enable", "--now"])));
        let note = crate::util::Output { code: 1, out: String::new(), err: "Created symlink '/etc/systemd/system/multi-user.target.wants/autofs.service' → '/usr/lib/systemd/system/autofs.service'.\nJob for autofs.service failed because the control process exited with error code.\n".into() };
        assert!(note.reason().starts_with("Job for autofs.service failed"), "{}", note.reason());
        for (argv, units) in [
            (&["systemctl", "start", "ssh.service"][..], &["ssh.service", "ssh.socket"][..]),
            (&["systemctl", "try-reload-or-restart", "ssh.service"], &["ssh.service", "ssh.socket"]),
            (&["/usr/bin/systemctl", "restart", "--", "a.service", "b.timer"], &["a.service", "b.timer"]),
            (&["systemctl", "--now", "enable", "-q", "autofs"], &["autofs"]),
            (&["systemctl", "disable", "--now", "ssh.socket"], &[]),
            (&["systemctl", "enable", "ssh.service"], &[]),
            (&["systemctl", "reload", "ssh.service"], &[]),
            (&["systemctl", "daemon-reload"], &[]),
            (&["service", "restart", "ssh.service"], &[]),
        ] {
            assert_eq!(start_reset(&a(argv), &ubuntu), (!units.is_empty()).then(|| [a(&["systemctl", "reset-failed", "--"]), a(units)].concat()), "{argv:?}");
        }
    }

    /// The sixth restart within ten seconds left journald and its sockets down until it was noticed: the
    /// counter of the unit and of what triggers it is cleared before every start, and a start that is refused
    /// all the same is made once more.
    #[test]
    fn the_start_counter_is_cleared_before_a_unit_is_started() {
        let ran = std::cell::RefCell::new(Vec::new());
        let run = |argv: &[String], refuse: usize| {
            ran.borrow_mut().clear();
            run_starting(&owned(&argv.iter().map(String::as_str).collect::<Vec<_>>()), Duration::from_secs(1), &|argv, _| {
                let line = argv.join(" ");
                let (code, out) = match line.as_str() {
                    "systemctl show -p TriggeredBy --value -- systemd-journald.service" => (0, "systemd-journald.socket systemd-journald-dev-log.socket\n"),
                    "systemctl show -p Result --value -- systemd-journald.service" => (0, "start-limit-hit\n"),
                    // what it answers doesn't matter
                    l if l.starts_with("systemctl reset-failed") => (1, ""),
                    "systemctl restart systemd-journald.service" => (i32::from(ran.borrow().iter().filter(|l| **l == line).count() < refuse), ""),
                    _ => (0, ""),
                };
                ran.borrow_mut().push(line);
                crate::util::Output { code, out: out.into(), err: String::new() }
            })
        };
        let restart = owned(&["systemctl", "restart", "systemd-journald.service"]);
        let reset = "systemctl reset-failed -- systemd-journald.service systemd-journald.socket systemd-journald-dev-log.socket";
        assert!(run(&restart, 0).ok());
        assert_eq!(ran.borrow().iter().filter(|l| !l.contains(" show ")).collect::<Vec<_>>(), [reset, "systemctl restart systemd-journald.service"]);
        assert!(run(&restart, 1).ok(), "refused once");
        assert_eq!(ran.borrow().iter().filter(|l| !l.contains(" show ")).count(), 4);
        assert!(!run(&restart, 9).ok(), "not for ever");
        run(&owned(&["systemctl", "daemon-reload"]), 0);
        assert_eq!(*ran.borrow(), ["systemctl daemon-reload"]);
    }

    /// `try-restart` and its like do nothing to a unit that has failed, and its mark went all the same: sshd was
    /// down and no longer among the failed units.
    #[test]
    fn a_failed_unit_that_is_not_started_stays_failed() {
        for (verb, state, resets) in [("try-restart", "active", true), ("try-reload-or-restart", "reloading", true), ("try-reload-or-restart", "failed", false), ("reload-or-try-restart", "inactive", false), ("condrestart", "failed", false), ("reload-or-restart", "failed", true), ("start", "failed", true)] {
            let ran = std::cell::RefCell::new(Vec::new());
            // (chrony's two names stand in one command, and only one of them is a unit here)
            run_starting(&owned(&["systemctl", verb, "ssh.service", "sshd.service"]), Duration::from_secs(1), &|argv, _| {
                let line = argv.join(" ");
                let out = match line.as_str() {
                    "systemctl show -p ActiveState --value -- ssh.service" => state,
                    "systemctl show -p ActiveState --value -- sshd.service" => "inactive",
                    _ => "",
                };
                ran.borrow_mut().push(line);
                crate::util::Output { code: 0, out: format!("{out}\n"), err: String::new() }
            });
            let reset: Vec<String> = ran.into_inner().into_iter().filter(|l| l.contains("reset-failed")).collect();
            let want = if verb.contains("try") || verb == "condrestart" { "systemctl reset-failed -- ssh.service" } else { "systemctl reset-failed -- ssh.service sshd.service" };
            assert_eq!(reset, if resets { vec![want] } else { Vec::new() }, "{verb} {state}");
        }
    }

    /// A rename keeps binary content and mode, previews as mv, refuses when the source is gone,
    /// and rolls back.
    #[test]
    fn renames_keep_the_inode_and_roll_back() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-rename-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/profile.d")).unwrap();
        let root = Root(dir.clone());
        root.write_atomic("/etc/profile.d/proxy.sh", &[0xff, 0x00, b'x'], 0o640, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let plan = Plan::new("off", "t").step(Step::Rename { from: "/etc/profile.d/proxy.sh".into(), to: "/etc/profile.d/proxy.sh.ctrlpanel-off".into() });
        assert!(e.preview(&plan).iter().any(|l| l.text.contains("mv /etc/profile.d/proxy.sh /etc/profile.d/proxy.sh.ctrlpanel-off")));
        let rec = e.apply(&plan).unwrap();
        assert!(!root.exists("/etc/profile.d/proxy.sh"));
        assert_eq!(root.read("/etc/profile.d/proxy.sh.ctrlpanel-off").unwrap(), vec![0xff, 0x00, b'x'], "binary content kept");
        assert_eq!(root.stat("/etc/profile.d/proxy.sh.ctrlpanel-off").unwrap().mode, 0o640);
        assert!(e.apply(&plan).unwrap_err().contains("isn't there"));
        e.rollback(&rec.id).unwrap();
        assert!(root.exists("/etc/profile.d/proxy.sh") && !root.exists("/etc/profile.d/proxy.sh.ctrlpanel-off"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// An exact snapshot: a rollback puts the saved copy back (or removes a file the command
    /// created) only over what the change left; a file edited or removed since is left to the
    /// command's own undo, which runs first (as grubby's does, putting a parameter back at the end).
    #[test]
    fn exact_snapshots_restore_only_what_the_change_left() {
        let root = temp_root("exact");
        let d = root.0.display().to_string();
        for f in ["/e/1.conf", "/e/2.conf", "/e/3.conf"] {
            root.write_atomic(f, b"options a b c\n", 0o644, None).unwrap();
        }
        let e = Engine::new(root.clone(), false);
        // like grubby: takes b out of every entry and writes the template; its undo appends b
        let each = |cmd: &str| format!("for f in {d}/e/*.conf; do {cmd}; done");
        let fwd = format!("{}; echo 'a c' > {d}/e/cmdline", each("sed -i 's/ b / /' \"$f\""));
        let back = format!("{}; echo 'a c b' > {d}/e/cmdline", each("sed -i 's/$/ b/' \"$f\""));
        let mut plan = Plan::new("remove b", "t");
        for f in ["/e/1.conf", "/e/2.conf", "/e/3.conf", "/e/cmdline"] {
            plan = plan.step(Step::SnapshotExact { path: f.into() });
        }
        let plan = plan.step(Step::run_undo(&["sh", "-c", &fwd], &["sh", "-c", &back]));
        assert!(e.preview(&plan).iter().any(|l| l.text.contains("save /e/1.conf (a rollback puts it back as it is now, unless it changes again first)")));
        let rec = e.apply(&plan).unwrap();
        assert_eq!(root.read_string("/e/1.conf").unwrap(), "options a c\n");
        // since then: 2.conf edited by a later change, 3.conf's kernel uninstalled
        root.write_atomic("/e/2.conf", b"options a c d\n", 0o644, None).unwrap();
        root.remove("/e/3.conf").unwrap();
        e.rollback(&rec.id).unwrap();
        assert_eq!(root.read_string("/e/1.conf").unwrap(), "options a b c\n", "unchanged since: exactly as before, b in its place");
        assert_eq!(root.read_string("/e/2.conf").unwrap(), "options a c d b\n", "edited since: the command's undo stands, the later edit kept");
        assert!(!root.exists("/e/3.conf"), "removed since: not brought back");
        assert!(!root.exists("/e/cmdline"), "created by the change: removed");
        // a failed change is undone at once, exactly: nothing can have changed in between
        root.write_atomic("/e/1.conf", b"options a b c\n", 0o644, None).unwrap();
        let failing = Plan::new("remove b, then fail", "t").step(Step::SnapshotExact { path: "/e/1.conf".into() }).step(Step::run_undo(&["sh", "-c", &fwd], &["sh", "-c", &back])).step(Step::check(&["false"]));
        assert!(e.apply(&failing).is_err());
        assert_eq!(root.read_string("/e/1.conf").unwrap(), "options a b c\n");
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A saved file that is a link (/boot/grub2/grubenv leads to the EFI partition on RHEL 8): the
    /// file behind it is saved and put back, and the link stays, dangling or not. Another account's
    /// link is refused before anything runs: it could lead to any file.
    #[test]
    fn a_saved_link_stays_and_the_file_behind_it_is_restored() {
        use std::os::unix::fs::symlink;
        let root = temp_root("behind");
        let d = root.0.display().to_string();
        root.write_atomic("/boot/efi/EFI/alma/grubenv", b"kernelopts=ro quiet\n", 0o600, None).unwrap();
        fs::create_dir_all(root.p("/boot/grub2")).unwrap();
        symlink("../efi/EFI/alma/grubenv", root.p("/boot/grub2/grubenv")).unwrap();
        symlink("grubenv", root.p("/boot/grub2/twice")).unwrap();
        symlink("made", root.p("/boot/grub2/dangling")).unwrap();
        let e = Engine::new(root.clone(), false);
        for save in [Step::SnapshotExact { path: "/boot/grub2/twice".into() }, Step::Snapshot { path: "/boot/grub2/grubenv".into() }] {
            let plan = Plan::new("add a parameter", "t")
                .step(save)
                .step(Step::SnapshotExact { path: "/boot/grub2/dangling".into() })
                .step(Step::run_undo(&["sh", "-c", &format!("echo changed > {d}/boot/grub2/grubenv; echo x > {d}/boot/grub2/dangling")], &["true"]));
            let rec = e.apply(&plan).unwrap();
            assert_eq!(root.read_string("/boot/efi/EFI/alma/grubenv").unwrap(), "changed\n");
            e.rollback(&rec.id).unwrap();
            assert_eq!(fs::read_link(root.p("/boot/grub2/grubenv")).unwrap(), Path::new("../efi/EFI/alma/grubenv"));
            assert_eq!(root.read_string("/boot/efi/EFI/alma/grubenv").unwrap(), "kernelopts=ro quiet\n");
            assert!(fs::read_link(root.p("/boot/grub2/dangling")).is_ok() && !root.exists("/boot/grub2/made"));
        }
        // a link in a circle, and (as root) one that another account put there
        symlink("round", root.p("/boot/round")).unwrap();
        let mut bad = vec!["/boot/round"];
        if crate::util::euid() == 0 {
            symlink("../efi/EFI/alma/grubenv", root.p("/boot/grub2/theirs")).unwrap();
            std::os::unix::fs::lchown(root.p("/boot/grub2/theirs"), Some(4242), Some(4242)).unwrap();
            bad.push("/boot/grub2/theirs");
        }
        for path in bad {
            let plan = Plan::new("t", "t").step(Step::Snapshot { path: path.into() }).step(Step::run(&["touch", &format!("{d}/ran")]));
            let err = e.apply(&plan).unwrap_err();
            assert!(err.contains("symbolic link"), "{err}");
            assert!(!root.exists("/ran"));
        }
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A file to be deleted is recognized by what stat(2) says, not by reading it: crash dumps run
    /// to gigabytes. Another file under its name, the same bytes or not, stops the change.
    #[test]
    fn a_file_replaced_before_it_is_deleted_is_noticed() {
        let root = temp_root("replaced");
        let e = Engine::new(root.clone(), false);
        let big = root.p("/core.big");
        root.write_atomic("/core.1", b"dump", 0o600, None).unwrap();
        fs::File::create(&big).unwrap().set_len(3 << 30).unwrap();
        let mut plan = Plan::new("t", "t").step(Step::Delete { path: "/core.1".into() }).step(Step::Delete { path: "/core.big".into() });
        let from = crate::sys::conns::worked();
        e.snapshot(&mut plan);
        let took = crate::sys::conns::worked() - from;
        assert!(took < Duration::from_secs(1), "read {took:?}");
        root.write_atomic("/core.1", b"dump", 0o600, None).unwrap();
        assert!(e.apply(&plan).unwrap_err().contains("/core.1 changed after the preview"));
        e.snapshot(&mut plan);
        fs::File::options().append(true).open(&big).unwrap().set_len(4 << 30).unwrap();
        assert!(e.apply(&plan).unwrap_err().contains("/core.big changed after the preview"));
        assert!(root.exists("/core.1") && root.exists("/core.big"));
        e.snapshot(&mut plan);
        e.apply(&plan).unwrap();
        assert!(!root.exists("/core.1") && !root.exists("/core.big"));
        // gone at the preview, there again at the apply
        e.snapshot(&mut plan);
        root.write_atomic("/core.1", b"dump", 0o600, None).unwrap();
        assert!(e.apply(&plan).unwrap_err().contains("changed after the preview"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A new owner takes a program's setuid bit and its capabilities (chown(2)); the rollback gives them back
    /// with the old owner, but only to the same program: whoever owned it meanwhile could have put
    /// another in its place, which would then run as root.
    #[test]
    fn a_chown_rolled_back_gives_setuid_back_to_the_same_program_only() {
        use std::os::unix::fs::MetadataExt;
        if !crate::util::is_root() {
            return;
        }
        for swapped in [false, true] {
            let root = temp_root("suid");
            root.write_atomic("/bin/tool", b"the program", 0o4755, Some((0, 0))).unwrap();
            // a file system without them (or a container that may not set them) has none to lose
            let cap = std::process::Command::new("setcap").arg("cap_net_raw=ep").arg(root.p("/bin/tool")).output().is_ok_and(|o| o.status.success());
            let caps = || String::from_utf8_lossy(&std::process::Command::new("getcap").arg(root.p("/bin/tool")).output().map(|o| o.stdout).unwrap_or_default()).contains("cap_net_raw");
            let e = Engine::new(root.clone(), false);
            let rec = e.apply(&Plan::new("owner", "t").step(Step::Chown { path: "/bin/tool".into(), uid: 4242, gid: 4242 })).unwrap();
            assert_eq!(root.stat("/bin/tool").unwrap().mode, 0o755, "the kernel took it");
            if swapped {
                fs::write(root.p("/bin/tool"), "another one").unwrap();
            }
            let r = e.rollback(&rec.id);
            let m = fs::metadata(root.p("/bin/tool")).unwrap();
            assert_eq!((m.uid(), m.gid()), (0, 0));
            if swapped {
                assert!(r.as_ref().unwrap_err().contains("isn't the program it was"), "{r:?}");
                assert_eq!((m.mode() & 0o7777, caps()), (0o755, false));
            } else {
                r.unwrap();
                assert_eq!((m.mode() & 0o7777, caps()), (0o4755, cap));
            }
            let _ = fs::remove_dir_all(&root.0);
        }
    }

    /// Whoever owned the program meanwhile can still have it open, or mapped, once it is root's again, and
    /// the kernel takes setuid away at a write, but not at one through a mapping: the program would
    /// change under a bit it had been compared for. So a file anybody has open for writing gets none
    /// back, after a change of owner or one of its mode.
    #[test]
    fn a_program_open_for_writing_gets_no_setuid_back() {
        use std::io::Write;
        if !crate::util::is_root() {
            return;
        }
        for (step, had) in [(Step::Chown { path: "/bin/tool".into(), uid: 4242, gid: 4242 }, 0o4755), (Step::Chmod { path: "/bin/tool".into(), mode: 0o755 }, 0o2755)] {
            for held in ["mapped", "open", "no"] {
                let root = temp_root("suid-held");
                root.write_atomic("/bin/tool", b"the program", had, Some((0, 0))).unwrap();
                let e = Engine::new(root.clone(), false);
                let rec = e.apply(&Plan::new("t", "t").step(step.clone())).unwrap();
                let f = fs::File::options().read(true).write(true).open(root.p("/bin/tool")).unwrap();
                let mut map = std::ptr::null_mut();
                if held == "mapped" {
                    // SAFETY: a new shared mapping of a file 11 bytes long, checked below, written once and unmapped.
                    map = unsafe { libc::mmap(std::ptr::null_mut(), 11, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, f.as_raw_fd(), 0) };
                    assert_ne!(map, libc::MAP_FAILED);
                }
                let mut f = (held == "open").then_some(f);
                let r = e.rollback(&rec.id);
                if !map.is_null() {
                    // SAFETY: the mapping made above, not used after this.
                    unsafe { map.cast::<u8>().write(b'T'); libc::munmap(map, 11) };
                }
                if let Some(f) = &mut f {
                    f.write_all(b"T").unwrap();
                }
                let mode = root.stat("/bin/tool").unwrap().mode;
                if held == "no" {
                    r.unwrap();
                    assert_eq!(mode, had, "{step:?}");
                } else {
                    assert!(r.unwrap_err().contains("open for writing"), "{step:?} {held}");
                    assert_eq!(mode, 0o755, "{step:?} {held}: changed since it was compared, so not setuid");
                }
                let _ = fs::remove_dir_all(&root.0);
            }
        }
    }

    /// The setuid bit goes back with its program's mode as it is now: somebody made it stricter since, and
    /// rolling back the owner alone opened it to everyone again. A change of mode is rolled back only over
    /// the same program too, and one an older version recorded, which doesn't say what the program
    /// was, gives everything back but the bit.
    #[test]
    fn setuid_goes_back_with_nothing_else() {
        if !crate::util::is_root() {
            return;
        }
        let made = |tag: &str| {
            let root = temp_root(tag);
            root.write_atomic("/bin/tool", b"the program", 0o4755, Some((0, 0))).unwrap();
            let mode = { let root = root.clone(); move || root.stat("/bin/tool").unwrap().mode };
            (Engine::new(root.clone(), false), root, mode)
        };
        let (e, root, mode) = made("suid-mode");
        let rec = e.apply(&Plan::new("owner", "t").step(Step::Chown { path: "/bin/tool".into(), uid: 4242, gid: 4242 })).unwrap();
        root.chmod("/bin/tool", 0o700).unwrap();
        e.rollback(&rec.id).unwrap();
        assert_eq!(mode(), 0o4700, "the mode it has now stays");

        let chmod = Plan::new("mode", "t").step(Step::Chmod { path: "/bin/tool".into(), mode: 0o700 });
        for swapped in [false, true] {
            let (e, root, mode) = made("suid-chmod");
            let rec = e.apply(&chmod).unwrap();
            if swapped {
                fs::write(root.p("/bin/tool"), "another one").unwrap();
            }
            let r = e.rollback(&rec.id);
            assert_eq!((r.is_ok(), mode()), if swapped { (false, 0o755) } else { (true, 0o4755) }, "{r:?}");
            let _ = fs::remove_dir_all(&root.0);
        }
        // as 0.6.2 recorded it: the mode alone
        let (e2, root2, mode) = made("suid-chmod-old");
        let rec = e2.apply(&chmod).unwrap();
        let file = e2.changes_dir().join(&rec.id).join("manifest.json");
        let old = Record { undo: vec![Undo::Mode { path: "/bin/tool".into(), mode: 0o4755 }], ..rec };
        fs::write(&file, serde_json::to_vec(&old).unwrap()).unwrap();
        let err = e2.rollback(&old.id).unwrap_err();
        assert!(err.contains("chmod 4755 /bin/tool"), "{err}");
        assert_eq!(mode(), 0o755);
        for r in [root, root2] {
            let _ = fs::remove_dir_all(&r.0);
        }
    }

    /// Changes made within the same second list newest first, however their ids would sort.
    #[test]
    fn history_keeps_creation_order_within_one_second() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-hist-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let e = Engine::new(Root(dir.clone()), false);
        // titles chosen so that their ids sort the other way round
        for t in ["Zulu change", "Mike change", "Alpha change"] {
            e.apply(&Plan::new(t, "test").step(Step::Mkdir { path: format!("/tmp-{}", t.len()), mode: 0o755 })).unwrap();
        }
        let titles: Vec<String> = e.history().into_iter().map(|r| r.title).collect();
        assert_eq!(titles, vec!["Alpha change", "Mike change", "Zulu change"], "newest first");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An apply over a file edited after the preview is refused and changes nothing; a fresh
    /// snapshot lets it through. Writing through a symbolic link is refused too.
    #[test]
    fn apply_refuses_when_a_file_changed_after_the_preview() {
        let root = temp_root("stale");
        root.write_atomic("/etc/a.conf", b"one\n", 0o644, None).unwrap();
        let e = Engine::new(root.clone(), false);
        let mut plan = Plan::new("t", "t").step(Step::Write { path: "/etc/a.conf".into(), content: "two\n".into(), mode: 0o644 });
        e.snapshot(&mut plan);
        root.write_atomic("/etc/a.conf", b"edited elsewhere\n", 0o644, None).unwrap();
        let err = e.apply(&plan).unwrap_err();
        assert!(err.contains("changed after the preview"), "{err}");
        assert_eq!(root.read_string("/etc/a.conf").unwrap(), "edited elsewhere\n");
        e.snapshot(&mut plan);
        e.apply(&plan).unwrap();
        std::os::unix::fs::symlink("/etc/a.conf", root.p("/etc/link.conf")).unwrap();
        let link = Plan::new("t", "t").step(Step::Write { path: "/etc/link.conf".into(), content: "x\n".into(), mode: 0o644 });
        assert!(e.apply(&link).unwrap_err().contains("symbolic link"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Old content with escape sequences and tabs previews inert: no ESC reaches the terminal,
    /// and tabs become spaces.
    #[test]
    fn preview_neutralizes_terminal_escapes() {
        let root = temp_root("esc");
        root.write_atomic("/etc/x.conf", b"KEY\tvalue\n\x1b]0;owned\x07\n", 0o644, None).unwrap();
        let e = Engine::new(root.clone(), true);
        let plan = Plan::new("t", "t").step(Step::Write { path: "/etc/x.conf".into(), content: "KEY\tnew\n".into(), mode: 0o644 });
        let lines = e.preview(&plan);
        assert!(lines.iter().all(|l| !l.text.contains('\x1b') && !l.text.contains('\t')), "{lines:?}");
        assert!(lines.iter().any(|l| l.text == "+ KEY    new"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// A check that is a script with a name of its own (its $0) is shown by that name: fstab's was 300
    /// characters of awk before the reason it failed for.
    #[test]
    fn a_check_script_with_a_name_shows_the_name() {
        let named = Step::check(&["sh", "-c", "awk 'three lines of it'", "findmnt --verify finds no new error"]);
        let one = |s: &Step| -> String { Engine::new(crate::fsys::Root::default(), true).preview(&Plan::new("t", "t").step(s.clone())).iter().map(|l| l.text.clone()).collect::<Vec<_>>().join("\n") };
        assert_eq!(one(&named), "check: findmnt --verify finds no new error   (must succeed or everything is rolled back)");
        assert_eq!(named.describe(), "check: findmnt --verify finds no new error");
        // $0 as scripts are given it otherwise
        assert!(one(&Step::check(&["sh", "-c", "test -e \"$1\"", "sh", "/x"])).starts_with("$ sh -c 'test -e"));
    }
}
