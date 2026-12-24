// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! An account's password: setting it (by handing the terminal to passwd, so the panel never
//! sees it), its aging and expiry (chage), and the failed-login counter (faillock).
//!
//! | Setting | /etc/shadow field | chage option | Reference |
//! |---|---|---|---|
//! | last change, days since 1970 (0: must change at next login) | 3 | `-d` | shadow(5), chage(1) |
//! | minimum days between changes | 4 | `-m` | |
//! | maximum days a password is valid (-1: no limit) | 5 | `-M` | |
//! | warning days before it expires | 6 | `-W` | |
//! | days after expiry before the account is locked (-1: never) | 7 | `-I` | |
//! | the account's expiry date (-1: never) | 8 | `-E` | |
//!
//! Fields are read from /etc/shadow rather than `chage -l`, whose output follows the locale.

use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::security::admins::{Takes, leaves_an_admin};

/// An account's aging, from its /etc/shadow line. None is an empty field (not set).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Aging {
    /// The last password change, in days since 1970 (0: must change it at next login).
    pub last: Option<i64>,
    /// Minimum days between password changes.
    pub min: Option<i64>,
    /// Maximum days a password is valid (-1: no limit).
    pub max: Option<i64>,
    /// Days before the password expires that the user is warned.
    pub warn: Option<i64>,
    /// Days after the password expires before the account is locked (-1: never).
    pub inactive: Option<i64>,
    /// The account's expiry date, in days since 1970 (-1: never).
    pub expire: Option<i64>,
}

/// The aging of `user` from the text of /etc/shadow.
pub fn parse(shadow: &str, user: &str) -> Option<Aging> {
    let line = shadow.lines().find(|l| l.split(':').next() == Some(user))?;
    let f: Vec<&str> = line.split(':').collect();
    let n = |i: usize| f.get(i).and_then(|v| v.trim().parse::<i64>().ok());
    Some(Aging { last: n(2), min: n(3), max: n(4), warn: n(5), inactive: n(6), expire: n(7) })
}

/// Days since 1970 as YYYY-MM-DD (UTC, as chage counts them).
pub fn day_to_date(d: i64) -> String {
    // civil-from-days (Howard Hinnant's algorithm)
    let z = d + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// YYYY-MM-DD as days since 1970.
pub fn date_to_day(s: &str) -> Option<i64> {
    let mut it = s.trim().split('-');
    let (y, m, d): (i64, i64, i64) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || it.next().is_some() {
        return None;
    }
    // days-from-civil
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (day_to_date(days) == format!("{:04}-{m:02}-{d:02}", if m <= 2 { y + 1 } else { y })).then_some(days)
}

/// The chage arguments that set `a` for `user` (an unset field is -1, which chage reads as
/// "no limit"; the last-change day is left alone when unset).
fn chage_args(a: &Aging, user: &str, force: bool) -> Vec<String> {
    let v = |x: Option<i64>| x.unwrap_or(-1).to_string();
    let mut args = vec!["chage".to_string(), "-m".into(), a.min.unwrap_or(0).to_string(), "-M".into(), v(a.max), "-W".into(), a.warn.unwrap_or(7).to_string(), "-I".into(), v(a.inactive), "-E".into(), v(a.expire)];
    if force {
        args.extend(["-d".to_string(), "0".into()]);
    } else if let Some(d) = a.last {
        args.extend(["-d".to_string(), d.to_string()]);
    }
    args.extend(["--".to_string(), user.to_string()]);
    args
}

/// The plan that changes `user`'s aging from `cur` to `new` (and, with `force`, makes the next
/// login change the password). `today` is days since 1970; `me` is the account running the
/// panel (root, or who ran sudo), which may not be expired into a lockout; nor may the last account
/// that can become root.
pub fn plan(ctx: &Ctx, user: &str, cur: &Aging, new: &Aging, force: bool, today: i64, me: &str) -> Result<Plan, String> {
    for (what, v) in [("minimum", new.min), ("maximum", new.max), ("warning", new.warn), ("inactive", new.inactive)] {
        if v.is_some_and(|x| !(-1..=99_999).contains(&x)) {
            return Err(format!("{what} days: a number from 0 to 99999 (empty for no limit)"));
        }
    }
    if let (Some(mi), Some(ma)) = (new.min, new.max)
        && ma >= 0
        && mi > ma
    {
        return Err("the minimum days between changes can't be more than the maximum".into());
    }
    let mine = user == "root" || user == me;
    if mine && new.expire.is_some_and(|e| e >= 0 && e <= today) {
        return Err(format!("that would expire {user} today or earlier, which can lock you out: expire another account, or pick a later date"));
    }
    if new == cur && !force {
        return Err("nothing changed".into());
    }
    // out from now on: expired, or the days in which an expired password could still be changed are over
    let over = |a: &Aging, day: i64| a.expire.is_some_and(|e| (0..=day).contains(&e)) || matches!((a.last, a.max, a.inactive), (Some(l), Some(m), Some(i)) if m >= 0 && i >= 0 && l + m + i < day);
    let ends = new.expire.filter(|e| *e > today && !over(cur, *e));
    let warning = if over(new, today) && !over(cur, today) {
        leaves_an_admin(ctx, Takes::Login(user))?
    } else if let Some(day) = ends {
        leaves_an_admin(ctx, Takes::Login(user)).unwrap_or_else(|_| Some(format!("nobody else can become root here: from {} on nobody could, unless root or another admin has a password by then", day_to_date(day))))
    } else {
        None
    };
    // a rollback puts back the fields that are still as this left them, the last-change day included
    let mut p = Plan::new(format!("Change password aging of {user}"), "users").step(saved(user)).step(Step::Run { argv: chage_args(new, user, force), undo: None });
    p.notes.extend(warning);
    if force {
        p.notes.push(format!("{user} must choose a new password at the next login; a login by SSH key may then be refused until they do (PAM's password change needs a terminal)"));
    }
    if let Some(e) = new.expire.filter(|e| *e >= 0) {
        p.notes.push(format!("the account stops working on {} (logins by key too)", day_to_date(e)));
    }
    if mine {
        p.notes.push(format!("{user} is the account you are using: check the dates twice"));
    }
    Ok(p)
}

/// The step that saves `user`'s line of /etc/shadow, before a tool changes it.
fn saved(user: &str) -> Step {
    Step::SnapshotLines { path: "/etc/shadow".into(), name: user.into(), group: false }
}

/// The plan that sets `user`'s password: /etc/shadow saved first (a rollback puts the old password
/// back in `user`'s line, and touches nobody else's), then passwd in the terminal.
pub fn password_plan(user: &str) -> Plan {
    let mut p = Plan::new(format!("Set the password of {user}"), "users").step(saved(user));
    p.then_run = vec!["passwd".into(), "--".into(), user.into()];
    p.notes.push("passwd runs in this terminal next: type the new password there (ctrlpanel never sees it)".into());
    p.notes.push("rolling this change back later puts the old password back".into());
    p
}

/// The plan that clears `user`'s failed-login count (pam_faillock), unlocking it if the count
/// locked it.
pub fn faillock_plan(user: &str) -> Plan {
    Plan::new(format!("Reset failed logins of {user}"), "users").step(Step::run(&["faillock", "--user", user, "--reset"])).note("the count starts again from zero; nothing else changes")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reading /etc/shadow, and dates both ways.
    #[test]
    fn parses() {
        let sh = "root:$y$x:20000:0:99999:7:::\nann:$y$y:20400:1:90:7:30:20800:\n";
        assert_eq!(parse(sh, "ann"), Some(Aging { last: Some(20400), min: Some(1), max: Some(90), warn: Some(7), inactive: Some(30), expire: Some(20800) }));
        assert_eq!(parse(sh, "root").unwrap().inactive, None);
        assert!(parse(sh, "bob").is_none());
        assert_eq!(day_to_date(0), "1970-01-01");
        assert_eq!(day_to_date(20_427), "2025-12-05");
        assert_eq!(date_to_day("2025-12-05"), Some(20_427));
        assert_eq!(date_to_day("2024-02-29"), Some(19_782));
        assert!(date_to_day("2025-02-30").is_none() && date_to_day("x").is_none());
    }

    /// The chage command, the line saved for its undo; refusals.
    #[test]
    fn plans() {
        let ctx = Ctx::fake(crate::fsys::Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), crate::distro::Family::Debian, &[]);
        let cur = Aging { last: Some(20400), min: Some(0), max: Some(99999), warn: Some(7), inactive: None, expire: None };
        let new = Aging { max: Some(90), expire: Some(21000), ..cur.clone() };
        let p = plan(&ctx, "ann", &cur, &new, true, 20500, "root").unwrap();
        let [Step::SnapshotLines { path, name, group: false }, Step::Run { argv, undo: None }] = &p.steps[..] else { panic!("{:?}", p.steps) };
        assert_eq!((path.as_str(), name.as_str()), ("/etc/shadow", "ann"));
        assert_eq!(argv.join(" "), "chage -m 0 -M 90 -W 7 -I -1 -E 21000 -d 0 -- ann");
        assert!(p.reversible(), "the line saved is its undo");
        // expiring yourself is refused; nothing changed is refused
        assert!(plan(&ctx, "root", &cur, &Aging { expire: Some(20500), ..cur.clone() }, false, 20500, "root").is_err());
        assert!(plan(&ctx, "ann", &cur, &Aging { expire: Some(20500), ..cur.clone() }, false, 20500, "ann").is_err());
        assert!(plan(&ctx, "ann", &cur, &cur, false, 20500, "root").is_err());
        assert!(plan(&ctx, "ann", &cur, &Aging { min: Some(10), max: Some(5), ..cur.clone() }, false, 20500, "root").is_err());
        let pw = password_plan("ann");
        assert_eq!(pw.then_run, ["passwd", "--", "ann"]);
        assert!(matches!(&pw.steps[0], Step::SnapshotLines { path, name, group: false } if path == "/etc/shadow" && name == "ann"));
    }
}
