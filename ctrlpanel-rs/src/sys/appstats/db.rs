// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Databases and caches: MariaDB/MySQL, PostgreSQL, Redis/Valkey, Memcached.
//!
//! Logging in, without storing a password anywhere new:
//!
//! | App | Tried in order | Why it works |
//! |---|---|---|
//! | MariaDB / MySQL | the client as root with no options; `--defaults-extra-file=/etc/mysql/debian.cnf`; a login given in the panel | MariaDB 10.4+ creates root@localhost with unix_socket (Debian 9+, Ubuntu 15.10+, RHEL's packages), the client reads root's ~/.my.cnf itself; debian.cnf exists on hosts upgraded from older Debian releases |
//! | PostgreSQL | `runuser -u postgres -- psql` (peer); psql as root to localhost as postgres with root's ~/.pgpass; a login given in the panel (both only when PostgreSQL's own process listens there) | Debian's pg_createcluster and RHEL's postgresql-setup both write `local all all peer` |
//! | Redis | the unix socket or bind address and port from redis.conf (the unit's own file), with `requirepass` (or a `user ... >password` line) from it | the password goes over the socket only, to one of Redis's own processes only, and lives in memory for this session |
//!
//! A login given in the panel is kept in memory; MariaDB and psql get it through a 0600 file
//! in /run/ctrlpanel (0700) that is removed as soon as the client exits, never on a command
//! line (`ps` shows those) nor in an environment variable (MySQL calls MYSQL_PWD "extremely
//! insecure"; PostgreSQL doesn't recommend PGPASSWORD).
//!
//! Thresholds, with where each comes from: connections 80% warn and 90% critical of
//! max_connections (Netdata, Datadog, Percona PMM, Elastic); slow queries 10 per 10 s warn,
//! 20 critical (Netdata); replica lag 10 s warn, 30 s critical (Netdata, MySQL); PostgreSQL
//! cache hits under 90% (Zabbix; Elastic uses 99, Netdata 60); deadlocks: any (Zabbix,
//! Elastic); a query active over 5 minutes (Elastic); transaction IDs 90% used (Netdata);
//! Redis memory 70% and 90% of maxmemory (Datadog), any rejected connection (Zabbix, Netdata,
//! Elastic), a failed RDB save critical (Netdata), clients 80% of maxclients (Zabbix).

use std::collections::BTreeMap;
use std::io::Write;
use std::time::Duration;

use super::{Check, Level, Sample, Session, row};
use crate::engine::{Plan, Step};
use crate::sys::apps::App;
use crate::util::Output;

/// A file only root can read, removed when dropped: a client's login for one run.
struct Private(String);

impl Private {
    fn new(name: &str, content: &str) -> Result<Private, String> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let dir = "/run/ctrlpanel";
        let _ = std::fs::DirBuilder::new().mode(0o700).create(dir);
        let path = format!("{dir}/{name}-{}-{}", std::process::id(), crate::util::now_epoch());
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(|e| format!("{path}: {e}"))?;
        f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
        Ok(Private(path))
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ------------------------------------------------------------------------------- MariaDB

/// The client: mariadb where installed (MariaDB 10.5+ renamed its tools), else mysql.
fn mysql_bin() -> &'static str {
    if crate::util::which("mariadb") { "mariadb" } else { "mysql" }
}

/// Run SQL with a login: "" root's own, "debian" debian.cnf, "panel" the login given.
fn mysql_run(login: &str, s: &Session, sql: &str, names: bool) -> Output {
    let bin = mysql_bin();
    let mut argv: Vec<String> = vec![bin.into()];
    let _file;
    match login {
        "debian" => argv.push("--defaults-extra-file=/etc/mysql/debian.cnf".into()),
        "panel" => {
            let Some((u, p)) = &s.login else { return Output { code: 1, out: String::new(), err: "no login given".into() } };
            let esc = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"");
            match Private::new("mysql", &format!("[client]\nuser=\"{}\"\npassword=\"{}\"\n", esc(u), esc(p))) {
                Ok(f) => {
                    argv.push(format!("--defaults-extra-file={}", f.0));
                    _file = f;
                }
                Err(e) => return Output { code: 1, out: String::new(), err: e },
            }
        }
        _ => {}
    }
    argv.extend(["--connect-timeout=3".to_string(), "-B".into()]);
    if !names {
        argv.push("-N".into());
    }
    argv.extend(["-e".to_string(), sql.into()]);
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    crate::util::run_timeout(&a, Duration::from_secs(10))
}

/// The logins to try, in order.
fn mysql_logins(s: &Session) -> Vec<(&'static str, &'static str)> {
    let mut v = vec![("", "root's own login (the unix socket, or root's ~/.my.cnf)")];
    if std::path::Path::new("/etc/mysql/debian.cnf").exists() {
        v.push(("debian", "/etc/mysql/debian.cnf"));
    }
    if s.login.is_some() {
        v.push(("panel", "the login given in the panel (kept in memory)"));
    }
    v
}

/// One processlist row: Id, User, Host, db, Command, Time, State, Info.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MyProc {
    pub id: u64,
    pub user: String,
    pub host: String,
    pub db: String,
    pub command: String,
    pub time: u64,
    pub state: String,
    pub info: String,
}

/// The status and variables (Name, Value), and the process list rows tagged "PL".
pub fn parse_mysql(out: &str) -> (BTreeMap<String, String>, Vec<MyProc>) {
    let mut m = BTreeMap::new();
    let mut procs = Vec::new();
    for l in out.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.first() == Some(&"PL") && f.len() >= 9 {
            procs.push(MyProc { id: f[1].parse().unwrap_or(0), user: f[2].into(), host: f[3].into(), db: f[4].into(), command: f[5].into(), time: f[6].parse().unwrap_or(0), state: f[7].into(), info: f[8..].join(" ").replace("\\n", " ").replace("\\t", " ") });
        } else if f.len() == 2 {
            m.insert(f[0].to_string(), f[1].to_string());
        }
    }
    (m, procs)
}

/// Replica status (with column names): each replica connection by name.
pub fn parse_replica(out: &str) -> Vec<BTreeMap<String, String>> {
    let mut lines = out.lines();
    let Some(head) = lines.next() else { return Vec::new() };
    let cols: Vec<&str> = head.split('\t').collect();
    lines.map(|l| cols.iter().zip(l.split('\t')).map(|(c, v)| (c.to_string(), v.to_string())).collect()).collect()
}

const MYSQL_SQL: &str = "SHOW GLOBAL STATUS; SHOW GLOBAL VARIABLES WHERE Variable_name IN ('max_connections','long_query_time','version','read_only'); SELECT 'PL', ID, USER, HOST, IFNULL(DB,''), COMMAND, TIME, IFNULL(STATE,''), LEFT(IFNULL(INFO,''),300) FROM information_schema.PROCESSLIST WHERE ID <> CONNECTION_ID()";

pub fn mysql(s: &mut Session, x: &mut Sample) {
    // the login that worked last, else each in turn
    let tries: Vec<(&str, &str)> = match s.found.get("mysql-login") {
        Some(l) => mysql_logins(s).into_iter().filter(|(k, _)| k == l).collect(),
        None => mysql_logins(s),
    };
    let mut got = None;
    let mut last_err = String::new();
    for (k, label) in tries {
        let o = mysql_run(k, s, MYSQL_SQL, false);
        if o.code == 0 {
            s.found.insert("mysql-login".into(), k.into());
            got = Some((o.out, label));
            break;
        }
        last_err = o.err.lines().next().unwrap_or("").to_string();
    }
    let Some((out, label)) = got else {
        s.found.remove("mysql-login");
        x.errors.push(format!("couldn't log in to MariaDB/MySQL as root: {last_err}; give a login (p) with the PROCESS and REPLICATION CLIENT privileges"));
        x.offer("login", "log in with a user and password (kept in memory for this session)", "none");
        return;
    };
    x.sources.push(format!("SHOW GLOBAL STATUS and the process list, through {label}"));
    let (m, procs) = parse_mysql(&out);
    let f = |k: &str| m.get(k).and_then(|v| v.parse::<f64>().ok());
    for k in ["Questions", "Slow_queries", "Connections", "Aborted_connects", "Innodb_buffer_pool_read_requests", "Innodb_buffer_pool_reads", "Com_select", "Com_insert", "Com_update", "Com_delete", "Bytes_received", "Bytes_sent"] {
        if let Some(v) = f(k) {
            x.counter(k, v);
        }
    }
    let q = f("Questions").unwrap_or(0.0);
    let r = s.rate("Questions", q, x.at);
    x.signal("qps", "Queries", r.unwrap_or(0.0), super::per_s(r));
    let conn = f("Threads_connected").unwrap_or(0.0);
    let max = f("max_connections").unwrap_or(0.0);
    x.gauge("Threads_connected", conn);
    x.gauge("Threads_running", f("Threads_running").unwrap_or(0.0));
    x.signal("connections_db", "Sessions", conn, format!("{conn:.0} of {max:.0}, {:.0} running", f("Threads_running").unwrap_or(0.0)));
    if max > 0.0 {
        let pct = conn * 100.0 / max;
        x.checks.push(Check::new("connections_db", pct, format!("{conn:.0} sessions: {pct:.0}% of max_connections ({max:.0})"), "warn at 80% (clears at 70), critical at 90% (clears at 80): Percona PMM's 80%; Netdata uses 70% and 90%", "At max_connections new clients are refused (\"Too many connections\"). Look for idle sessions piling up, or raise max_connections.").warn(80.0, 70.0).crit(90.0, 80.0));
    }
    if let Some(rate) = s.rate("Slow_queries", f("Slow_queries").unwrap_or(0.0), x.at) {
        let per10 = rate * 10.0;
        x.checks.push(Check::new("slow", per10, format!("{per10:.1} slow queries per 10 s (over long_query_time, {} s)", m.get("long_query_time").map_or("10", |v| v.trim_end_matches('0').trim_end_matches('.'))), "warn above 10 per 10 s (clears at 5), critical above 20: Netdata's defaults", "Queries running longer than long_query_time. The slow query log (slow_query_log=ON) names them.").warn(10.0, 5.0).crit(20.0, 10.0));
    }
    if let (Some(dr), Some(dd)) = (s.delta("Innodb_buffer_pool_read_requests", f("Innodb_buffer_pool_read_requests").unwrap_or(0.0)), s.delta("Innodb_buffer_pool_reads", f("Innodb_buffer_pool_reads").unwrap_or(0.0)))
        && dr > 0.0
    {
        let hit = 100.0 - dd * 100.0 / dr;
        x.signal("bp_hit", "Buffer pool hits", hit, format!("{hit:.1}%"));
    }
    // the longest-running statement
    let longest = procs.iter().filter(|p| p.command == "Query").map(|p| p.time).max().unwrap_or(0) as f64;
    x.checks.push(Check::new("long_query", longest, format!("the longest statement has run {longest:.0} s"), "warn over 5 minutes (clears under 4): Elastic's rule for PostgreSQL; Percona PMM alerts at 10 s", "A long statement holds locks and a connection. x stops it (KILL QUERY); its text is in the sessions list.").warn(300.0, 240.0));
    // replica status every 5th read: a separate statement, older servers only know SHOW SLAVE STATUS
    let n: u64 = s.found.get("mysql-n").and_then(|v| v.parse().ok()).unwrap_or(0);
    s.found.insert("mysql-n".into(), (n + 1).to_string());
    if n.is_multiple_of(5) {
        let login = s.found.get("mysql-login").cloned().unwrap_or_default();
        let mut o = mysql_run(&login, s, "SHOW REPLICA STATUS", true);
        if o.code != 0 {
            o = mysql_run(&login, s, "SHOW SLAVE STATUS", true);
        }
        s.found.insert("mysql-replica".into(), o.out);
    }
    let reps = parse_replica(s.found.get("mysql-replica").map_or("", String::as_str));
    let mut rrows = Vec::new();
    for r in &reps {
        let g = |a: &str, b: &str| r.get(a).or_else(|| r.get(b)).cloned().unwrap_or_default();
        let (io, sql) = (g("Replica_IO_Running", "Slave_IO_Running"), g("Replica_SQL_Running", "Slave_SQL_Running"));
        let lag = g("Seconds_Behind_Source", "Seconds_Behind_Master");
        let name = r.get("Connection_name").cloned().unwrap_or_default();
        let id = if name.is_empty() { "replica".to_string() } else { format!("replica:{name}") };
        let src = g("Source_Host", "Master_Host");
        if io != "Yes" || sql != "Yes" {
            x.checks.push(Check::new(&format!("{id}:threads"), 1.0, format!("replication from {src}: I/O thread {io}, SQL thread {sql}"), "any: Datadog and Percona PMM", &format!("The replica is falling behind or stopped. {}", g("Last_IO_Error", "Last_IO_Error"))).crit(1.0, 1.0));
        }
        if let Ok(l) = lag.parse::<f64>() {
            x.checks.push(Check::new(&format!("{id}:lag"), l, format!("replica {l:.0} s behind {src}"), "warn at 10 s (clears at 5), critical at 30 s (clears at 10): Netdata's defaults; Zabbix uses 30 minutes", "Reads from this replica see old data.").warn(10.0, 5.0).crit(30.0, 10.0));
        }
        rrows.push(row(id, vec![src, io, sql, if lag.is_empty() { "NULL".into() } else { lag }, g("Last_Error", "Last_SQL_Error")]));
    }
    if !rrows.is_empty() {
        x.list("replicas", "Replication (this server as a replica)", &["SOURCE", "I/O", "SQL", "BEHIND (S)", "LAST ERROR"], rrows);
    }
    let mut ps = procs;
    ps.sort_by(|a, b| (a.command == "Sleep").cmp(&(b.command == "Sleep")).then(b.time.cmp(&a.time)));
    let rows = ps
        .into_iter()
        .map(|p| {
            let mut r = row(p.id.to_string(), vec![p.id.to_string(), p.user, p.host, p.db, p.command.clone(), format!("{}", p.time), p.state, p.info]);
            r.level = if p.command == "Query" && p.time >= 300 { Level::Warn } else { Level::Ok };
            r
        })
        .collect();
    x.list("sessions", "Sessions (the process list)", &["ID", "USER", "HOST", "DB", "COMMAND", "TIME (S)", "STATE", "STATEMENT"], rows);
}

/// KILL QUERY or KILL CONNECTION for a process-list id, with root's own login or debian.cnf
/// (a plan can't hold a login given in the panel).
pub fn mysql_action(act: &str, key: &str, s: &Session) -> Result<Plan, String> {
    let id: u64 = key.parse().map_err(|_| format!("{} isn't a session id", crate::util::sanitize(key)))?;
    let what = match act {
        "kill-query" => "QUERY",
        "kill" => "CONNECTION",
        _ => return Err(format!("MariaDB sessions can be stopped (kill-query) or closed (kill), not {}", crate::util::sanitize(act))),
    };
    let mut argv = vec![mysql_bin().to_string()];
    match s.found.get("mysql-login").map(String::as_str) {
        Some("panel") => return Err("this needs root's own login or /etc/mysql/debian.cnf: a login given in the panel isn't kept in a change".into()),
        Some("debian") => argv.push("--defaults-extra-file=/etc/mysql/debian.cnf".into()),
        _ => {}
    }
    argv.extend(["-e".to_string(), format!("KILL {what} {id}")]);
    let mut p = Plan::new(if what == "QUERY" { format!("Stop session {id}'s statement (KILL QUERY)") } else { format!("Close session {id} (KILL CONNECTION)") }, "app:mariadb");
    p.steps.push(Step::Run { argv, undo: None });
    p.notes.push(if what == "QUERY" { "the statement stops with an error; the session stays connected. A transaction it was in rolls back what the statement did".into() } else { "the session is disconnected; its open transaction rolls back".into() });
    p.notes.push("one-way: a stopped statement can't be resumed".into());
    Ok(p)
}

// ------------------------------------------------------------------------------- PostgreSQL

/// The field separator in psql's unaligned output: the unit separator, which no query text has.
const US: &str = "\u{1f}";

const PG_STATS: &str = "SELECT 'backends', sum(numbackends)::text FROM pg_stat_database UNION ALL SELECT 'xact_commit', sum(xact_commit)::text FROM pg_stat_database UNION ALL SELECT 'xact_rollback', sum(xact_rollback)::text FROM pg_stat_database UNION ALL SELECT 'blks_read', sum(blks_read)::text FROM pg_stat_database UNION ALL SELECT 'blks_hit', sum(blks_hit)::text FROM pg_stat_database UNION ALL SELECT 'tup_returned', sum(tup_returned)::text FROM pg_stat_database UNION ALL SELECT 'tup_inserted', sum(tup_inserted)::text FROM pg_stat_database UNION ALL SELECT 'tup_updated', sum(tup_updated)::text FROM pg_stat_database UNION ALL SELECT 'tup_deleted', sum(tup_deleted)::text FROM pg_stat_database UNION ALL SELECT 'deadlocks', sum(deadlocks)::text FROM pg_stat_database UNION ALL SELECT 'temp_bytes', sum(temp_bytes)::text FROM pg_stat_database UNION ALL SELECT 'max_connections', current_setting('max_connections') UNION ALL SELECT 'xid_age', max(age(datfrozenxid))::text FROM pg_database UNION ALL SELECT 'in_recovery', pg_is_in_recovery()::int::text UNION ALL SELECT 'replay_age', COALESCE(extract(epoch FROM now() - pg_last_xact_replay_timestamp())::bigint, -1)::text UNION ALL SELECT 'version', current_setting('server_version')";
const PG_ACT: &str = "SELECT 'A', pid, COALESCE(usename,''), COALESCE(datname,''), COALESCE(state,''), COALESCE(extract(epoch FROM now() - query_start)::bigint, -1), COALESCE(extract(epoch FROM now() - xact_start)::bigint, -1), COALESCE(wait_event_type,''), COALESCE(client_addr::text,'local'), left(regexp_replace(query, '\\s+', ' ', 'g'), 300) FROM pg_stat_activity WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()";
const PG_REP: &str = "SELECT 'R', COALESCE(application_name,''), COALESCE(client_addr::text,'local'), COALESCE(state,''), COALESCE(extract(epoch FROM replay_lag)::bigint, 0) FROM pg_stat_replication";

/// Where on this machine PostgreSQL itself takes TCP connections: 127.0.0.1 or ::1, on psql's port
/// (PGPORT, or 5432). None when nothing of its own listens there.
fn pg_address(ports: &[String], port: &str) -> Option<&'static str> {
    ["127.0.0.1", "::1"].into_iter().find(|a| serves(ports, &if a.contains(':') { format!("[{a}]:{port}") } else { format!("{a}:{port}") }))
}

/// Run psql with a login: "peer" as the postgres user, "pgpass" as root with ~/.pgpass,
/// "panel" with the login given. The last two send a password (in the clear, if the server asks
/// for it so) to whatever listens on the port, and any user can while PostgreSQL is down: psql
/// then goes to the address in `at`, where PostgreSQL's own processes listen, or not at all.
fn psql(login: &str, at: Option<&str>, s: &Session, sqls: &[&str]) -> Output {
    if login != "peer" && at.is_none() {
        return Output { code: 1, out: String::new(), err: "no process of PostgreSQL's own listens on localhost's port 5432 (or PGPORT), so the password wasn't sent".into() };
    }
    let mut argv: Vec<String> = Vec::new();
    let mut env: Vec<(String, String)> = Vec::new();
    let _file;
    match login {
        "peer" => argv.extend(["runuser", "-u", "postgres", "--", "psql"].map(String::from)),
        "pgpass" => argv.extend(["psql", "-h", "localhost", "-U", "postgres", "-d", "postgres"].map(String::from)),
        _ => {
            let Some((u, p)) = &s.login else { return Output { code: 1, out: String::new(), err: "no login given".into() } };
            let esc = |v: &str| v.replace('\\', "\\\\").replace(':', "\\:");
            match Private::new("pgpass", &format!("localhost:*:*:{}:{}\n", esc(u), esc(p))) {
                Ok(f) => {
                    env.push(("PGPASSFILE".into(), f.0.clone()));
                    _file = f;
                }
                Err(e) => return Output { code: 1, out: String::new(), err: e },
            }
            argv.extend(["psql".to_string(), "-h".into(), "localhost".into(), "-U".into(), u.clone(), "-d".into(), "postgres".into()]);
        }
    }
    argv.extend(["-X".to_string(), "-A".into(), "-t".into(), "-w".into(), "-F".into(), US.into(), "-v".into(), "ON_ERROR_STOP=1".into()]);
    for q in sqls {
        argv.extend(["-c".to_string(), q.to_string()]);
    }
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    let e: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    // psql's own timeout for connecting
    let mut e2 = e.clone();
    e2.push(("PGCONNECT_TIMEOUT", "3"));
    // localhost stays the name ~/.pgpass is searched for; this is where the connection goes
    if let Some(a) = at.filter(|_| login != "peer") {
        e2.push(("PGHOSTADDR", a));
    }
    crate::util::run_env_timeout(&a, &e2, Duration::from_secs(10))
}

/// pg_stat_activity rows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PgProc {
    pub pid: i64,
    pub user: String,
    pub db: String,
    pub state: String,
    pub query_age: i64,
    pub xact_age: i64,
    pub wait: String,
    pub client: String,
    pub query: String,
}

/// psql's output: the key/value rows, the sessions (A) and the standbys (R).
pub fn parse_pg(out: &str) -> (BTreeMap<String, String>, Vec<PgProc>, Vec<Vec<String>>) {
    let (mut m, mut a, mut r) = (BTreeMap::new(), Vec::new(), Vec::new());
    for l in out.lines() {
        let f: Vec<&str> = l.split(US).collect();
        match f.first() {
            Some(&"A") if f.len() >= 10 => a.push(PgProc { pid: f[1].parse().unwrap_or(0), user: f[2].into(), db: f[3].into(), state: f[4].into(), query_age: f[5].parse().unwrap_or(-1), xact_age: f[6].parse().unwrap_or(-1), wait: f[7].into(), client: f[8].into(), query: f[9..].join(" ") }),
            Some(&"R") if f.len() >= 5 => r.push(f[1..].iter().map(|s| s.to_string()).collect()),
            _ if f.len() == 2 => {
                m.insert(f[0].to_string(), f[1].to_string());
            }
            _ => {}
        }
    }
    (m, a, r)
}

fn pg_logins(s: &Session) -> Vec<(&'static str, &'static str)> {
    let mut v = vec![("peer", "peer login as the postgres user")];
    if std::path::Path::new("/root/.pgpass").exists() {
        v.push(("pgpass", "root's ~/.pgpass"));
    }
    if s.login.is_some() {
        v.push(("panel", "the login given in the panel (kept in memory)"));
    }
    v
}

pub fn postgres(app: &App, s: &mut Session, x: &mut Sample) {
    let tries: Vec<(&str, &str)> = match s.found.get("pg-login") {
        Some(l) => pg_logins(s).into_iter().filter(|(k, _)| k == l).collect(),
        None => pg_logins(s),
    };
    let mut got = None;
    let mut last_err = String::new();
    // without root another user's processes can't be looked into: only a password typed in the
    // panel is sent then
    let at = if !crate::util::is_root() && s.login.is_some() {
        Some("127.0.0.1")
    } else if tries.iter().any(|(k, _)| *k != "peer") {
        pg_address(&crate::sys::apps::ports(app), &std::env::var("PGPORT").unwrap_or_else(|_| "5432".into()))
    } else {
        None
    };
    for (k, label) in tries {
        let o = psql(k, at, s, &[PG_STATS, PG_ACT, PG_REP]);
        if o.code == 0 {
            s.found.insert("pg-login".into(), k.into());
            got = Some((o.out, label));
            break;
        }
        last_err = o.err.lines().next().unwrap_or("").to_string();
    }
    let Some((out, label)) = got else {
        s.found.remove("pg-login");
        x.errors.push(format!("couldn't log in to PostgreSQL: {last_err}; give a login (p) with the pg_monitor role"));
        x.offer("login", "log in with a user and password (kept in memory for this session)", "none");
        return;
    };
    x.sources.push(format!("pg_stat_database and pg_stat_activity, through {label}"));
    let (m, procs, reps) = parse_pg(&out);
    let f = |k: &str| m.get(k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    for k in ["xact_commit", "xact_rollback", "blks_read", "blks_hit", "tup_returned", "tup_inserted", "tup_updated", "tup_deleted", "deadlocks", "temp_bytes"] {
        x.counter(k, f(k));
    }
    let tx = f("xact_commit") + f("xact_rollback");
    x.counter("xacts", tx);
    let r = s.rate("xacts", tx, x.at);
    x.signal("tps", "Transactions", r.unwrap_or(0.0), super::per_s(r));
    let (b, max) = (f("backends"), f("max_connections"));
    x.gauge("backends", b);
    let active = procs.iter().filter(|p| p.state == "active").count();
    x.signal("connections_db", "Sessions", b, format!("{b:.0} of {max:.0}, {active} active"));
    if max > 0.0 {
        let pct = b * 100.0 / max;
        x.checks.push(Check::new("connections_db", pct, format!("{b:.0} sessions: {pct:.0}% of max_connections ({max:.0})"), "warn at 80% (clears at 70), critical at 90% (clears at 80): Netdata and Datadog; Percona PMM and Elastic use 80%", "At max_connections new sessions are refused (superuser_reserved_connections excepted). A connection pooler (PgBouncer) or fewer idle sessions help.").warn(80.0, 70.0).crit(90.0, 80.0));
    }
    if let (Some(dh), Some(dr)) = (s.delta("blks_hit", f("blks_hit")), s.delta("blks_read", f("blks_read"))) {
        let tot = dh + dr;
        if tot > 0.0 {
            let hit = dh * 100.0 / tot;
            x.signal("cache_hit", "Cache hits", hit, format!("{hit:.1}%"));
            if tot >= 1000.0 {
                x.checks.push(Check::new("cache_hit", hit, format!("{hit:.1}% of block reads from the buffer cache since the last read"), "warn under 90% (clears at 92): Zabbix; Elastic uses 99%, Netdata 60%", "Reads going to disk: shared_buffers may be too small for the working set, or a query scans more than it should.").warn(90.0, 92.0).lower());
            }
        }
    }
    if let Some(d) = s.delta("deadlocks", f("deadlocks")) {
        x.checks.push(Check::new("deadlocks", d, format!("{d:.0} deadlocks since the last read"), "any: Zabbix and Elastic (Netdata: over 10 a minute)", "Two transactions waited on each other; PostgreSQL cancelled one. The server log names the statements.").warn(1.0, 1.0));
    }
    let longest = procs.iter().filter(|p| p.state == "active").map(|p| p.query_age).max().unwrap_or(0) as f64;
    x.checks.push(Check::new("long_query", longest, format!("the longest active query has run {longest:.0} s"), "warn over 5 minutes (clears under 4): Elastic", "A long query holds locks and a connection. x cancels it, X ends its session.").warn(300.0, 240.0));
    let idle_tx = procs.iter().filter(|p| p.state.starts_with("idle in transaction")).map(|p| p.xact_age).max().unwrap_or(0) as f64;
    x.checks.push(Check::new("idle_tx", idle_tx, format!("a session has been idle in a transaction for {idle_tx:.0} s"), "no common default (idle_in_transaction_session_timeout is off unless set): ctrlpanel warns at 10 minutes", "An open transaction holds its locks and keeps vacuum from cleaning up. X ends the session; its transaction rolls back.").warn(600.0, 540.0));
    let xid = f("xid_age");
    let pct = xid * 100.0 / 2_147_483_648.0;
    x.checks.push(Check::new("wraparound", pct, format!("the oldest database is {xid:.0} transactions old: {pct:.1}% of the 2^31 limit"), "warn at 90% (clears at 85): Netdata; PostgreSQL itself warns 100 million before the limit, about 95%", "Near the limit PostgreSQL stops taking writes to avoid transaction ID wraparound. VACUUM (FREEZE) the oldest databases; autovacuum may be falling behind.").warn(90.0, 85.0).crit(95.0, 92.0));
    if f("in_recovery") == 1.0 {
        let age = f("replay_age");
        if age >= 0.0 {
            x.checks.push(Check::new("replay", age, format!("standby: the last replayed transaction is {age:.0} s old"), "warn at 10 minutes (clears at 5): Zabbix", "Behind its primary, or the primary has had no writes (an idle primary looks the same).").warn(600.0, 300.0));
        }
    }
    let rrows: Vec<super::Row> = reps.iter().map(|r| row(r.first().cloned().unwrap_or_default(), r.clone())).collect();
    if !rrows.is_empty() {
        x.list("replicas", "Standbys (streaming from this server)", &["APPLICATION", "CLIENT", "STATE", "REPLAY LAG (S)"], rrows);
    }
    let mut ps = procs;
    ps.sort_by(|a, b| (a.state != "active").cmp(&(b.state != "active")).then(b.query_age.cmp(&a.query_age)));
    let rows = ps
        .into_iter()
        .map(|p| {
            let lvl = if (p.state == "active" && p.query_age >= 300) || (p.state.starts_with("idle in transaction") && p.xact_age >= 600) { Level::Warn } else { Level::Ok };
            let mut r = row(p.pid.to_string(), vec![p.pid.to_string(), p.user, p.db, p.client, p.state, if p.query_age >= 0 { p.query_age.to_string() } else { "-".into() }, if p.xact_age >= 0 { p.xact_age.to_string() } else { "-".into() }, p.wait, p.query]);
            r.level = lvl;
            r
        })
        .collect();
    x.list("sessions", "Sessions (pg_stat_activity)", &["PID", "USER", "DB", "CLIENT", "STATE", "QUERY (S)", "XACT (S)", "WAITING", "QUERY"], rows);
}

/// pg_cancel_backend or pg_terminate_backend for a session, as the postgres user (peer).
pub fn pg_action(act: &str, key: &str) -> Result<Plan, String> {
    let pid: i32 = key.parse().map_err(|_| format!("{} isn't a session's PID", crate::util::sanitize(key)))?;
    let (f, title, note) = match act {
        "cancel" => ("pg_cancel_backend", format!("Cancel session {pid}'s query"), "the query stops with an error (SIGINT); the session stays connected"),
        "terminate" => ("pg_terminate_backend", format!("End PostgreSQL session {pid}"), "the session is disconnected (SIGTERM); its open transaction rolls back"),
        _ => return Err(format!("PostgreSQL sessions can be cancelled or terminated, not {}", crate::util::sanitize(act))),
    };
    let mut p = Plan::new(title, "app:postgresql");
    p.steps.push(Step::Verify { argv: ["runuser", "-u", "postgres", "--", "psql", "-XAtc", &format!("SELECT {f}({pid})")].iter().map(|s| s.to_string()).collect(), expect: "t".into() });
    p.notes.push(note.into());
    p.notes.push("one-way; PostgreSQL answers f when the session has already gone".into());
    Ok(p)
}

// ------------------------------------------------------------------------------- Redis

/// What redis.conf says about reaching it: unixsocket, bind, port, requirepass, a default
/// user's plain password; included files one level down.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RedisConf {
    pub socket: String,
    pub bind: String,
    pub port: u16,
    pub pass: Option<String>,
    pub file: String,
}

/// A config value, unquoted.
fn unq(v: &str) -> String {
    let v = v.trim();
    if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2) || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2) { v[1..v.len() - 1].replace("\\\"", "\"") } else { v.to_string() }
}

pub fn parse_redis_conf(text: &str, read: &dyn Fn(&str) -> String, depth: u32) -> RedisConf {
    let mut c = RedisConf { port: 6379, ..Default::default() };
    for l in text.lines() {
        let l = l.trim();
        let (k, v) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
        match k.to_ascii_lowercase().as_str() {
            "unixsocket" => c.socket = unq(v),
            "bind" => c.bind = v.split_whitespace().next().unwrap_or("").trim_start_matches('-').to_string(),
            "port" => c.port = v.trim().parse().unwrap_or(6379),
            "requirepass" => c.pass = Some(unq(v)),
            // ACL in the config: `user default on >password ...` (a #hash can't be used)
            "user" if v.split_whitespace().next() == Some("default") => {
                if let Some(p) = v.split_whitespace().find_map(|w| w.strip_prefix('>')) {
                    c.pass = Some(p.to_string());
                }
            }
            "include" if depth < 2 => {
                let inc = parse_redis_conf(&read(&unq(v)), read, depth + 1);
                if !inc.socket.is_empty() {
                    c.socket = inc.socket;
                }
                if !inc.bind.is_empty() {
                    c.bind = inc.bind;
                }
                if inc.port != 6379 {
                    c.port = inc.port;
                }
                if inc.pass.is_some() {
                    c.pass = inc.pass;
                }
            }
            _ => {}
        }
    }
    c
}

/// The config file the unit starts Redis with, else the usual places.
fn redis_conf_path(app: &App) -> String {
    for u in &app.units {
        if let Some(w) = u.argv.split_whitespace().find(|w| w.ends_with(".conf")) {
            return w.to_string();
        }
    }
    ["/etc/redis/redis.conf", "/etc/redis.conf", "/etc/valkey/valkey.conf", "/etc/redis/default.conf"].iter().find(|p| std::path::Path::new(p).exists()).map(|p| p.to_string()).unwrap_or_default()
}

/// INFO's field:value lines (section headers and blank lines skipped).
pub fn parse_info(t: &str) -> BTreeMap<String, String> {
    t.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// Whether what answers at `target` is one of the app's own processes. Any user can listen on
/// Redis's port, or at its socket's path in a directory like /tmp, while Redis is down: the
/// password must not go there. Asked once connected, so what is looked at is what answered.
fn answers_itself(app: &App, c: &super::net::Redis, target: &str) -> bool {
    if target.starts_with('/') {
        return c.peer_pid().is_some_and(|p| crate::sys::apps::app_pids(app).contains(&p));
    }
    serves(&crate::sys::apps::ports(app), target)
}

/// Whether one of an app's listening sockets ("tcp 127.0.0.1:6379") takes connections to `target`:
/// that address, or every address of its family (Redis's IPv6 sockets take no IPv4).
fn serves(ports: &[String], target: &str) -> bool {
    use std::net::SocketAddr;
    let Ok(t) = target.parse::<SocketAddr>() else { return false };
    ports.iter().filter(|p| p.starts_with("tcp")).filter_map(|p| p.split_whitespace().nth(1)?.parse::<SocketAddr>().ok()).any(|a| a.port() == t.port() && (a.ip() == t.ip() || (a.ip().is_unspecified() && a.is_ipv4() == t.is_ipv4())))
}

pub fn redis(app: &App, s: &mut Session, x: &mut Sample) {
    use super::net::{Redis, Resp};
    let path = redis_conf_path(app);
    let conf = parse_redis_conf(&crate::util::read(&path), &crate::util::read, 0);
    let target = if !conf.socket.is_empty() && std::path::Path::new(&conf.socket).exists() {
        conf.socket.clone()
    } else {
        let host = match conf.bind.as_str() {
            "" | "*" | "0.0.0.0" => "127.0.0.1",
            "::" | "::*" => "::1",
            h => h,
        };
        super::local(host, conf.port)
    };
    let (user, pass, how) = match (&s.login, &conf.pass) {
        (Some((u, p)), _) => (Some(u.clone()), Some(p.clone()), "the login given in the panel (kept in memory)".to_string()),
        (None, Some(p)) => (None, Some(p.clone()), format!("the password in {path} (sent over the socket only)")),
        _ => (None, None, "no password".into()),
    };
    let mut c = match Redis::connect(&target) {
        Ok(c) => c,
        Err(e) => {
            x.errors.push(format!("Redis at {target}: {e}"));
            return;
        }
    };
    if let Some(p) = &pass {
        // without root another user's processes can't be looked into: only a password typed in
        // the panel is sent then
        if (crate::util::is_root() || s.login.is_none()) && !answers_itself(app, &c, &target) {
            x.errors.push(format!("Redis at {target}: what answers there isn't one of Redis's own processes, so the password wasn't sent"));
            return;
        }
        if let Err(e) = c.auth(user.as_deref(), p) {
            x.errors.push(format!("Redis at {target}: {e}"));
            return;
        }
    }
    let info = match c.cmd(&["INFO"]) {
        Ok(Resp::Bulk(Some(t))) => parse_info(&t),
        Ok(Resp::Error(e)) if e.starts_with("NOAUTH") => {
            x.errors.push(format!("Redis at {target} needs a password ctrlpanel didn't find in {path} (an ACL file may hold only its hash): give one (p)"));
            x.offer("login", "log in with a password (kept in memory for this session)", "none");
            return;
        }
        Ok(o) => return x.errors.push(format!("Redis INFO: {o:?}")),
        Err(e) => return x.errors.push(e),
    };
    x.sources.push(format!("INFO and SLOWLOG from Redis at {target}, with {how}"));
    let f = |k: &str| info.get(k).and_then(|v| v.parse::<f64>().ok());
    for k in ["total_commands_processed", "keyspace_hits", "keyspace_misses", "evicted_keys", "expired_keys", "rejected_connections", "total_connections_received"] {
        if let Some(v) = f(k) {
            x.counter(k, v);
        }
    }
    let ops = s.rate("total_commands_processed", f("total_commands_processed").unwrap_or(0.0), x.at);
    x.signal("ops", "Commands", ops.unwrap_or(0.0), super::per_s(ops));
    let (cl, maxcl) = (f("connected_clients").unwrap_or(0.0), f("maxclients").unwrap_or(0.0));
    x.gauge("connected_clients", cl);
    x.signal("clients", "Clients", cl, if maxcl > 0.0 { format!("{cl:.0} of {maxcl:.0}, {:.0} blocked", f("blocked_clients").unwrap_or(0.0)) } else { format!("{cl:.0}") });
    if maxcl > 0.0 {
        let pct = cl * 100.0 / maxcl;
        x.checks.push(Check::new("clients", pct, format!("{cl:.0} clients: {pct:.0}% of maxclients ({maxcl:.0})"), "warn at 80% (clears at 70): Zabbix", "At maxclients new connections are refused.").warn(80.0, 70.0));
    }
    let (used, maxm) = (f("used_memory").unwrap_or(0.0), f("maxmemory").unwrap_or(0.0));
    x.gauge("used_memory", used);
    x.signal("redis_mem", "Data", used, if maxm > 0.0 { format!("{} of {}", crate::util::fmt_bytes(used as u64), crate::util::fmt_bytes(maxm as u64)) } else { format!("{} (no maxmemory)", crate::util::fmt_bytes(used as u64)) });
    if maxm > 0.0 {
        let pct = used * 100.0 / maxm;
        x.checks.push(Check::new("redis_mem", pct, format!("{pct:.0}% of maxmemory used"), "warn at 70% (clears at 65), critical at 90% (clears at 85): Datadog; Zabbix and Elastic use 90%", &format!("At maxmemory Redis applies its maxmemory-policy ({}): it evicts keys or refuses writes.", info.get("maxmemory_policy").map_or("?", String::as_str))).warn(70.0, 65.0).crit(90.0, 85.0));
    }
    if let (Some(dh), Some(dm)) = (s.delta("keyspace_hits", f("keyspace_hits").unwrap_or(0.0)), s.delta("keyspace_misses", f("keyspace_misses").unwrap_or(0.0)))
        && dh + dm > 0.0
    {
        x.signal("hit", "Key hits", dh * 100.0 / (dh + dm), format!("{:.0}% of lookups", dh * 100.0 / (dh + dm)));
    }
    if let Some(d) = s.delta("rejected_connections", f("rejected_connections").unwrap_or(0.0)) {
        x.checks.push(Check::new("rejected", d, format!("{d:.0} connections rejected since the last read"), "any: Zabbix, Netdata and Elastic", "Over maxclients: clients get errors. Raise maxclients, or find the client that leaks connections.").warn(1.0, 1.0));
    }
    let bg = info.get("rdb_last_bgsave_status").cloned().unwrap_or_default();
    if !bg.is_empty() {
        x.checks.push(Check::new("rdb", if bg == "ok" { 0.0 } else { 1.0 }, format!("the last RDB save: {bg}"), "a failure is critical: Netdata (Zabbix: warning)", "Snapshots aren't being written: a restart would lose data since the last good one. Often the disk is full or Redis can't fork (vm.overcommit_memory).").crit(1.0, 1.0));
    }
    x.signal("role", "Role", 0.0, format!("{} ({} replicas)", info.get("role").map_or("?", String::as_str), info.get("connected_slaves").map_or("0", String::as_str)));
    let ks: Vec<super::Row> = info
        .iter()
        .filter(|(k, _)| k.starts_with("db") && k[2..].chars().all(|c| c.is_ascii_digit()))
        .map(|(k, v)| {
            let kv: BTreeMap<&str, &str> = v.split(',').filter_map(|p| p.split_once('=')).collect();
            row(k.clone(), vec![k.clone(), kv.get("keys").unwrap_or(&"0").to_string(), kv.get("expires").unwrap_or(&"0").to_string()])
        })
        .collect();
    x.list("keyspace", "Keyspace", &["DB", "KEYS", "WITH EXPIRY"], ks);
    if let Ok(Resp::Array(entries)) = c.cmd(&["SLOWLOG", "GET", "20"]) {
        let rows = entries
            .iter()
            .filter_map(|e| {
                let Resp::Array(f) = e else { return None };
                let int = |i: usize| match f.get(i) {
                    Some(Resp::Int(n)) => *n,
                    _ => 0,
                };
                let args = match f.get(3) {
                    Some(Resp::Array(a)) => a.iter().filter_map(|x| x.text()).take(6).collect::<Vec<_>>().join(" "),
                    _ => String::new(),
                };
                Some(row(int(0).to_string(), vec![int(0).to_string(), super::clock(int(1) as f64), format!("{:.1}", int(2) as f64 / 1000.0), crate::util::sanitize(&crate::util::ellipsize(&args, 120)), f.get(4).and_then(|x| x.text()).unwrap_or("").to_string()]))
            })
            .collect();
        x.list("slowlog", "Slow log (the slowest commands)", &["ID", "TIME", "MS", "COMMAND", "CLIENT"], rows);
    }
}

// ------------------------------------------------------------------------------- Memcached

/// Memcached's address from its options (Debian's memcached.conf, RHEL's sysconfig file).
fn memcached_addr() -> String {
    let mut host = "127.0.0.1".to_string();
    let mut port = 11211u16;
    let text = crate::util::read("/etc/memcached.conf") + "\n" + &crate::util::read("/etc/sysconfig/memcached");
    let words: Vec<String> = text.lines().filter(|l| !l.trim_start().starts_with('#')).flat_map(|l| l.replace(['"', '='], " ").split_whitespace().map(str::to_string).collect::<Vec<_>>()).collect();
    for (i, w) in words.iter().enumerate() {
        match w.as_str() {
            "-l" => {
                if let Some(h) = words.get(i + 1) {
                    host = h.split(',').next().unwrap_or("127.0.0.1").to_string();
                }
            }
            "-p" | "PORT" => {
                if let Some(p) = words.get(i + 1).and_then(|p| p.parse().ok()) {
                    port = p;
                }
            }
            _ => {}
        }
    }
    super::local(&host, port)
}

/// "STAT name value" lines.
pub fn parse_stats(t: &str) -> BTreeMap<String, f64> {
    t.lines().filter_map(|l| l.trim_end_matches('\r').strip_prefix("STAT ")).filter_map(|l| l.split_once(' ')).filter_map(|(k, v)| Some((k.to_string(), v.trim().parse().ok()?))).collect()
}

pub fn memcached(s: &mut Session, x: &mut Sample) {
    let addr = memcached_addr();
    let st = match super::net::tcp_until(&addr, "stats\r\n", "END\r\n") {
        Ok(t) => parse_stats(&t),
        Err(e) => return x.errors.push(e),
    };
    let g = |k: &str| st.get(k).copied().unwrap_or(0.0);
    for k in ["cmd_get", "cmd_set", "get_hits", "get_misses", "evictions", "total_connections", "rejected_connections"] {
        x.counter(k, g(k));
    }
    let r = s.rate("cmd_get", g("cmd_get"), x.at);
    x.signal("gets", "Gets", r.unwrap_or(0.0), super::per_s(r));
    if let (Some(h), Some(m)) = (s.delta("get_hits", g("get_hits")), s.delta("get_misses", g("get_misses")))
        && h + m > 0.0
    {
        x.signal("hit", "Hits", h * 100.0 / (h + m), format!("{:.0}% of gets", h * 100.0 / (h + m)));
    }
    let (c, maxc) = (g("curr_connections"), g("max_connections"));
    x.signal("clients", "Connections", c, format!("{c:.0} of {maxc:.0}"));
    if maxc > 0.0 {
        let pct = c * 100.0 / maxc;
        x.checks.push(Check::new("clients", pct, format!("{c:.0} connections: {pct:.0}% of the limit ({maxc:.0}, -c)"), "warn at 80% (clears at 70): as Zabbix does for Redis clients; no Memcached default", "At the limit Memcached refuses new connections.").warn(80.0, 70.0));
    }
    x.signal("cache_mem", "Cache", g("bytes"), format!("{} of {}, {:.0} items", crate::util::fmt_bytes(g("bytes") as u64), crate::util::fmt_bytes(g("limit_maxbytes") as u64), g("curr_items")));
    if let Some(e) = s.delta("evictions", g("evictions")) {
        x.signal("evictions", "Evictions", e, format!("{e:.0} since the last read"));
    }
    x.sources.push(format!("stats from Memcached at {addr}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fx(n: &str) -> String {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/appstats").join(n)).unwrap()
    }

    #[test]
    fn mysql_output() {
        let (m, p) = parse_mysql(&(fx("mariadb-global-status.tsv") + &fx("mariadb-vars.tsv") + "PL\t42\tapp\tlocalhost\tlabdb\tQuery\t12\tSending data\tSELECT SLEEP(600)\\nFROM x\n"));
        assert_eq!(m.get("max_connections").map(String::as_str), Some("151"));
        assert!(m.contains_key("Questions") && m.contains_key("Threads_connected"));
        assert_eq!(p, vec![MyProc { id: 42, user: "app".into(), host: "localhost".into(), db: "labdb".into(), command: "Query".into(), time: 12, state: "Sending data".into(), info: "SELECT SLEEP(600) FROM x".into() }]);
        let r = parse_replica("Connection_name\tSlave_IO_Running\tSlave_SQL_Running\tSeconds_Behind_Master\tMaster_Host\n\tYes\tNo\tNULL\tdb1\n");
        assert_eq!(r[0]["Slave_SQL_Running"], "No");
        assert!(mysql_action("kill", "12; DROP", &Session::default()).is_err());
        assert_eq!(mysql_action("kill-query", "42", &Session::default()).unwrap().steps, [Step::Run { argv: vec![mysql_bin().into(), "-e".into(), "KILL QUERY 42".into()], undo: None }]);
    }

    #[test]
    fn pg_output() {
        let out = format!("backends{US}3\nmax_connections{US}100\nxid_age{US}1000\nA{US}77{US}app{US}labdb{US}active{US}400{US}400{US}Lock{US}local{US}SELECT pg_sleep(600)\nR{US}walrcv{US}10.0.0.2{US}streaming{US}0\n");
        let (m, a, r) = parse_pg(&out);
        assert_eq!((m["backends"].as_str(), a[0].pid, a[0].query_age, a[0].wait.as_str(), r[0][2].as_str()), ("3", 77, 400, "Lock", "streaming"));
        let p = pg_action("cancel", "77").unwrap();
        assert!(matches!(&p.steps[0], Step::Verify { argv, expect } if argv.last().unwrap() == "SELECT pg_cancel_backend(77)" && expect == "t"));
        assert!(pg_action("terminate", "-1 or 1=1").is_err());
    }

    /// A password for PostgreSQL goes to its own processes only, over the address they listen on;
    /// without one psql isn't started.
    #[test]
    fn postgres_password_only_to_postgres() {
        let ports = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(pg_address(&ports(&["tcp 127.0.0.1:5432", "tcp6 [::1]:5432"]), "5432"), Some("127.0.0.1"));
        assert_eq!(pg_address(&ports(&["tcp6 [::]:5432"]), "5432"), Some("::1"), "its IPv6 socket takes no IPv4: 127.0.0.1 could be somebody else's");
        assert_eq!(pg_address(&ports(&["tcp 0.0.0.0:5433"]), "5432"), None);
        assert_eq!(pg_address(&[], "5432"), None);
        let s = Session { login: Some(("mon".into(), "s3cret".into())), ..Default::default() };
        for login in ["pgpass", "panel"] {
            let o = psql(login, None, &s, &["SELECT 1"]);
            assert!(o.code != 0 && o.err.contains("the password wasn't sent"), "{login}: {o:?}");
        }
    }

    /// The password in redis.conf goes to Redis's own processes only: a listener that isn't one
    /// (another user's, on the port while Redis is down) gets the connection and nothing on it.
    #[test]
    fn redis_password_only_to_redis() {
        use std::io::Read;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = l.accept().unwrap().0.read_to_end(&mut b);
            b
        });
        let conf = std::env::temp_dir().join(format!("cp-redis-{}.conf", std::process::id()));
        std::fs::write(&conf, format!("bind 127.0.0.1\nport {port}\nrequirepass s3cret\n")).unwrap();
        let unit = crate::sys::apps::Unit { argv: format!("/usr/bin/redis-server {}", conf.display()), ..Default::default() };
        let app = App { id: "redis".into(), title: "Redis".into(), package: String::new(), version: String::new(), units: vec![unit], profile: None, confs: vec![], dirs: vec![] };
        let mut x = Sample::default();
        redis(&app, &mut Session::default(), &mut x);
        let _ = std::fs::remove_file(&conf);
        assert!(x.errors.iter().any(|e| e.contains("the password wasn't sent")), "{:?}", x.errors);
        assert_eq!(got.join().unwrap(), b"", "nothing sent");
        let ports: Vec<String> = ["tcp 127.0.0.1:6379", "tcp6 [::]:6380", "udp 0.0.0.0:7000", "0.0.0.0:7001 (Stream) (systemd, x.socket)", "tcp 0.0.0.0:7002"].iter().map(|s| s.to_string()).collect();
        for (t, want) in [("127.0.0.1:6379", true), ("[::1]:6380", true), ("127.0.0.1:7002", true), ("127.0.0.1:6380", false), ("127.0.0.2:6379", false), ("127.0.0.1:7000", false), ("127.0.0.1:7001", false), ("[::1]:7002", false), ("redis:6379", false)] {
            assert_eq!(serves(&ports, t), want, "{t}");
        }
    }

    #[test]
    fn redis_conf_and_info() {
        let c = parse_redis_conf("bind 127.0.0.1 -::1\nport 6380\n# requirepass old\nrequirepass \"s3cret pass\"\ninclude /etc/redis/extra.conf\n", &|p| if p == "/etc/redis/extra.conf" { "unixsocket /run/redis/redis.sock\n".into() } else { String::new() }, 0);
        assert_eq!((c.bind.as_str(), c.port, c.pass.as_deref(), c.socket.as_str()), ("127.0.0.1", 6380, Some("s3cret pass"), "/run/redis/redis.sock"));
        let acl = parse_redis_conf("user default on >pw1 ~* +@all\n", &|_| String::new(), 0);
        assert_eq!(acl.pass.as_deref(), Some("pw1"));
        let i = parse_info(&fx("redis-info.txt"));
        assert_eq!((i["role"].as_str(), i["rdb_last_bgsave_status"].as_str(), i["db0"].as_str()), ("master", "ok", "keys=1,expires=0,avg_ttl=0"));
        let m = parse_stats(&fx("memcached-stats.txt"));
        assert_eq!((m["max_connections"], m["limit_maxbytes"]), (1024.0, 67108864.0));
    }
}
