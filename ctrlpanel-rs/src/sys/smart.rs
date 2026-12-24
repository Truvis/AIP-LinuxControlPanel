// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! SMART: what each drive says about its own health, read from smartctl's JSON output
//! (smartmontools 7.0 and later), for Storage › Disk health, `ctrlpanel smart`, the Dashboard,
//! Troubleshoot and the report.
//!
//! One `smartctl -j -x -n standby DEV` per drive, as root, outside containers. `-x` asks for
//! everything the drive keeps (attributes, the SCT and device-statistics temperature limits,
//! the error and self-test logs); `-n standby` leaves a drive that is spun down alone: smartctl
//! exits with status 2 and says the device is in standby, rather than waking it (smartctl(8)).
//!
//! | What | Where in the JSON | Reference |
//! |---|---|---|
//! | the drive's own verdict | smart_status.passed | smartctl(8) -H: a failing status means the device has failed or predicts its own failure within 24 hours |
//! | temperature and its limits | temperature.current; op_limit_max (the recommended maximum, or NVMe WCTEMP), limit_max (SCT's limit), critical_limit_max (NVMe CCTEMP), drive_trip (SCSI) | smartmontools ataprint.cpp, nvmeprint.cpp, scsiprint.cpp |
//! | ATA attributes | ata_smart_attributes.table[]: id, name, value, worst, thresh, when_failed, flags.prefailure, raw.value | same |
//! | NVMe health log | nvme_smart_health_information_log: critical_warning, available_spare, percentage_used, media_errors... | NVMe Base Specification, SMART / Health Information log page (02h) |
//! | SCSI | scsi_grown_defect_list; scsi_error_counter_log.{read,write,verify}.total_uncorrected_errors | scsiprint.cpp |
//! | self-tests | ata_smart_self_test_log.{extended,standard}.table[]; nvme_self_test_log.table[]; scsi_self_test_0 to _19 (7.4 and later); a test running: ata_smart_data.self_test.status (value 0xF_), nvme_self_test_log.current_self_test_operation | smartctl(8) -l selftest |
//! | wear | NVMe percentage_used; ATA device statistics "Percentage Used Endurance Indicator" (ACS-3) | NVMe spec; ATA/ATAPI Command Set |
//!
//! How a drive is judged, worst first. The attributes are the ones Backblaze found tied to
//! failure across its fleet (5, 187, 197, 198; "What SMART Stats Tell Us About Hard Drives"),
//! read as counts; 188 is left out because some makers pack three counters into its raw value.
//!
//! | Sign | Level |
//! |---|---|
//! | smart_status.passed false; an attribute at or under its threshold now (when_failed "now"); NVMe critical warning bits 0, 2, 3, 4 (spare below threshold, reliability degraded, read-only, volatile backup failed) | failing |
//! | reallocated (5), pending (197), offline-uncorrectable (198) or reported-uncorrectable (187) sectors; NVMe media errors; SCSI grown defects or uncorrected errors; the last self-test failed; NVMe critical warning bit 1 (temperature); 100% or more of the rated endurance used; a pre-fail attribute that failed in the past | warn |
//! | interface CRC errors (199: the cable or connector); errors in the drive's error log; SMART turned off; 80% of the rated endurance used | note |

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::engine::{Plan, Step};
use crate::fsys::Root;
use crate::util::Output;

/// How a drive is doing, best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Nothing found.
    Ok,
    /// Worth knowing, not a sign of failure.
    Note,
    /// A sign of wear or damage: back up, watch whether it grows.
    Warn,
    /// The drive says it is failing, or an error it can't recover from.
    Failing,
}

impl Level {
    /// The word for it.
    pub fn label(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Note => "note",
            Level::Warn => "warn",
            Level::Failing => "FAILING",
        }
    }
}

/// One thing found about a drive.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Issue {
    pub level: Level,
    /// What: "8 reallocated sectors".
    pub what: String,
    /// What it means and what to do.
    pub why: String,
}

/// One ATA SMART attribute.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Attr {
    pub id: u64,
    pub name: String,
    /// The normalized value, its worst, and the threshold it fails at (the drive's scale).
    pub value: Option<u64>,
    pub worst: Option<u64>,
    pub thresh: Option<u64>,
    /// The raw value as a number, and as smartctl shows it.
    pub raw: Option<i64>,
    pub raw_text: String,
    /// "" (never), "past" (at or under the threshold once) or "now".
    pub when_failed: String,
    /// A pre-fail attribute (under the threshold: failure expected) rather than old-age.
    pub prefail: bool,
}

/// One self-test from the drive's log, newest first.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct SelfTest {
    /// "Short offline", "Extended offline", "Short"...
    pub kind: String,
    /// "Completed without error", "Completed: read failure"...
    pub status: String,
    pub passed: Option<bool>,
    /// The drive's power-on hours when it ran.
    pub hours: Option<u64>,
}

/// One drive as smartctl read it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Drive {
    /// What smartctl opens: /dev/sda, or the NVMe controller /dev/nvme0.
    pub dev: String,
    /// Its name: sda, nvme0.
    pub name: String,
    /// The block device: sda, nvme0n1.
    pub block: String,
    /// ATA, NVMe or SCSI, as smartctl reports it.
    pub protocol: String,
    pub model: String,
    pub serial: String,
    pub firmware: String,
    /// Bytes.
    pub size: u64,
    /// Revolutions per minute; 0 is a solid-state drive.
    pub rotation: Option<u64>,
    /// SMART is supported, and turned on.
    pub available: Option<bool>,
    pub enabled: Option<bool>,
    /// The drive's own verdict.
    pub passed: Option<bool>,
    pub celsius: Option<f64>,
    /// The temperature limits it reports, by smartctl's key: op_limit_max, limit_max,
    /// critical_limit_max, drive_trip.
    pub temp_limits: Vec<(String, f64)>,
    /// The highest temperature it remembers (its lifetime maximum).
    pub highest: Option<f64>,
    pub hours: Option<u64>,
    pub cycles: Option<u64>,
    pub attrs: Vec<Attr>,
    /// The NVMe health log as smartctl names its fields.
    pub nvme: BTreeMap<String, Value>,
    /// SCSI: the grown defect list, and the uncorrected read, write and verify errors.
    pub defects: Option<u64>,
    pub uncorrected: Option<u64>,
    /// Entries in the drive's error log.
    pub errors: Option<u64>,
    /// Percent of the rated endurance used.
    pub wear: Option<u64>,
    pub tests: Vec<SelfTest>,
    /// smartctl before 7.4 prints a SCSI drive's self-test log, but not in its JSON.
    pub tests_unread: bool,
    /// A self-test running now, in words.
    pub running: Option<String>,
    /// How long the drive says a short and an extended self-test take, in minutes.
    pub minutes: (Option<u64>, Option<u64>),
    /// It runs self-tests: ATA says so in its capabilities; an NVMe drive that does has a
    /// self-test log (Device Self-test is optional); None where it isn't said (SCSI).
    pub can_test: Option<bool>,
    /// Spun down: not read, so as not to wake it.
    pub asleep: bool,
    /// What smartctl said went wrong, if anything.
    pub messages: Vec<String>,
    /// smartctl's exit status (a bit mask, smartctl(8) "RETURN VALUES").
    pub exit: i32,
    /// When it was read (seconds since 1970).
    pub read_at: u64,
}

/// Walk a JSON path.
fn at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, k| v.get(k))
}

fn u(v: &Value, path: &[&str]) -> Option<u64> {
    at(v, path).and_then(Value::as_u64)
}

fn s(v: &Value, path: &[&str]) -> String {
    at(v, path).and_then(Value::as_str).unwrap_or("").trim().to_string()
}

/// A self-test log's entries (ATA's extended log where the drive keeps one, else the standard).
fn ata_tests(v: &Value) -> Vec<SelfTest> {
    let t = at(v, &["ata_smart_self_test_log", "extended", "table"]).or_else(|| at(v, &["ata_smart_self_test_log", "standard", "table"]));
    t.and_then(Value::as_array)
        .map(|a| a.iter().map(|e| SelfTest { kind: s(e, &["type", "string"]), status: s(e, &["status", "string"]), passed: at(e, &["status", "passed"]).and_then(Value::as_bool), hours: u(e, &["lifetime_hours"]) }).collect())
        .unwrap_or_default()
}

fn nvme_tests(v: &Value) -> Vec<SelfTest> {
    at(v, &["nvme_self_test_log", "table"])
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|e| SelfTest { kind: s(e, &["self_test_code", "string"]), status: s(e, &["self_test_result", "string"]), passed: u(e, &["self_test_result", "value"]).and_then(nvme_passed), hours: u(e, &["power_on_hours"]) }).collect())
        .unwrap_or_default()
}

/// An NVMe self-test's result (nvmeprint.cpp, print_self_test_log): 0 is passed, 5 to 7 failed; the
/// others were aborted (by a command, a reset, a format), which says nothing about the drive.
fn nvme_passed(result: u64) -> Option<bool> {
    match result {
        0 => Some(true),
        5..=7 => Some(false),
        _ => None,
    }
}

/// A SCSI drive's self-tests, newest first: smartctl 7.4 and later have an object for each,
/// scsi_self_test_0 on. Results 3 to 7 are failures, 1 and 2 aborted, 15 the one that runs now
/// (scsiprint.cpp, scsiPrintSelfTest).
fn scsi_tests(v: &Value) -> Vec<SelfTest> {
    (0..20)
        .map_while(|i| v.get(format!("scsi_self_test_{i}")))
        .filter(|e| u(e, &["result", "value"]) != Some(15))
        .map(|e| SelfTest {
            kind: s(e, &["code", "string"]),
            status: s(e, &["result", "string"]),
            passed: match u(e, &["result", "value"]) {
                Some(0) => Some(true),
                Some(3..=7) => Some(false),
                _ => None,
            },
            hours: u(e, &["power_on_time", "hours"]),
        })
        .collect()
}

/// The drive as smartctl's JSON describes it. `out` is smartctl's whole output.
pub fn parse(name: &str, dev: &str, block: &str, out: &Output) -> Drive {
    let mut d = Drive { dev: dev.into(), name: name.into(), block: block.into(), exit: out.code, ..Default::default() };
    let v: Value = match serde_json::from_str(&out.out) {
        Ok(v) => v,
        Err(_) => {
            let why = out.err.lines().chain(out.out.lines()).map(str::trim).find(|l| !l.is_empty()).unwrap_or("no output").to_string();
            d.messages.push(if out.code == 127 { "smartctl isn't installed (smartmontools)".into() } else if out.out.contains("smartctl") && !out.out.trim_start().starts_with('{') { format!("smartctl gave no JSON (it needs smartmontools 7.0 or later): {why}") } else { why });
            return d;
        }
    };
    d.messages = at(&v, &["smartctl", "messages"]).and_then(Value::as_array).map(|a| a.iter().map(|m| s(m, &["string"])).filter(|m| !m.is_empty()).collect()).unwrap_or_default();
    if let Some(x) = u(&v, &["smartctl", "exit_status"]) {
        d.exit = x as i32;
    }
    // -n standby: exit bit 1, "Device is in STANDBY mode, exit(2)"
    d.asleep = d.exit & 2 != 0 && d.messages.iter().any(|m| m.contains("STANDBY") || m.contains("SLEEP"));
    d.protocol = s(&v, &["device", "protocol"]);
    d.model = s(&v, &["model_name"]);
    if d.model.is_empty() {
        d.model = s(&v, &["scsi_model_name"]);
    }
    if d.model.is_empty() {
        d.model = format!("{} {}", s(&v, &["scsi_vendor"]), s(&v, &["scsi_product"])).trim().to_string();
    }
    d.serial = s(&v, &["serial_number"]);
    d.firmware = s(&v, &["firmware_version"]);
    if d.firmware.is_empty() {
        d.firmware = s(&v, &["scsi_revision"]);
    }
    d.size = u(&v, &["user_capacity", "bytes"]).or_else(|| u(&v, &["nvme_total_capacity"])).unwrap_or(0);
    d.rotation = u(&v, &["rotation_rate"]);
    d.available = at(&v, &["smart_support", "available"]).and_then(Value::as_bool);
    d.enabled = at(&v, &["smart_support", "enabled"]).and_then(Value::as_bool);
    d.passed = at(&v, &["smart_status", "passed"]).and_then(Value::as_bool);
    // 0 is smartctl's "no reading" (a SCSI disk without the temperature log page)
    d.celsius = at(&v, &["temperature", "current"]).and_then(Value::as_f64).filter(|c| *c > 0.0);
    for k in ["op_limit_max", "limit_max", "critical_limit_max", "drive_trip"] {
        if let Some(c) = at(&v, &["temperature", k]).and_then(Value::as_f64).filter(|c| *c > 0.0) {
            d.temp_limits.push((k.to_string(), c));
        }
    }
    d.highest = at(&v, &["temperature", "lifetime_max"]).and_then(Value::as_f64);
    if let Some(Value::Object(m)) = at(&v, &["nvme_smart_health_information_log"]) {
        d.nvme = m.iter().map(|(k, x)| (k.clone(), x.clone())).collect();
    }
    let nv = |k: &str| d.nvme.get(k).and_then(Value::as_u64);
    d.hours = u(&v, &["power_on_time", "hours"]).or_else(|| nv("power_on_hours"));
    d.cycles = u(&v, &["power_cycle_count"]).or_else(|| nv("power_cycles"));
    d.attrs = at(&v, &["ata_smart_attributes", "table"])
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|e| Attr {
                    id: u(e, &["id"]).unwrap_or(0),
                    name: s(e, &["name"]),
                    value: u(e, &["value"]),
                    worst: u(e, &["worst"]),
                    thresh: u(e, &["thresh"]),
                    raw: at(e, &["raw", "value"]).and_then(Value::as_i64),
                    raw_text: s(e, &["raw", "string"]),
                    when_failed: s(e, &["when_failed"]),
                    prefail: at(e, &["flags", "prefailure"]).and_then(Value::as_bool).unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default();
    d.defects = u(&v, &["scsi_grown_defect_list"]);
    let unc: Vec<u64> = ["read", "write", "verify"].iter().filter_map(|k| u(&v, &["scsi_error_counter_log", k, "total_uncorrected_errors"])).collect();
    d.uncorrected = (!unc.is_empty()).then(|| unc.iter().sum());
    d.errors = u(&v, &["ata_smart_error_log", "extended", "count"]).or_else(|| u(&v, &["ata_smart_error_log", "summary", "count"])).or_else(|| nv("num_err_log_entries"));
    // wear: NVMe's percentage used, or ATA device statistics' endurance indicator
    d.wear = nv("percentage_used").or_else(|| {
        at(&v, &["ata_device_statistics", "pages"])?.as_array()?.iter().flat_map(|p| p.get("table").and_then(Value::as_array).into_iter().flatten()).find(|e| s(e, &["name"]) == "Percentage Used Endurance Indicator").and_then(|e| u(e, &["value"]))
    });
    d.tests = match d.protocol.as_str() {
        "NVMe" => nvme_tests(&v),
        "SCSI" => scsi_tests(&v),
        _ => ata_tests(&v),
    };
    // a self-test running now: ATA status 0xF_ with the percent left; NVMe the operation and
    // how far it is
    if let Some(st) = at(&v, &["ata_smart_data", "self_test", "status"])
        && u(st, &["value"]).is_some_and(|x| x >> 4 == 0xF)
    {
        let left = u(st, &["remaining_percent"]).map(|p| format!(", {p}% left")).unwrap_or_default();
        d.running = Some(format!("self-test running{left}"));
    }
    if let Some(op) = at(&v, &["nvme_self_test_log", "current_self_test_operation"])
        && u(op, &["value"]).is_some_and(|x| x != 0)
    {
        let done = u(&v, &["nvme_self_test_log", "current_self_test_completion_percent"]).map(|p| format!(", {p}% done")).unwrap_or_default();
        d.running = Some(format!("{} running{done}", s(op, &["string"]).to_lowercase()));
    }
    let version: Vec<u64> = at(&v, &["smartctl", "version"]).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_u64).collect()).unwrap_or_default();
    d.tests_unread = d.protocol == "SCSI" && !version.is_empty() && version < vec![7, 4];
    if let Some(e) = v.get("scsi_self_test_0").filter(|e| u(e, &["result", "value"]) == Some(15)) {
        d.running = Some(format!("{} self-test running", s(e, &["code", "string"]).to_lowercase()));
    }
    d.minutes = (u(&v, &["ata_smart_data", "self_test", "polling_minutes", "short"]), u(&v, &["ata_smart_data", "self_test", "polling_minutes", "extended"]));
    d.can_test = match d.protocol.as_str() {
        "NVMe" => Some(at(&v, &["nvme_self_test_log"]).is_some()),
        "ATA" => at(&v, &["ata_smart_data", "capabilities", "self_tests_supported"]).and_then(Value::as_bool),
        _ => None,
    };
    d
}

impl Drive {
    /// An ATA drive that says SMART is on but answered none of the reads (no verdict, no
    /// attributes): smartctl's exit bit 2, a SMART command failed. Seen on drives whose SMART
    /// was turned off while their identify data still says on, and behind some USB bridges.
    pub fn reads_failed(&self) -> bool {
        self.protocol == "ATA" && !self.asleep && self.available == Some(true) && self.passed.is_none() && self.attrs.is_empty() && self.exit & 4 != 0
    }

    /// An ATA attribute by its id.
    pub fn attr(&self, id: u64) -> Option<&Attr> {
        self.attrs.iter().find(|a| a.id == id)
    }

    /// An attribute's raw count (negative or missing as none).
    pub fn count(&self, id: u64) -> Option<u64> {
        self.attr(id).and_then(|a| a.raw).and_then(|r| u64::try_from(r).ok())
    }

    /// A field of the NVMe health log as a number.
    pub fn nvme_u64(&self, k: &str) -> Option<u64> {
        self.nvme.get(k).and_then(Value::as_u64)
    }

    /// Sectors the drive gave up on or moved: ATA reallocated, pending and offline
    /// uncorrectable; NVMe media errors; SCSI grown defects.
    pub fn bad_sectors(&self) -> Option<u64> {
        match self.protocol.as_str() {
            "NVMe" => self.nvme_u64("media_errors"),
            "SCSI" => self.defects,
            _ => {
                let v: Vec<u64> = [5, 197, 198].iter().filter_map(|i| self.count(*i)).collect();
                (!v.is_empty()).then(|| v.iter().sum())
            }
        }
    }

    /// The last self-test, in a few words.
    pub fn last_test(&self) -> String {
        if let Some(r) = &self.running {
            return r.clone();
        }
        match self.tests.first() {
            None if self.tests_unread => "not read (needs smartctl 7.4)".into(),
            None => "none logged".into(),
            Some(t) => {
                let when = match (t.hours, self.hours) {
                    (Some(h), Some(now)) if now >= h => format!(", {} ago", ago(now - h)),
                    _ => String::new(),
                };
                format!("{}: {}{when}", t.kind.to_lowercase().replace(" offline", ""), t.status.to_lowercase())
            }
        }
    }

    /// Everything found, worst first.
    pub fn issues(&self) -> Vec<Issue> {
        let mut v = Vec::new();
        let mut add = |level: Level, what: String, why: &str| v.push(Issue { level, what, why: why.to_string() });
        if self.asleep {
            add(Level::Ok, "spun down: not read, so as not to wake it".into(), "smartctl -n standby leaves a sleeping drive alone; w reads it anyway (it spins up).");
        }
        if self.passed == Some(false) {
            add(Level::Failing, "the drive's own health check says FAILING".into(), "The drive has failed or predicts its own failure within 24 hours (smartctl(8), -H). Copy what matters off it now and replace it.");
        }
        for a in &self.attrs {
            match a.when_failed.as_str() {
                "now" => add(Level::Failing, format!("attribute {} {} is at or under its threshold now ({} ≤ {})", a.id, a.name, a.value.unwrap_or(0), a.thresh.unwrap_or(0)), if a.prefail { "A pre-fail attribute under its threshold: the maker's own sign that the drive is about to fail. Back up and replace it." } else { "An old-age attribute under its threshold: the drive is worn out by the maker's measure. Plan its replacement." }),
                "past" if a.prefail => add(Level::Warn, format!("attribute {} {} went under its threshold in the past", a.id, a.name), "It recovered, but the drive once crossed a line its maker says means failure is near. Watch it and keep backups current."),
                _ => {}
            }
        }
        let n = |x: u64, one: &str, many: &str| if x == 1 { format!("1 {one}") } else { format!("{x} {many}") };
        if let Some(x) = self.count(5).filter(|x| *x > 0) {
            add(Level::Warn, n(x, "reallocated sector", "reallocated sectors"), "Sectors that failed and were swapped for spares (attribute 5). A few can stay stable for years; a count that grows means the surface is going: back up and watch it.");
        }
        if let Some(x) = self.count(197).filter(|x| *x > 0) {
            add(Level::Warn, n(x, "sector waiting to be remapped", "sectors waiting to be remapped"), "Sectors the drive couldn't read (attribute 197): what was in them may be lost. A write to them either fixes them or moves them to spares; a long self-test (L) finds out how far it goes.");
        }
        if let Some(x) = self.count(198).filter(|x| *x > 0) {
            add(Level::Warn, n(x, "offline-uncorrectable sector", "offline-uncorrectable sectors"), "Sectors its own scan couldn't read or fix (attribute 198): data in them is lost.");
        }
        if let Some(x) = self.count(187).filter(|x| *x > 0) {
            add(Level::Warn, n(x, "uncorrectable error reported", "uncorrectable errors reported"), "Reads the drive couldn't correct with its error correction (attribute 187).");
        }
        if let Some(x) = self.count(199).filter(|x| *x > 0) {
            add(Level::Note, n(x, "interface CRC error", "interface CRC errors"), "Transfers corrupted between the drive and the controller (attribute 199): the cable or connector, not the disk surface. The count never goes down; if it keeps growing, reseat or replace the SATA cable.");
        }
        if let Some(cw) = self.nvme_u64("critical_warning").filter(|x| *x > 0) {
            let bits = [(0, Level::Failing, "available spare below its threshold"), (1, Level::Warn, "temperature outside its thresholds"), (2, Level::Failing, "reliability degraded by media errors"), (3, Level::Failing, "the media is read-only"), (4, Level::Failing, "the volatile memory backup failed")];
            for (b, l, what) in bits {
                if cw >> b & 1 == 1 {
                    add(l, format!("NVMe critical warning: {what}"), "The drive raised it in its health log (NVMe SMART / Health Information, Critical Warning). Back up and plan its replacement.");
                }
            }
        }
        if let Some(x) = self.nvme_u64("media_errors").filter(|x| *x > 0) {
            add(Level::Warn, n(x, "media error", "media errors"), "Reads or writes the drive couldn't recover (unrecovered data integrity errors in its health log).");
        }
        if let Some(x) = self.defects.filter(|x| *x > 0) {
            add(Level::Warn, n(x, "grown defect", "grown defects"), "Blocks the drive found bad and remapped since it was made (SCSI grown defect list). A count that grows means the surface is going.");
        }
        if let Some(x) = self.uncorrected.filter(|x| *x > 0) {
            add(Level::Warn, n(x, "uncorrected error", "uncorrected errors"), "Reads, writes or verifies the drive couldn't correct (SCSI error counter log).");
        }
        if let Some(t) = self.tests.first().filter(|t| t.passed == Some(false)) {
            add(Level::Warn, format!("the last self-test failed: {}", t.status.to_lowercase()), "The drive found a problem testing itself. Back up, then run a long self-test (L) to see how far it goes.");
        }
        if let Some(w) = self.wear {
            if w >= 100 {
                add(Level::Warn, format!("{w}% of its rated endurance used"), "Past the writes its maker rates it for: it may keep working, but plan its replacement (NVMe Percentage Used; ATA endurance indicator).");
            } else if w >= 80 {
                add(Level::Note, format!("{w}% of its rated endurance used"), "Getting close to the writes its maker rates it for.");
            }
        }
        if let Some(x) = self.errors.filter(|x| *x > 0) {
            add(Level::Note, n(x, "error in the drive's error log", "errors in the drive's error log"), "Commands the drive reported failing. Old entries from a past cable or power problem stay logged; Enter shows when each happened (power-on hours).");
        }
        if self.available == Some(true) && self.enabled == Some(false) {
            add(Level::Note, "SMART is turned off on the drive".into(), "It keeps no health data while off: e turns it on.");
        }
        if self.reads_failed() {
            add(Level::Note, "the drive didn't answer SMART reads".into(), "It says SMART is on, but every read failed (smartctl's exit bit 2): SMART may have been turned off underneath it (e turns it on again), or a USB bridge doesn't pass SMART through.");
        }
        v.sort_by_key(|i| std::cmp::Reverse(i.level));
        v
    }

    /// The worst level found.
    pub fn level(&self) -> Level {
        self.issues().iter().map(|i| i.level).max().unwrap_or(Level::Ok)
    }

    /// The health in a few words, for a table: "passed", "FAILING", "8 reallocated sectors".
    pub fn health(&self) -> String {
        if self.asleep {
            return "asleep (not read)".into();
        }
        if self.available == Some(false) || (self.protocol.is_empty() && !self.messages.is_empty()) {
            return "no SMART".into();
        }
        if self.available == Some(true) && self.enabled == Some(false) && self.passed.is_none() {
            return "SMART off (e turns it on)".into();
        }
        if self.reads_failed() {
            return "SMART reads failed (e: on again)".into();
        }
        match self.issues().into_iter().find(|i| i.level >= Level::Warn) {
            Some(i) if i.level == Level::Failing => format!("FAILING: {}", i.what),
            Some(i) => i.what,
            None if self.passed == Some(true) => "passed".into(),
            None => "n/a".into(),
        }
    }
}

/// How a line of a drive's details reads: a heading, plain, quieter, or an issue's level.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tone {
    Head,
    Text,
    Dim,
    Issue(Level),
}

/// Everything about one drive as lines, for `ctrlpanel smart DRIVE` and the panel's details:
/// what it is, its verdict and what was found, then every attribute, the NVMe health log, the
/// self-test log and what smartctl said.
pub fn detail(d: &Drive) -> Vec<(Tone, String)> {
    let mut v: Vec<(Tone, String)> = Vec::new();
    let mut kind = vec![if d.protocol.is_empty() { "unknown".to_string() } else { d.protocol.clone() }];
    if d.size > 0 {
        kind.push(crate::util::fmt_bytes(d.size));
    }
    match d.rotation {
        Some(0) => kind.push("solid state".into()),
        Some(r) => kind.push(format!("{r} rpm")),
        None => {}
    }
    v.push((Tone::Head, format!("{}  {}  ({})", d.dev, if d.model.is_empty() { "?" } else { &d.model }, kind.join(", "))));
    let ids: Vec<String> = [("serial", &d.serial), ("firmware", &d.firmware)].iter().filter(|(_, x)| !x.is_empty()).map(|(k, x)| format!("{k} {x}")).collect();
    if !ids.is_empty() {
        v.push((Tone::Dim, ids.join(" · ")));
    }
    v.push((
        Tone::Text,
        format!(
            "health: {}",
            match (d.asleep, d.passed) {
                (true, _) => "not read: the drive is spun down".to_string(),
                (_, Some(true)) => "passed (the drive's own check)".into(),
                (_, Some(false)) => "FAILING (the drive's own check)".into(),
                _ if d.available == Some(false) => "the drive has no SMART".into(),
                _ => "not reported".into(),
            }
        ),
    ));
    if let Some(c) = d.celsius {
        let mut t = format!("temperature: {c:.0} °C");
        let lim: Vec<String> = d.temp_limits.iter().map(|(k, x)| format!("{} {x:.0}", k.replace('_', " "))).collect();
        if !lim.is_empty() {
            t.push_str(&format!(" ({})", lim.join(", ")));
        }
        if let Some(h) = d.highest {
            t.push_str(&format!(", highest {h:.0}"));
        }
        v.push((Tone::Text, t));
    }
    let mut life = Vec::new();
    if let Some(h) = d.hours {
        life.push(format!("powered on {}", hours_text(h)));
    }
    if let Some(c) = d.cycles {
        life.push(format!("{c} power cycles"));
    }
    if let Some(w) = d.wear {
        life.push(format!("{w}% of its rated endurance used"));
    }
    if !life.is_empty() {
        v.push((Tone::Text, life.join(", ")));
    }
    v.push((Tone::Text, format!("last self-test: {}", d.last_test())));
    if let (Some(s), Some(l)) = d.minutes {
        v.push((Tone::Dim, format!("a short self-test takes about {s} min, a long one about {l} min (the drive's estimate)")));
    }
    let issues = d.issues();
    if !issues.is_empty() {
        v.push((Tone::Head, String::new()));
        v.push((Tone::Head, "Found".into()));
        for i in &issues {
            v.push((Tone::Issue(i.level), format!("{:<8}{}", i.level.label(), i.what)));
            v.push((Tone::Dim, format!("        {}", i.why)));
        }
    }
    if !d.attrs.is_empty() {
        v.push((Tone::Head, String::new()));
        v.push((Tone::Head, "Attributes (value, worst and threshold on the drive's own scale; under the threshold is failing)".into()));
        v.push((Tone::Dim, format!("{:>4}  {:<26} {:<8} {:>5} {:>5} {:>6}  {:<22} {}", "ID", "NAME", "TYPE", "VALUE", "WORST", "THRESH", "RAW", "FAILED")));
        for a in &d.attrs {
            let o = |x: Option<u64>| x.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
            let tone = match a.when_failed.as_str() {
                "now" => Tone::Issue(Level::Failing),
                "past" => Tone::Issue(Level::Warn),
                _ if [5, 187, 197, 198].contains(&a.id) && a.raw.is_some_and(|r| r > 0) => Tone::Issue(Level::Warn),
                _ => Tone::Text,
            };
            v.push((tone, format!("{:>4}  {:<26} {:<8} {:>5} {:>5} {:>6}  {:<22} {}", a.id, crate::util::ellipsize(&a.name, 26), if a.prefail { "pre-fail" } else { "old-age" }, o(a.value), o(a.worst), o(a.thresh), crate::util::ellipsize(&a.raw_text, 22), a.when_failed)));
        }
    }
    if !d.nvme.is_empty() {
        v.push((Tone::Head, String::new()));
        v.push((Tone::Head, "NVMe health log".into()));
        for (k, x) in &d.nvme {
            let val = match x {
                Value::Array(a) => a.iter().map(|e| e.to_string()).collect::<Vec<_>>().join(", "),
                _ => x.to_string(),
            };
            let extra = match k.as_str() {
                "data_units_read" | "data_units_written" => x.as_u64().map(|n| format!("  ({})", crate::util::fmt_bytes(n.saturating_mul(512_000)))).unwrap_or_default(),
                "controller_busy_time" | "warning_temp_time" | "critical_comp_time" => "  (minutes)".into(),
                "available_spare" | "available_spare_threshold" | "percentage_used" => "  (%)".into(),
                _ => String::new(),
            };
            v.push((Tone::Text, format!("  {:<28} {val}{extra}", k.replace('_', " "))));
        }
    }
    if d.defects.is_some() || d.uncorrected.is_some() {
        v.push((Tone::Text, format!("grown defects: {}; uncorrected errors: {}", d.defects.map_or("-".into(), |x| x.to_string()), d.uncorrected.map_or("-".into(), |x| x.to_string()))));
    }
    if !d.tests.is_empty() {
        v.push((Tone::Head, String::new()));
        v.push((Tone::Head, "Self-tests, newest first".into()));
        for t in &d.tests {
            let tone = if t.passed == Some(false) { Tone::Issue(Level::Warn) } else { Tone::Text };
            v.push((tone, format!("  {:<20} {:<40} {}", t.kind, t.status, t.hours.map(|h| format!("at {h} h")).unwrap_or_default())));
        }
    }
    if let Some(e) = d.errors {
        v.push((Tone::Text, format!("errors in the drive's error log: {e}")));
    }
    if !d.messages.is_empty() {
        v.push((Tone::Head, String::new()));
        for m in &d.messages {
            v.push((Tone::Dim, format!("smartctl: {m}")));
        }
    }
    v
}

/// Hours as "3 days" or "5 hours".
pub fn ago(h: u64) -> String {
    match h {
        0 => "under an hour".into(),
        1 => "1 hour".into(),
        h if h < 48 => format!("{h} hours"),
        h if h < 24 * 60 => format!("{} days", h / 24),
        h if h < 24 * 730 => format!("{} months", h / (24 * 30)),
        h => format!("{:.1} years", h as f64 / (24.0 * 365.0)),
    }
}

/// Power-on hours as years or days, for a table.
pub fn hours_text(h: u64) -> String {
    if h >= 24 * 365 { format!("{h} h ({:.1} y)", h as f64 / 8760.0) } else if h >= 48 { format!("{h} h ({} d)", h / 24) } else { format!("{h} h") }
}

/// The drives SMART could read: SATA, SAS and USB disks (sdX), old IDE (hdX) and NVMe
/// controllers (one per controller, not per namespace). Virtual disks (vdX, xvdX), partitions,
/// loop, RAM, md and device-mapper devices are skipped, and so are removable media (card
/// readers). Each is (name, what smartctl opens, its block device).
pub fn devices(root: &Root) -> Vec<(String, String, String)> {
    let mut names = root.list("/sys/block");
    names.sort_by(|a, b| crate::ui::natural(a, b));
    let mut out: Vec<(String, String, String)> = Vec::new();
    for b in names {
        if b.starts_with("nvme") {
            // nvme0n1 → nvme0; nvme0c0n1 is a multipath path, not a disk of its own
            let Some((ctrl, ns)) = b.strip_prefix("nvme").and_then(|r| r.split_once('n')) else { continue };
            if ctrl.contains('c') || ns.is_empty() {
                continue;
            }
            let name = format!("nvme{ctrl}");
            if !out.iter().any(|o| o.0 == name) {
                out.push((name.clone(), format!("/dev/{name}"), b.clone()));
            }
        } else if (b.starts_with("sd") || b.starts_with("hd")) && root.read_string(&format!("/sys/block/{b}/removable")).is_none_or(|r| r.trim() != "1") {
            out.push((b.clone(), format!("/dev/{b}"), b.clone()));
        }
    }
    out
}

/// The command that reads a drive.
pub fn argv(dev: &str) -> Vec<String> {
    crate::engine::owned(&["smartctl", "-j", "-x", "-n", "standby", dev])
}

/// Whether a drive has SMART, and whether it is on, from `smartctl -i`'s "SMART support is:"
/// lines (ataprint.cpp, scsiprint.cpp): "Available - device has SMART capability.", "Enabled",
/// "Disabled", "Unavailable - device lacks SMART capability."; "Ambiguous" says neither.
pub fn support_from_info(text: &str) -> (Option<bool>, Option<bool>) {
    let (mut available, mut enabled) = (None, None);
    for l in text.lines() {
        let Some(v) = l.trim().strip_prefix("SMART support is:").map(str::trim) else { continue };
        if v.starts_with("Unavailable") {
            available = Some(false);
        } else if v.starts_with("Available") {
            available = Some(true);
        } else if v.starts_with("Enabled") {
            (available, enabled) = (Some(true), Some(true));
        } else if v.starts_with("Disabled") {
            (available, enabled) = (Some(true), Some(false));
        }
    }
    (available, enabled)
}

/// Read one drive with `run` (the real runner, or the tests').
pub fn read_with(root: &Root, name: &str, dev: &str, block: &str, wake: bool, run: &(dyn Fn(&[&str]) -> Output + Sync)) -> Drive {
    let mut a = argv(dev);
    if wake {
        a.retain(|x| x != "-n" && x != "standby");
    }
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let mut d = parse(name, dev, block, &run(&a));
    // smartctl before 7.3 (7.2: RHEL 9 and its rebuilds) has no smart_support in its JSON: its
    // -i text says whether the drive has SMART and whether it is on
    if d.available.is_none() && !d.asleep && matches!(d.protocol.as_str(), "ATA" | "SCSI") {
        let mut i = vec!["smartctl", "-i", dev];
        if !wake {
            i.splice(2..2, ["-n", "standby"]);
        }
        (d.available, d.enabled) = support_from_info(&run(&i).out);
    }
    if d.size == 0 {
        d.size = root.read_string(&format!("/sys/block/{block}/size")).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0) * 512;
    }
    d.read_at = crate::util::now_epoch();
    d
}

/// Every drive, read at once (one thread each: smartctl waits on the drive). Empty unless this
/// runs as root with smartctl installed: it opens the devices.
pub fn scan() -> Vec<Drive> {
    if !crate::util::is_root() || !crate::util::which("smartctl") {
        return Vec::new();
    }
    let root = Root::default();
    let devs = devices(&root);
    let run = |a: &[&str]| crate::util::run_timeout(a, std::time::Duration::from_secs(20));
    std::thread::scope(|sc| {
        let hs: Vec<_> = devs.iter().map(|(n, d, b)| sc.spawn(|| read_with(&root, n, d, b, false, &run))).collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

/// One drive, by name or path (sda, /dev/sda, nvme0, /dev/nvme0n1), woken if asked.
pub fn read_one(which: &str, wake: bool) -> Result<Drive, String> {
    let root = Root::default();
    let want = which.trim_start_matches("/dev/");
    let devs = devices(&root);
    let hit = devs.iter().find(|(n, _, b)| n == want || b == want || (want.starts_with(n.as_str()) && want[n.len()..].starts_with('n')));
    let Some((n, d, b)) = hit else {
        return Err(format!("{} isn't a drive SMART can read here (try `ctrlpanel smart` for the list)", crate::util::sanitize(which)));
    };
    let run = |a: &[&str]| crate::util::run_timeout(a, std::time::Duration::from_secs(20));
    Ok(read_with(&root, n, d, b, wake, &run))
}

/// Start a self-test: "short" (a few minutes) or "long" (reads the whole surface: hours on a
/// large disk drive). The drive runs it on its own and keeps serving I/O meanwhile.
pub fn test_plan(d: &Drive, kind: &str) -> Result<Plan, String> {
    if kind != "short" && kind != "long" {
        return Err(format!("a self-test is short or long, not {}", crate::util::sanitize(kind)));
    }
    if d.available == Some(false) {
        return Err(format!("{} doesn't support SMART", d.dev));
    }
    if d.can_test == Some(false) {
        return Err(format!("{} doesn't run self-tests (it says so itself)", d.dev));
    }
    if let Some(r) = &d.running {
        return Err(format!("{}: {r}; abort it first (x) or wait for it", d.dev));
    }
    let mut p = Plan::new(format!("Run a {kind} self-test on {}", d.dev), "storage").step(Step::run_undo(&["smartctl", "-t", kind, &d.dev], &["smartctl", "-X", &d.dev]));
    let took = if kind == "short" { d.minutes.0 } else { d.minutes.1 };
    p.notes.push(match took {
        Some(m) => format!("the drive tests itself in the background and keeps working meanwhile; it says this takes about {m} minutes"),
        None if kind == "short" => "the drive tests itself in the background and keeps working meanwhile; a short test takes a few minutes".into(),
        None => "the drive tests itself in the background and keeps working meanwhile; a long test reads the whole surface (hours on a large disk drive)".into(),
    });
    p.notes.push("the result goes in the drive's self-test log: Disk health shows it when it finishes; a rollback aborts it".into());
    if d.asleep {
        p.notes.push("the drive is spun down: this wakes it".into());
    }
    Ok(p)
}

/// Abort the self-test running on a drive.
pub fn abort_plan(d: &Drive) -> Result<Plan, String> {
    if d.running.is_none() {
        return Err(format!("no self-test is running on {}", d.dev));
    }
    let mut p = Plan::new(format!("Abort the self-test on {}", d.dev), "storage").step(Step::run(&["smartctl", "-X", &d.dev]));
    p.notes.push("the log records it as aborted by the host".into());
    Ok(p)
}

/// Turn SMART on (ATA and SCSI; NVMe's is always on), with attribute autosave.
pub fn enable_plan(d: &Drive) -> Result<Plan, String> {
    if d.protocol == "NVMe" {
        return Err("SMART is always on for NVMe drives".into());
    }
    if d.available == Some(false) {
        return Err(format!("{} doesn't support SMART", d.dev));
    }
    if d.enabled == Some(true) && !d.reads_failed() {
        return Err(format!("SMART is on already on {}", d.dev));
    }
    let mut p = Plan::new(format!("Turn SMART on for {}", d.dev), "storage").step(Step::run_undo(&["smartctl", "-s", "on", "-S", "on", &d.dev], &["smartctl", "-s", "off", &d.dev]));
    p.notes.push("the drive starts keeping its health data and attributes again (-s on), saved across power cycles (-S on)".into());
    if d.reads_failed() {
        p.notes.push("it says SMART is on already, but answers no SMART reads: turning it on again brings them back where SMART was turned off underneath".into());
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    #[test]
    fn smartctl_72_has_no_smart_support_in_its_json() {
        // AlmaLinux 9's smartctl 7.2 on QEMU's drives: no smart_support object
        let scsi72 = r#"{"smartctl":{"version":[7,2],"exit_status":4},"device":{"name":"/dev/sda","type":"scsi","protocol":"SCSI"},"vendor":"QEMU","product":"QEMU HARDDISK","model_name":"QEMU QEMU HARDDISK","temperature":{"current":0,"drive_trip":0}}"#;
        let off72 = r#"{"smartctl":{"version":[7,2],"exit_status":4},"device":{"name":"/dev/sdb","type":"sat","protocol":"ATA"},"model_name":"CTRLPANEL-SATA-1"}"#;
        let on72 = r#"{"smartctl":{"version":[7,2],"exit_status":4},"device":{"name":"/dev/sdb","type":"sat","protocol":"ATA"},"model_name":"CTRLPANEL-SATA-1","smart_status":{"passed":true},"ata_smart_attributes":{"table":[{"id":9,"name":"Power_On_Hours","value":100,"worst":100,"thresh":0,"raw":{"value":0,"string":"0"}}]}}"#;
        let info_scsi = "=== START OF INFORMATION SECTION ===\nVendor:               QEMU\nSMART support is:     Unavailable - device lacks SMART capability.\n";
        let info_ata = "=== START OF INFORMATION SECTION ===\nDevice Model:     CTRLPANEL-SATA-1\nSMART support is: Available - device has SMART capability.\nSMART support is: Enabled\n";
        let fake = |json: &'static str, info: &'static str| move |a: &[&str]| if a.contains(&"-i") { Output { code: 0, out: info.into(), err: String::new() } } else { Output { code: 4, out: json.into(), err: String::new() } };
        let root = Root::default();
        let scsi = read_with(&root, "sda", "/dev/sda", "sda", false, &fake(scsi72, info_scsi));
        assert_eq!((scsi.available, scsi.health().as_str()), (Some(false), "no SMART"));
        let off = read_with(&root, "sdb", "/dev/sdb", "sdb", false, &fake(off72, info_ata));
        assert!(off.reads_failed());
        assert_eq!(off.health(), "SMART reads failed (e: on again)");
        let on = read_with(&root, "sdb", "/dev/sdb", "sdb", false, &fake(on72, info_ata));
        assert_eq!((on.enabled, on.health().as_str()), (Some(true), "passed"));
        assert!(enable_plan(&on).unwrap_err().contains("SMART is on already"));
        assert_eq!(support_from_info("SMART support is: Disabled\n"), (Some(true), Some(false)));
        assert_eq!(support_from_info("SMART support is: Ambiguous - ATA IDENTIFY DEVICE words 82-83 don't show if SMART supported.\n"), (None, None));
    }

    use super::*;
    use crate::sys::startup::testutil::tree;

    fn out(json: &str, code: i32) -> Output {
        Output { code, out: json.into(), err: String::new() }
    }

    /// An ATA disk drive with sectors going bad: the attributes are read as counts, the worst
    /// sign first, and the self-test log and limits come through.
    #[test]
    fn ata_with_bad_sectors() {
        let j = r#"{"smartctl":{"exit_status":64,"messages":[]},"device":{"name":"/dev/sda","protocol":"ATA"},"model_name":"ST4000VN008","serial_number":"Z1","firmware_version":"SC60",
            "user_capacity":{"bytes":4000787030016},"rotation_rate":5900,"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true},
            "ata_smart_data":{"self_test":{"status":{"value":0,"string":"completed without error","passed":true},"polling_minutes":{"short":1,"extended":600}}},
            "ata_smart_attributes":{"table":[
              {"id":5,"name":"Reallocated_Sector_Ct","value":100,"worst":100,"thresh":10,"when_failed":"","flags":{"prefailure":true},"raw":{"value":8,"string":"8"}},
              {"id":9,"name":"Power_On_Hours","value":60,"worst":60,"thresh":0,"when_failed":"","flags":{"prefailure":false},"raw":{"value":35000,"string":"35000"}},
              {"id":197,"name":"Current_Pending_Sector","value":100,"worst":100,"thresh":0,"when_failed":"","flags":{"prefailure":false},"raw":{"value":2,"string":"2"}},
              {"id":199,"name":"UDMA_CRC_Error_Count","value":200,"worst":200,"thresh":0,"when_failed":"","flags":{"prefailure":false},"raw":{"value":3,"string":"3"}}]},
            "power_on_time":{"hours":35000},"power_cycle_count":40,"temperature":{"current":36,"op_limit_max":60,"limit_max":70},
            "ata_smart_error_log":{"extended":{"count":0}},
            "ata_smart_self_test_log":{"extended":{"table":[{"type":{"string":"Short offline"},"status":{"string":"Completed without error","passed":true},"lifetime_hours":34952}]}}}"#;
        let d = parse("sda", "/dev/sda", "sda", &out(j, 64));
        assert_eq!((d.protocol.as_str(), d.model.as_str(), d.size, d.rotation, d.hours, d.cycles, d.celsius), ("ATA", "ST4000VN008", 4000787030016, Some(5900), Some(35000), Some(40), Some(36.0)));
        assert_eq!(d.temp_limits, [("op_limit_max".to_string(), 60.0), ("limit_max".to_string(), 70.0)]);
        assert_eq!(d.bad_sectors(), Some(10));
        assert_eq!(d.minutes, (Some(1), Some(600)));
        let i = d.issues();
        assert_eq!(i.iter().map(|x| (x.level, x.what.as_str())).collect::<Vec<_>>(), [(Level::Warn, "8 reallocated sectors"), (Level::Warn, "2 sectors waiting to be remapped"), (Level::Note, "3 interface CRC errors")]);
        assert_eq!(d.level(), Level::Warn);
        assert_eq!(d.health(), "8 reallocated sectors");
        assert_eq!(d.last_test(), "short: completed without error, 2 days ago");
    }

    /// The drive's verdict, an attribute failing now, and a failed self-test.
    #[test]
    fn failing() {
        let j = r#"{"device":{"protocol":"ATA"},"smart_status":{"passed":false},"smart_support":{"available":true,"enabled":true},
            "ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":5,"worst":5,"thresh":10,"when_failed":"now","flags":{"prefailure":true},"raw":{"value":3000,"string":"3000"}},
              {"id":3,"name":"Spin_Up_Time","value":90,"worst":20,"thresh":21,"when_failed":"past","flags":{"prefailure":true},"raw":{"value":0,"string":"0"}}]},
            "ata_smart_self_test_log":{"standard":{"table":[{"type":{"string":"Extended offline"},"status":{"string":"Completed: read failure","passed":false},"lifetime_hours":100}]}}}"#;
        let d = parse("sdb", "/dev/sdb", "sdb", &out(j, 8));
        let i = d.issues();
        assert_eq!(i[0].level, Level::Failing);
        assert!(i.iter().any(|x| x.what == "attribute 5 Reallocated_Sector_Ct is at or under its threshold now (5 ≤ 10)"), "{i:?}");
        assert!(i.iter().any(|x| x.level == Level::Warn && x.what.starts_with("attribute 3 Spin_Up_Time went under")));
        assert!(i.iter().any(|x| x.what == "the last self-test failed: completed: read failure"));
        assert!(d.health().starts_with("FAILING: "));
    }

    /// NVMe: the health log's fields, its critical warning bits, wear and the self-test log.
    #[test]
    fn nvme() {
        let j = r#"{"device":{"protocol":"NVMe"},"model_name":"Samsung SSD 980 PRO 1TB","smart_status":{"passed":true,"nvme":{"value":0}},
            "temperature":{"current":45,"op_limit_max":82,"critical_limit_max":85},
            "nvme_smart_health_information_log":{"critical_warning":5,"temperature":45,"available_spare":2,"available_spare_threshold":10,"percentage_used":85,"power_on_hours":9000,"power_cycles":300,"media_errors":4,"num_err_log_entries":12},
            "nvme_self_test_log":{"current_self_test_operation":{"value":1,"string":"Short self-test"},"current_self_test_completion_percent":40,
              "table":[{"self_test_code":{"value":2,"string":"Extended"},"self_test_result":{"value":0,"string":"Completed without error"},"power_on_hours":8000}]}}"#;
        let d = parse("nvme0", "/dev/nvme0", "nvme0n1", &out(j, 0));
        assert_eq!((d.hours, d.cycles, d.wear, d.errors, d.bad_sectors()), (Some(9000), Some(300), Some(85), Some(12), Some(4)));
        let i = d.issues();
        let what: Vec<&str> = i.iter().map(|x| x.what.as_str()).collect();
        assert_eq!(what, ["NVMe critical warning: available spare below its threshold", "NVMe critical warning: reliability degraded by media errors", "4 media errors", "85% of its rated endurance used", "12 errors in the drive's error log"]);
        assert_eq!(d.running.as_deref(), Some("short self-test running, 40% done"));
        assert_eq!(d.last_test(), "short self-test running, 40% done");
        assert_eq!(d.tests[0], SelfTest { kind: "Extended".into(), status: "Completed without error".into(), passed: Some(true), hours: Some(8000) });
    }

    /// An NVMe self-test that was aborted didn't fail (smartctl leaves `passed` out for those on ATA):
    /// after the panel's own x, the drive's health read "the last self-test failed".
    #[test]
    fn an_aborted_self_test_is_no_failure() {
        let last = |value: u64, string: &str| {
            let j = format!(r#"{{"device":{{"protocol":"NVMe"}},"smart_status":{{"passed":true}},"nvme_self_test_log":{{"table":[{{"self_test_code":{{"string":"Extended"}},"self_test_result":{{"value":{value},"string":"{string}"}},"power_on_hours":100}}]}}}}"#);
            let d = parse("nvme0", "/dev/nvme0", "nvme0n1", &out(&j, 0));
            (d.tests[0].passed, d.health())
        };
        for (v, s) in [(1, "Aborted: Self-test command"), (2, "Aborted: Controller Reset"), (4, "Aborted: Format NVM command"), (8, "Aborted: unknown reason"), (9, "Aborted: sanitize operation")] {
            assert_eq!(last(v, s), (None, "passed".into()), "{s}");
        }
        assert_eq!(last(0, "Completed without error"), (Some(true), "passed".into()));
        for v in [5, 6, 7] {
            assert_eq!(last(v, "Completed: failed segments"), (Some(false), "the last self-test failed: completed: failed segments".into()));
        }
    }

    /// A SAS drive's self-test log (smartctl 7.4: scsi_self_test_0 is the newest), which read as none.
    #[test]
    fn scsi_self_tests() {
        let entry = |v: u64, s: &str| format!(r#"{{"code":{{"value":2,"string":"Background long"}},"result":{{"value":{v},"string":"{s}"}},"power_on_time":{{"hours":900}}}}"#);
        let of = |first: &str| parse("sdc", "/dev/sdc", "sdc", &out(&format!(r#"{{"device":{{"protocol":"SCSI"}},"smart_status":{{"passed":true}},"power_on_time":{{"hours":1000}},"scsi_self_test_0":{first},"scsi_self_test_1":{}}}"#, entry(0, "Completed")), 0));
        let d = of(&entry(5, "Failed in first segment"));
        assert_eq!((d.tests.len(), d.tests[0].passed, d.tests[1].passed, d.tests[0].hours), (2, Some(false), Some(true), Some(900)));
        assert_eq!(d.last_test(), "background long: failed in first segment, 4 days ago");
        assert_eq!(d.health(), "the last self-test failed: failed in first segment");
        assert_eq!(of(&entry(1, "Aborted (by user command)")).tests[0].passed, None);
        // 7.2 (RHEL 9) has no word of them in its JSON: not the same as none
        let old = |v: &str| parse("sdc", "/dev/sdc", "sdc", &out(&format!(r#"{{"smartctl":{{"version":{v}}},"device":{{"protocol":"SCSI"}}}}"#), 0)).last_test();
        assert_eq!((old("[7,2]").as_str(), old("[7,4]").as_str()), ("not read (needs smartctl 7.4)", "none logged"));
        assert_eq!(of(r#"{"code":{"value":1,"string":"Background short"},"result":{"value":15,"string":"Self test in progress ..."},"self_test_in_progress":true}"#).running.as_deref(), Some("background short self-test running"));
    }

    /// SCSI's defect list and error counters; a drive asleep; no JSON from an old smartctl.
    #[test]
    fn scsi_asleep_and_old() {
        let j = r#"{"device":{"protocol":"SCSI"},"scsi_vendor":"SEAGATE","scsi_product":"ST600MM0088","smart_status":{"passed":true},"temperature":{"current":30,"drive_trip":60},
            "scsi_grown_defect_list":12,"scsi_error_counter_log":{"read":{"total_uncorrected_errors":0},"write":{"total_uncorrected_errors":1}}}"#;
        let d = parse("sdc", "/dev/sdc", "sdc", &out(j, 0));
        assert_eq!((d.model.as_str(), d.defects, d.uncorrected, d.bad_sectors()), ("SEAGATE ST600MM0088", Some(12), Some(1), Some(12)));
        assert_eq!(d.temp_limits, [("drive_trip".to_string(), 60.0)]);
        assert_eq!(d.issues().len(), 2);
        // synthetic: the standby message smartctl prints (the JSON around it is assumed)
        let s = parse("sdd", "/dev/sdd", "sdd", &out(r#"{"smartctl":{"exit_status":2,"messages":[{"string":"Device is in STANDBY mode, exit(2)","severity":"information"}]},"device":{"protocol":"ATA"}}"#, 2));
        assert!(s.asleep);
        assert_eq!(s.health(), "asleep (not read)");
        let o = parse("sde", "/dev/sde", "sde", &Output { code: 1, out: "smartctl 6.6 2017-11-05\n=======> UNRECOGNIZED OPTION: j\n".into(), err: String::new() });
        assert!(o.messages[0].starts_with("smartctl gave no JSON"), "{:?}", o.messages);
        assert_eq!(o.health(), "no SMART");
    }

    /// smartctl 7.4's own output for QEMU's SATA, NVMe and SCSI disks (tests/fixtures/smart,
    /// captured in an Ubuntu 24.04 guest): SATA after a short self-test, NVMe with no
    /// self-test support, and a SCSI disk without SMART whose temperature reads 0.
    #[test]
    fn real_output() {
        let f = |n: &str| std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/smart").join(n)).unwrap();
        let sata = parse("sdb", "/dev/sdb", "sdb", &out(&f("qemu-sata.json"), 4));
        assert_eq!((sata.protocol.as_str(), sata.model.as_str(), sata.serial.as_str(), sata.size, sata.passed, sata.celsius, sata.hours, sata.exit), ("ATA", "CTRLPANEL-SATA-1", "ctrlpanel-1", 1073741824, Some(true), Some(31.0), Some(1), 4));
        assert_eq!((sata.attrs.len(), sata.bad_sectors(), sata.errors, sata.minutes, sata.can_test, sata.rotation), (7, Some(0), Some(0), (Some(2), Some(54)), Some(true), None));
        assert_eq!(sata.tests, [SelfTest { kind: "Short offline".into(), status: "Completed without error".into(), passed: Some(true), hours: Some(4660) }]);
        // QEMU logs the test at 4660 hours on a drive powered on for one: no "ago"
        assert_eq!(sata.last_test(), "short: completed without error");
        assert_eq!((sata.level(), sata.health()), (Level::Ok, "passed".to_string()));
        let nvme = parse("nvme0", "/dev/nvme0", "nvme0n1", &out(&f("qemu-nvme.json"), 0));
        assert_eq!((nvme.protocol.as_str(), nvme.celsius, nvme.hours, nvme.cycles, nvme.wear, nvme.errors, nvme.bad_sectors(), nvme.can_test), ("NVMe", Some(50.0), Some(0), Some(0), Some(0), Some(0), Some(0), Some(false)));
        assert_eq!(nvme.nvme_u64("available_spare"), Some(0));
        assert!(nvme.temp_limits.is_empty());
        assert!(test_plan(&nvme, "short").unwrap_err().contains("doesn't run self-tests"));
        assert_eq!(nvme.health(), "passed");
        let scsi = parse("sda", "/dev/sda", "sda", &out(&f("qemu-scsi.json"), 4));
        assert_eq!((scsi.protocol.as_str(), scsi.model.as_str(), scsi.available, scsi.celsius, scsi.temp_limits.len(), scsi.firmware.as_str()), ("SCSI", "QEMU QEMU HARDDISK", Some(false), None, 0, "2.5+"));
        assert_eq!(scsi.health(), "no SMART");
    }

    /// The drives listed: disks and NVMe controllers, not namespaces twice, multipath paths,
    /// virtual disks or card readers.
    #[test]
    fn device_list() {
        let root = tree(
            "smartdevs",
            &[("/sys/block/sda/removable", "0\n"), ("/sys/block/sdb/removable", "1\n"), ("/sys/block/vda/removable", "0\n"), ("/sys/block/nvme0n1/size", "1\n"), ("/sys/block/nvme0n2/size", "1\n"), ("/sys/block/nvme1c1n1/size", "1\n"), ("/sys/block/nvme1n1/size", "1\n"), ("/sys/block/loop0/size", "1\n")],
        );
        let d = devices(&root);
        assert_eq!(d.iter().map(|x| (x.0.as_str(), x.1.as_str(), x.2.as_str())).collect::<Vec<_>>(), [("nvme0", "/dev/nvme0", "nvme0n1"), ("nvme1", "/dev/nvme1", "nvme1n1"), ("sda", "/dev/sda", "sda")]);
    }

    /// The self-test, abort and enable plans, and what they refuse.
    #[test]
    fn plans() {
        let mut d = Drive { dev: "/dev/sda".into(), protocol: "ATA".into(), available: Some(true), enabled: Some(false), minutes: (Some(2), Some(300)), ..Default::default() };
        let p = test_plan(&d, "long").unwrap();
        assert_eq!(p.steps, [Step::run_undo(&["smartctl", "-t", "long", "/dev/sda"], &["smartctl", "-X", "/dev/sda"])]);
        assert!(p.notes[0].ends_with("about 300 minutes"));
        assert!(test_plan(&d, "conveyance").is_err());
        assert!(abort_plan(&d).is_err());
        assert_eq!(enable_plan(&d).unwrap().steps, [Step::run_undo(&["smartctl", "-s", "on", "-S", "on", "/dev/sda"], &["smartctl", "-s", "off", "/dev/sda"])]);
        d.running = Some("self-test running, 90% left".into());
        assert!(test_plan(&d, "short").unwrap_err().contains("abort it first"));
        assert_eq!(abort_plan(&d).unwrap().steps, [Step::run(&["smartctl", "-X", "/dev/sda"])]);
        d.protocol = "NVMe".into();
        assert!(enable_plan(&d).is_err());
        // on by its identify data, answering no reads (QEMU after smartctl -s off): named, and
        // e allowed
        let off = parse("sdb", "/dev/sdb", "sdb", &out(r#"{"smartctl":{"exit_status":4},"device":{"protocol":"ATA"},"smart_support":{"available":true,"enabled":true}}"#, 4));
        assert!(off.reads_failed());
        assert_eq!(off.health(), "SMART reads failed (e: on again)");
        assert!(off.issues().iter().any(|i| i.what == "the drive didn't answer SMART reads"));
        assert!(enable_plan(&off).is_ok());
    }
}
