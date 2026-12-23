// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Hardware health for the Dashboard, Troubleshoot and the report: temperatures from the
//! kernel's hwmon sensors and thermal zones, each judged against the limits its own hardware
//! gives, and SMART health from smartctl where it is installed.
//!
//! | Source | What it says | Reference |
//! |---|---|---|
//! | /sys/class/hwmon/hwmonN/name | the driver: coretemp, k10temp, nvme, drivetemp, acpitz... | Documentation/hwmon/sysfs-interface.rst |
//! | tempN_input, tempN_label | millidegrees Celsius; the sensor's label | same |
//! | tempN_max, tempN_crit, tempN_emergency | the chip's upper limits: crit above max, emergency above crit "for chips supporting more than two upper temperature limits" | same |
//! | tempN_highest | the highest reading the chip remembers (drivetemp: from the drive's SCT status) | same; drivers/hwmon/drivetemp.c |
//! | hwmonN/device | the device the sensor belongs to (an NVMe controller, a SCSI disk) | same |
//! | /sys/class/thermal/thermal_zoneN/type, temp | a thermal zone (ACPI acpitz, ARM cpu-thermal...) and its temperature | Documentation/ABI/testing/sysfs-class-thermal |
//! | trip_point_K_type, trip_point_K_temp | critical (the kernel shuts the machine down), hot, passive (the kernel starts slowing the device), active (fans) | same; drivers/thermal/thermal_core.c |
//! | /sys/class/power_supply/X/temp, temp_max, temp_alert_max | a battery's (or UPS's) temperature in tenths of a degree; the maximum for charging; the alert point | Documentation/ABI/testing/sysfs-class-power |
//! | `smartctl -j -x` (sys::smart) | temperature.current and its limits, for drives with no hwmon sensor | smartctl(8); smartmontools ataprint.cpp, nvmeprint.cpp, scsiprint.cpp |
//! | `nvidia-smi -q -d TEMPERATURE` | GPU Current Temp; GPU Target Temperature, Max Operating Temp, Slowdown Temp, Shutdown Temp | NVIDIA's nvidia-smi documentation |
//! | `ipmitool -c sensor` | the BMC's sensors: name, reading, units, status, then lower non-recoverable, lower critical, lower non-critical, upper non-critical, upper critical, upper non-recoverable | ipmitool lib/ipmi_sensor.c (the CSV writer) |
//!
//! The kernel also registers a battery as an hwmon device of its own name (power_supply_hwmon.c);
//! those are read from the power-supply class instead, where each limit says what it is. The
//! commands are slower than sysfs and run in the background (the Dashboard: the GPUs and the
//! BMC every minute, SMART with the drives every 30 minutes); a drive with an hwmon sensor
//! (nvme, drivetemp) is read there, not twice.
//!
//! A thermal zone also appears in hwmon, named after its type with '-' as '_' and one tempK per
//! zone of that type in registration order (drivers/thermal/thermal_hwmon.c), unless it opts out
//! (zones from a device tree do, and x86_pkg_temp, the same package sensor coretemp reads). So
//! zones are matched to their hwmon reading for their trip points, and the rest are listed on
//! their own.
//!
//! What a limit means depends on the driver, so each is read the way its driver documents it:
//!
//! | Driver | Limits | Read as | Reference |
//! |---|---|---|---|
//! | coretemp (Intel) | max: Tcontrol, the highest recommended temperature; crit: TjMax, the maximum junction temperature | hot at max, critical at crit | Documentation/hwmon/coretemp.rst |
//! | k10temp before Zen | max: Tctl 70, where cooling must be at its maximum; crit: HTC, where the CPU throttles itself | warm at max, hot at crit | Documentation/hwmon/k10temp.rst |
//! | k10temp on Zen | none (the driver hides max and crit) | hot at 95 °C: AMD's Tjmax for most Ryzen desktop CPUs (7950X 95, 7950X3D 89) | k10temp.c is_visible; amd.com product pages |
//! | nvme | max: the over-temperature threshold, WCTEMP unless changed (the drive throttles above it); crit: CCTEMP | hot at max, critical at crit | drivers/nvme/host/hwmon.c |
//! | drivetemp | max and crit from the drive's SCT data table (ATA8-ACS): recommended maximum and maximum limit | hot at max, critical at crit; without them hot at 60 °C, the drive-reported operating maximum in drive manuals (Seagate Exos) | drivers/hwmon/drivetemp.c |
//! | others | max, crit, emergency as the sysfs interface defines them | three limits: warm, hot, critical; two: hot and critical; one: max is hot, crit or emergency critical | sysfs-interface.rst |
//! | thermal zones | passive and hot trip points; critical | hot at the lower of passive and hot; critical at critical | sysfs-class-thermal; thermal_core.c |
//! | batteries | temp_max: the highest temperature it may charge at; temp_alert_max: where its driver raises an alert | hot at the lower; without them warm at 45 and hot at 60 °C, the charge and discharge limits Li-ion cell datasheets give | sysfs-class-power |
//! | smartctl | op_limit_max: the recommended maximum (ATA SCT or device statistics) or NVMe WCTEMP; limit_max: SCT's limit; critical_limit_max: NVMe CCTEMP; drive_trip: SCSI | hot at op_limit_max; critical at the others; without them hot at 60 °C for disk drives, 70 °C for SATA SSDs (their manuals' operating maximum) | smartmontools source |
//! | nvidia-smi | Target Temperature; Max Operating Temp (it slows clocks above it); Slowdown Temp (it throttles hard); Shutdown Temp | warm at target; hot at the lower of max operating and slowdown; critical at shutdown | nvidia-smi documentation |
//! | IPMI (the BMC) | upper non-critical, upper critical, upper non-recoverable | hot at non-critical; critical at critical (non-recoverable where no critical is set) | IPMI v2.0 sensor thresholds; ipmitool |
//!
//! Warm starts 10 °C under the next limit where nothing gives a warm limit, and a sensor with no
//! limit at all uses 80 °C hot and 95 °C critical. Both are ctrlpanel's rules of thumb and say so.

use serde::Serialize;

use crate::fsys::Root;

/// How warm a sensor is against its limits, coolest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Heat {
    /// Below every limit.
    Good,
    /// Close to the hot limit.
    Warm,
    /// At or over the point where the hardware throttles, or its maker says it is too hot.
    Hot,
    /// At or over the point where it shuts down, or the kernel shuts the machine down.
    Critical,
}

impl Heat {
    /// The word for it.
    pub fn label(self) -> &'static str {
        match self {
            Heat::Good => "good",
            Heat::Warm => "warm",
            Heat::Hot => "hot",
            Heat::Critical => "CRITICAL",
        }
    }
}

/// Where one heat level starts, and where that number comes from.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Limit {
    /// Warm, Hot or Critical.
    pub level: Heat,
    pub celsius: f64,
    /// Where it comes from, in words: "TjMax, the CPU's maximum junction temperature (temp1_crit)".
    pub source: String,
    /// ctrlpanel's rule of thumb rather than a number the hardware gave.
    pub assumed: bool,
}

/// One temperature reading.
#[derive(Clone, Debug, Serialize)]
pub struct Temp {
    /// What it measures: "CPU package", "nvme0 Composite", "sda", "cpu-thermal".
    pub label: String,
    /// The hwmon driver, or "thermal" for a zone with no hwmon reading.
    pub driver: String,
    /// Degrees Celsius.
    pub celsius: f64,
    /// Every upper limit read, as named where it was read: "temp1_max", "trip_point_0 (critical)".
    pub read: Vec<(String, f64)>,
    /// The levels in use, lowest first.
    pub limits: Vec<Limit>,
    /// The thermal zone the reading belongs to, if any.
    pub zone: Option<String>,
    /// The highest temperature the chip remembers, if it keeps one.
    pub highest: Option<f64>,
}

impl Temp {
    /// The worst level the reading has reached.
    pub fn level(&self) -> Heat {
        self.limits.iter().filter(|l| self.celsius >= l.celsius).map(|l| l.level).max().unwrap_or(Heat::Good)
    }

    /// The next limit above the reading.
    pub fn next(&self) -> Option<&Limit> {
        self.limits.iter().find(|l| self.celsius < l.celsius)
    }

    /// The limit the reading has passed (the worst one).
    pub fn passed(&self) -> Option<&Limit> {
        self.limits.iter().rev().find(|l| self.celsius >= l.celsius)
    }

    /// Where a bar for this reading tops out: the critical limit, else a little past the highest.
    pub fn scale(&self) -> f64 {
        let top = self.limits.iter().map(|l| l.celsius).fold(0.0, f64::max);
        let top = if self.limits.iter().any(|l| l.level == Heat::Critical) { top } else { top + 10.0 };
        top.max(self.celsius).max(1.0)
    }
}

/// A millidegree file as degrees; None when missing or not a number.
fn milli(root: &Root, path: &str) -> Option<f64> {
    root.read_string(path)?.trim().parse::<f64>().ok().map(|m| m / 1000.0)
}

/// A limit worth using: drivers write 0 or a negative number for "none" (the thermal core's
/// THERMAL_TEMP_INVALID is -274000), and NVMe's unset sensor thresholds read as 65262 °C.
fn plausible(c: f64) -> bool {
    c > 0.0 && c < 200.0
}

/// One candidate limit: level, degrees, where from, assumed.
type Cand = (Heat, f64, String, bool);

/// The levels for a sensor from what it read, the way its driver documents its limits. `read`
/// holds ("max"|"crit"|"emergency"|"passive"|"hot"|"critical", degrees, the file it came from).
pub fn thresholds(driver: &str, read: &[(&str, f64, String)]) -> Vec<Limit> {
    let get = |k: &str| read.iter().find(|r| r.0 == k).map(|r| (r.1, r.2.clone()));
    let low = |k: &str| read.iter().filter(|r| r.0 == k).map(|r| (r.1, r.2.clone())).min_by(|a, b| a.0.total_cmp(&b.0));
    let (max, crit, emerg) = (get("max"), get("crit"), get("emergency"));
    let mut c: Vec<Cand> = Vec::new();
    let mut add = |lvl: Heat, v: Option<(f64, String)>, what: &str| {
        if let Some((d, file)) = v {
            c.push((lvl, d, format!("{what} ({file})"), false));
        }
    };
    let zen = matches!(driver, "k10temp" | "zenpower") && max.is_none();
    match driver {
        "coretemp" => {
            add(Heat::Hot, max, "Tcontrol, the highest temperature Intel recommends");
            add(Heat::Critical, crit, "TjMax, the CPU's maximum junction temperature: it throttles hard here");
        }
        "k10temp" | "zenpower" if !zen => {
            add(Heat::Warm, max, "Tctl's maximum-cooling point: the fans should be at full speed");
            add(Heat::Hot, crit, "HTC, where the CPU throttles itself");
        }
        "k10temp" | "zenpower" => add(Heat::Hot, crit, "HTC, where the CPU throttles itself"),
        "nvme" => {
            add(Heat::Hot, max, "the drive's over-temperature threshold (WCTEMP unless changed): it throttles above it");
            add(Heat::Critical, crit, "CCTEMP, the drive's critical temperature: it may shut down or lose data");
        }
        "drivetemp" => {
            add(Heat::Hot, max, "the drive's recommended maximum operating temperature (SCT)");
            add(Heat::Critical, crit, "the drive's maximum temperature limit (SCT)");
        }
        "battery" => {
            add(Heat::Hot, get("max"), "the battery's maximum temperature for charging: charging stops above it (temp_max)");
            add(Heat::Hot, get("alert"), "the battery's alert temperature: its driver notifies the system above it (temp_alert_max)");
        }
        "nvidia-smi" => {
            add(Heat::Warm, get("target"), "the GPU's target temperature: its boost and fans aim to hold it there");
            add(Heat::Hot, get("maxop"), "the GPU's maximum operating temperature: it slows its clocks above it");
            add(Heat::Hot, get("slowdown"), "the GPU's slowdown temperature: it throttles hard here");
            add(Heat::Critical, get("shutdown"), "the GPU's shutdown temperature: it turns itself off here");
        }
        "ipmi" => {
            add(Heat::Hot, get("unc"), "the BMC's upper non-critical threshold (a warning)");
            add(Heat::Critical, get("uc"), "the BMC's upper critical threshold");
            if get("uc").is_none() {
                add(Heat::Critical, get("unr"), "the BMC's upper non-recoverable threshold: damage is expected here");
            }
        }
        "smart-nvme" => {
            add(Heat::Hot, max, "WCTEMP, the drive's warning composite temperature: it throttles above it");
            add(Heat::Critical, crit, "CCTEMP, the drive's critical composite temperature: it may shut down or lose data");
        }
        "smart-hdd" | "smart-ssd" => {
            add(Heat::Hot, max, "the drive's recommended maximum operating temperature (SCT or device statistics)");
            add(Heat::Critical, crit, "the drive's maximum temperature limit (SCT)");
        }
        "smart-scsi" => add(Heat::Critical, crit, "the drive's trip temperature: it reports a failure above it"),
        _ => match (max, crit, emerg) {
            (Some(m), Some(cr), Some(e)) => {
                add(Heat::Warm, Some(m), "the sensor's max");
                add(Heat::Hot, Some(cr), "the sensor's crit");
                add(Heat::Critical, Some(e), "the sensor's emergency limit");
            }
            // two limits are hot and critical, one is hot (max) or critical (crit, emergency)
            (m, cr, e) => {
                add(Heat::Hot, m, "the sensor's max");
                add(if e.is_some() { Heat::Hot } else { Heat::Critical }, cr, "the sensor's crit");
                add(Heat::Critical, e, "the sensor's emergency limit");
            }
        },
    }
    // a thermal zone's trip points, the same for every driver; first, so that where the zone's
    // hwmon crit repeats its critical trip, the trip's meaning is the one shown
    let slow = [low("passive").map(|(d, f)| (d, format!("the kernel starts slowing the device down here (passive trip point, {f})"))), low("hot").map(|(d, f)| (d, format!("the firmware's hot trip point ({f})")))]
        .into_iter()
        .flatten()
        .min_by(|a, b| a.0.total_cmp(&b.0));
    if let Some((d, what)) = slow {
        c.insert(0, (Heat::Hot, d, what, false));
    }
    if let Some((d, f)) = low("critical") {
        c.insert(0, (Heat::Critical, d, format!("the kernel shuts the machine down here (critical trip point, {f})"), false));
    }
    c.retain(|x| plausible(x.1));
    // defaults where the hardware gives nothing for the top levels
    let has = |c: &Vec<Cand>, l: Heat| c.iter().any(|x| x.0 == l);
    if !has(&c, Heat::Hot) && !has(&c, Heat::Critical) {
        if zen {
            c.push((Heat::Hot, 95.0, "AMD's Tjmax for most Ryzen desktop CPUs (the 7950X 95 °C, the 7950X3D 89 °C); the driver gives no limit on Zen".into(), true));
        } else if matches!(driver, "drivetemp" | "smart-hdd" | "smart-scsi") {
            c.push((Heat::Hot, 60.0, "the drive-reported operating maximum in drive manuals (Seagate Exos: 60 °C); the drive gives no limit".into(), true));
        } else if driver == "smart-ssd" {
            c.push((Heat::Hot, 70.0, "the operating maximum SATA SSD manuals give (70 °C); the drive gives no limit".into(), true));
        } else if driver == "battery" {
            c.push((Heat::Warm, 45.0, "the charging limit Li-ion cell datasheets give (0 to 45 °C); the battery gives no limit".into(), true));
            c.push((Heat::Hot, 60.0, "the discharge limit Li-ion cell datasheets give (up to 60 °C); the battery gives no limit".into(), true));
        } else {
            c.push((Heat::Hot, 80.0, "ctrlpanel's default: the sensor gives no limit".into(), true));
            c.push((Heat::Critical, 95.0, "ctrlpanel's default: the sensor gives no limit".into(), true));
        }
    }
    // one limit per level, the lowest; then each level above the one below
    let mut out: Vec<Limit> = Vec::new();
    for lvl in [Heat::Warm, Heat::Hot, Heat::Critical] {
        if let Some(x) = c.iter().filter(|x| x.0 == lvl).min_by(|a, b| a.1.total_cmp(&b.1)) {
            out.push(Limit { level: lvl, celsius: x.1, source: x.2.clone(), assumed: x.3 });
        }
    }
    // a lower level at or above a higher one adds nothing (coretemp's max often equals its crit)
    let keep: Vec<bool> = (0..out.len()).map(|i| out[i + 1..].iter().all(|h| out[i].celsius < h.celsius)).collect();
    let mut out: Vec<Limit> = out.into_iter().zip(keep).filter(|(_, k)| *k).map(|(l, _)| l).collect();
    if !out.iter().any(|l| l.level == Heat::Warm)
        && let Some(n) = out.first()
    {
        let what = if n.level == Heat::Hot { "hot" } else { "critical" };
        out.insert(0, Limit { level: Heat::Warm, celsius: n.celsius - 10.0, source: format!("10 °C under the {what} limit (ctrlpanel's margin)"), assumed: true });
    }
    out
}

/// The device a sensor belongs to, for its label: an NVMe controller (nvme0) or a disk (sda).
fn device_name(root: &Root, hw: &str) -> Option<String> {
    let link = std::fs::read_link(root.p(&format!("{hw}/device"))).ok()?;
    let last = link.file_name()?.to_string_lossy().to_string();
    if last.starts_with("nvme") {
        return Some(last);
    }
    // drivetemp sits on the SCSI device; its disk is under device/block/
    root.list(&format!("{hw}/device/block")).into_iter().next().or(Some(last))
}

/// One thermal zone: its directory name, type and trip points (type, degrees, the trip's name).
/// Its temperature is read only where no hwmon device reads it: on ACPI each read runs _TMP.
#[derive(Clone, Debug)]
pub struct Zone {
    pub name: String,
    pub kind: String,
    pub trips: Vec<(String, f64, String)>,
}

/// Every thermal zone, in number order.
pub fn zones(root: &Root) -> Vec<Zone> {
    let mut names: Vec<String> = root.list("/sys/class/thermal").into_iter().filter(|n| n.starts_with("thermal_zone")).collect();
    names.sort_by(|a, b| crate::ui::natural(a, b));
    names
        .into_iter()
        .map(|name| {
            let d = format!("/sys/class/thermal/{name}");
            let mut tp: Vec<String> = root.list(&d).into_iter().filter(|f| f.starts_with("trip_point_") && f.ends_with("_type")).collect();
            tp.sort_by(|a, b| crate::ui::natural(a, b));
            let trips = tp
                .iter()
                .filter_map(|f| {
                    let base = f.trim_end_matches("_type");
                    let kind = root.read_string(&format!("{d}/{f}"))?.trim().to_string();
                    let c = milli(root, &format!("{d}/{base}_temp"))?;
                    Some((kind, c, base.to_string()))
                })
                .collect();
            Zone { kind: root.read_string(&format!("{d}/type")).unwrap_or_default().trim().to_string(), trips, name }
        })
        .collect()
}

/// A zone's trip points as limits read: passive, hot and critical ("active" is a fan step, not
/// a limit).
fn zone_read(z: &Zone) -> Vec<(&'static str, f64, String)> {
    z.trips
        .iter()
        .filter_map(|(k, c, base)| {
            let k = match k.as_str() {
                "passive" => "passive",
                "hot" => "hot",
                "critical" => "critical",
                _ => return None,
            };
            plausible(*c).then(|| (k, *c, format!("{} {base}", z.name)))
        })
        .collect()
}

/// Every temperature hwmon and the thermal zones offer, CPU first, then drives, then the rest.
/// [`temps`] of this machine as last read; None until the first reading is in. When that one is 5
/// seconds old, a new one starts on a thread of its own: each walks every hwmon device and thermal
/// zone, and a sensor can take its time (a drive's is a command to the drive), while the top bar's
/// meter and the Dashboard ask from the screen's own thread.
pub fn temps_now() -> Option<Vec<Temp>> {
    /// When the newest reading started, whether it is still going, and the last one's result.
    static LAST: std::sync::Mutex<(Option<std::time::Instant>, bool, Option<Vec<Temp>>)> = std::sync::Mutex::new((None, false, None));
    let lock = || LAST.lock().unwrap_or_else(|e| e.into_inner());
    let mut last = lock();
    if !last.1 && last.0.is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(5)) {
        last.0 = Some(std::time::Instant::now());
        last.1 = true;
        std::thread::spawn(move || {
            let t = temps(&Root::default());
            let mut last = lock();
            last.1 = false;
            last.2 = Some(t);
        });
    }
    last.2.clone()
}

pub fn temps(root: &Root) -> Vec<Temp> {
    let zs = zones(root);
    let mut used = vec![false; zs.len()];
    let mut v = Vec::new();
    let mut drivers = Vec::new();
    for h in root.list("/sys/class/hwmon") {
        let hw = format!("/sys/class/hwmon/{h}");
        let driver = root.read_string(&format!("{hw}/name")).unwrap_or_default().trim().to_string();
        drivers.push(driver.clone());
        // a battery's hwmon twin (power_supply_hwmon.c): read from the power-supply class below
        if std::fs::canonicalize(root.p(&format!("{hw}/device"))).is_ok_and(|p| p.to_string_lossy().contains("/power_supply/")) {
            continue;
        }
        let dev = device_name(root, &hw);
        // the zones this hwmon device stands for: those of its type, tempK for the Kth
        let mine: Vec<usize> = zs.iter().enumerate().filter(|(_, z)| !z.kind.is_empty() && z.kind.replace('-', "_") == driver).map(|(i, _)| i).collect();
        let mut inputs: Vec<String> = root.list(&hw).into_iter().filter(|f| f.starts_with("temp") && f.ends_with("_input")).collect();
        inputs.sort_by(|a, b| crate::ui::natural(a, b));
        for f in inputs {
            let base = f.trim_end_matches("_input");
            let Some(c) = milli(root, &format!("{hw}/{f}")) else { continue };
            let lab = root.read_string(&format!("{hw}/{base}_label")).map(|l| l.trim().to_string()).unwrap_or_default();
            let label = match driver.as_str() {
                "coretemp" | "k10temp" | "zenpower" => {
                    let l = if lab.is_empty() { base.to_string() } else { lab };
                    // Package id 0, Tctl, Tdie: the whole CPU; Core N: one core
                    if l.starts_with("Package") || l == "Tctl" || l == "Tdie" { format!("CPU {l}").replace("CPU Package id 0", "CPU package") } else { format!("CPU {l}") }
                }
                "nvme" => format!("{} {}", dev.clone().unwrap_or_else(|| "nvme".into()), if lab.is_empty() { base.to_string() } else { lab }),
                "drivetemp" => dev.clone().unwrap_or_else(|| "drive".into()),
                _ => format!("{driver} {}", if lab.is_empty() { base.to_string() } else { lab }),
            };
            let mut read: Vec<(&str, f64, String)> = ["max", "crit", "emergency"]
                .into_iter()
                .filter_map(|s| milli(root, &format!("{hw}/{base}_{s}")).filter(|x| plausible(*x)).map(|x| (s, x, format!("{base}_{s}"))))
                .collect();
            let k: usize = base.trim_start_matches("temp").parse().unwrap_or(0);
            let zone = k.checked_sub(1).and_then(|i| mine.get(i)).copied();
            if let Some(i) = zone {
                used[i] = true;
                read.extend(zone_read(&zs[i]));
            }
            let limits = thresholds(&driver, &read);
            v.push(Temp {
                label,
                driver: driver.clone(),
                celsius: c,
                read: read.iter().map(|r| (r.2.clone(), r.1)).collect(),
                limits,
                zone: zone.map(|i| zs[i].name.clone()),
                highest: milli(root, &format!("{hw}/{base}_highest")).filter(|x| plausible(*x)),
            });
        }
    }
    // zones with no hwmon reading (device-tree zones on ARM boards); x86_pkg_temp is the CPU
    // package coretemp already reads
    for (i, z) in zs.iter().enumerate() {
        if used[i] || (z.kind == "x86_pkg_temp" && drivers.iter().any(|d| d == "coretemp")) {
            continue;
        }
        let Some(c) = milli(root, &format!("/sys/class/thermal/{}/temp", z.name)).filter(|c| *c > -60.0 && *c < 200.0) else { continue };
        let same = zs.iter().filter(|o| o.kind == z.kind).count();
        let label = if same > 1 { format!("{} ({})", z.kind, z.name) } else { z.kind.clone() };
        let read = zone_read(z);
        v.push(Temp { limits: thresholds("thermal", &read), label, driver: "thermal".into(), celsius: c, read: read.iter().map(|r| (r.2.clone(), r.1)).collect(), zone: Some(z.name.clone()), highest: None });
    }
    v.extend(batteries(root));
    sort(&mut v);
    v
}

/// CPU first, then drives, then graphics, then the rest; by label within each.
pub fn sort(v: &mut [Temp]) {
    let rank = |t: &Temp| match t.driver.as_str() {
        "coretemp" | "k10temp" | "zenpower" => 0,
        "thermal" if t.label.to_lowercase().contains("cpu") => 0,
        "nvme" | "drivetemp" | "smartctl" => 1,
        "nvidia-smi" | "amdgpu" | "radeon" | "nouveau" | "i915" | "xe" => 2,
        _ => 3,
    };
    v.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| crate::ui::natural(&a.label, &b.label)));
}

/// Batteries' and UPSes' own temperatures, from the power-supply class (tenths of a degree).
fn batteries(root: &Root) -> Vec<Temp> {
    let mut v = Vec::new();
    for n in root.list("/sys/class/power_supply") {
        let d = format!("/sys/class/power_supply/{n}");
        let kind = root.read_string(&format!("{d}/type")).unwrap_or_default().trim().to_string();
        if kind != "Battery" && kind != "UPS" {
            continue;
        }
        let tenth = |f: &str| root.read_string(&format!("{d}/{f}")).and_then(|s| s.trim().parse::<f64>().ok()).map(|x| x / 10.0);
        let Some(c) = tenth("temp").filter(|c| *c > -40.0 && *c < 150.0) else { continue };
        let read: Vec<(&str, f64, String)> = [("max", "temp_max"), ("alert", "temp_alert_max")].into_iter().filter_map(|(k, f)| tenth(f).filter(|x| plausible(*x)).map(|x| (k, x, f.to_string()))).collect();
        v.push(Temp { label: format!("{} {n}", if kind == "UPS" { "UPS" } else { "Battery" }), driver: "power_supply".into(), celsius: c, read: read.iter().map(|r| (r.2.clone(), r.1)).collect(), limits: thresholds("battery", &read), zone: None, highest: None });
    }
    v
}

/// The number before " C" in an nvidia-smi value ("45 C"); None for "N/A".
fn deg_c(v: &str) -> Option<f64> {
    v.trim().strip_suffix('C').and_then(|x| x.trim().parse::<f64>().ok())
}

/// `nvidia-smi -q -d TEMPERATURE`: one reading per GPU (and its memory, where the GPU gives
/// the memory a limit), with the limits the driver reports.
pub fn parse_nvidia(out: &str) -> Vec<Temp> {
    let mut gpus: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for l in out.lines() {
        // a GPU's section starts at the margin with its PCI address: "GPU 00000000:01:00.0"
        if let Some(addr) = l.strip_prefix("GPU ").filter(|a| a.contains(':') && !a.contains(" : ")) {
            let a = addr.trim();
            let short = a.split_once(':').filter(|(dom, _)| dom.chars().all(|c| c == '0')).map_or(a, |(_, r)| r);
            gpus.push((short.to_string(), Vec::new()));
        } else if let (Some(g), Some((k, v))) = (gpus.last_mut(), l.split_once(" : ")) {
            g.1.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut v = Vec::new();
    for (addr, kv) in gpus {
        let get = |k: &str| kv.iter().find(|(x, _)| x == k).and_then(|(_, v)| deg_c(v));
        if let Some(c) = get("GPU Current Temp") {
            let read: Vec<(&str, f64, String)> = [("target", "GPU Target Temperature"), ("maxop", "GPU Max Operating Temp"), ("slowdown", "GPU Slowdown Temp"), ("shutdown", "GPU Shutdown Temp")].into_iter().filter_map(|(k, f)| get(f).filter(|x| plausible(*x)).map(|x| (k, x, f.to_string()))).collect();
            v.push(Temp { label: format!("NVIDIA GPU {addr}"), driver: "nvidia-smi".into(), celsius: c, read: read.iter().map(|r| (r.2.clone(), r.1)).collect(), limits: thresholds("nvidia-smi", &read), zone: None, highest: None });
        }
        if let (Some(c), Some(m)) = (get("Memory Current Temp"), get("Memory Max Operating Temp").filter(|x| plausible(*x))) {
            let read = vec![("maxop", m, "Memory Max Operating Temp".to_string())];
            v.push(Temp { label: format!("NVIDIA GPU {addr} memory"), driver: "nvidia-smi".into(), celsius: c, read: vec![("Memory Max Operating Temp".into(), m)], limits: thresholds("nvidia-smi", &read), zone: None, highest: None });
        }
    }
    v
}

/// `ipmitool -c sensor`: the BMC's temperature sensors (units "degrees C") with the upper
/// thresholds it sets. The columns: name, reading, units, status, lnr, lc, lnc, unc, uc, unr;
/// "na" where a threshold isn't set.
pub fn parse_ipmi(out: &str) -> Vec<Temp> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(',').map(str::trim).collect();
            if f.len() < 10 || f[2] != "degrees C" {
                return None;
            }
            let c = f[1].parse::<f64>().ok()?;
            let read: Vec<(&str, f64, String)> = [("unc", 7, "upper non-critical"), ("uc", 8, "upper critical"), ("unr", 9, "upper non-recoverable")].into_iter().filter_map(|(k, i, what)| f[i].parse::<f64>().ok().filter(|x| plausible(*x)).map(|x| (k, x, what.to_string()))).collect();
            Some(Temp { label: format!("BMC {}", f[0]), driver: "ipmi".into(), celsius: c, read: read.iter().map(|r| (r.2.clone(), r.1)).collect(), limits: thresholds("ipmi", &read), zone: None, highest: None })
        })
        .collect()
}

/// NVIDIA GPUs through nvidia-smi, where it is installed (the proprietary driver has no hwmon
/// sensor; amdgpu, nouveau and i915 do).
pub fn gpu_temps() -> Vec<Temp> {
    if !crate::util::which("nvidia-smi") {
        return Vec::new();
    }
    let o = crate::util::run_timeout(&["nvidia-smi", "-q", "-d", "TEMPERATURE"], std::time::Duration::from_secs(10));
    if o.code == 0 { parse_nvidia(&o.out) } else { Vec::new() }
}

/// The BMC's device nodes (the ipmi_devintf module, with ipmi_si talking to the BMC).
const IPMI_DEVS: [&str; 3] = ["/dev/ipmi0", "/dev/ipmi/0", "/dev/ipmidev/0"];

/// The BMC's temperature sensors through ipmitool, as root where the BMC's device exists.
pub fn ipmi_temps(root: &Root) -> Vec<Temp> {
    if !crate::util::is_root() || !crate::util::which("ipmitool") || !IPMI_DEVS.iter().any(|p| root.exists(p)) {
        return Vec::new();
    }
    parse_ipmi(&crate::util::run_timeout(&["ipmitool", "-c", "sensor"], std::time::Duration::from_secs(30)).out)
}

/// The sensors read through commands, slower than sysfs: GPUs and the BMC, both at once.
pub fn command_temps(root: &Root) -> Vec<Temp> {
    std::thread::scope(|s| {
        let g = s.spawn(gpu_temps);
        let mut v = ipmi_temps(root);
        v.extend(g.join().unwrap_or_default());
        v
    })
}

/// The drives SMART read that have no hwmon sensor of their own (nvme, drivetemp) in `have`;
/// a sleeping drive isn't read, so it has none.
pub fn smart_temps(drives: &[crate::sys::smart::Drive], have: &[Temp]) -> Vec<Temp> {
    drives
        .iter()
        .filter_map(|d| {
            let c = d.celsius.filter(|_| !d.asleep)?;
            if have.iter().any(|t| (t.driver == "nvme" && t.label.split(' ').next() == Some(d.name.as_str())) || (t.driver == "drivetemp" && t.label == d.name)) {
                return None;
            }
            let rule = match d.protocol.as_str() {
                "NVMe" => "smart-nvme",
                "SCSI" => "smart-scsi",
                _ if d.rotation == Some(0) => "smart-ssd",
                _ => "smart-hdd",
            };
            let read: Vec<(&str, f64, String)> = d
                .temp_limits
                .iter()
                .filter_map(|(k, x)| {
                    let lvl = match k.as_str() {
                        "op_limit_max" => "max",
                        "limit_max" | "critical_limit_max" | "drive_trip" => "crit",
                        _ => return None,
                    };
                    plausible(*x).then(|| (lvl, *x, format!("temperature.{k}")))
                })
                .collect();
            Some(Temp { label: d.name.clone(), driver: "smartctl".into(), celsius: c, read: read.iter().map(|r| (r.2.clone(), r.1)).collect(), limits: thresholds(rule, &read), zone: None, highest: d.highest })
        })
        .collect()
}

/// Every temperature at once, for the readers that run once (`ctrlpanel temps`, Troubleshoot,
/// the report): sysfs, the GPUs and the BMC, and the drives with no sensor of their own (SMART,
/// as root), with the drives as SMART read them. Commands run only on the real system.
pub fn everything(root: &Root) -> (Vec<Temp>, Vec<crate::sys::smart::Drive>) {
    let mut t = temps(root);
    if !root.is_real() {
        return (t, Vec::new());
    }
    let (drives, cmd) = std::thread::scope(|s| {
        let d = s.spawn(crate::sys::smart::scan);
        let c = command_temps(root);
        (d.join().unwrap_or_default(), c)
    });
    let st = smart_temps(&drives, &t);
    t.extend(cmd);
    t.extend(st);
    sort(&mut t);
    (t, drives)
}

/// What would read more sensors here, in words: SATA drives with no live sensor (drivetemp),
/// and a PC whose motherboard sensor chip has no driver loaded (no fan readings, no BMC).
pub fn hints(root: &Root, temps: &[Temp]) -> Vec<String> {
    let mut v = Vec::new();
    let mut blocks = root.list("/sys/block");
    blocks.sort_by(|a, b| crate::ui::natural(a, b));
    let sata: Vec<String> = blocks.into_iter().filter(|b| b.starts_with("sd") && root.read_string(&format!("/sys/block/{b}/device/vendor")).is_some_and(|x| x.trim() == "ATA")).filter(|b| !temps.iter().any(|t| t.driver == "drivetemp" && &t.label == b)).collect();
    if !sata.is_empty() && !root.exists("/sys/module/drivetemp") {
        let rel = crate::sys::modules::release(root);
        let has = crate::sys::modules::module_dir(root, &rel).is_some_and(|d| root.read_string(&format!("{d}/modules.dep")).is_some_and(|s| s.lines().any(|l| l.split(':').next().is_some_and(|m| m.ends_with("/drivetemp.ko") || m.contains("/drivetemp.ko.")))));
        if has {
            v.push(format!("{}: no live temperature sensor. The drivetemp module reads each SATA drive's own (`ctrlpanel modules add drivetemp`, or Storage › Disk health: d); on some drives a read resets the spin-down timer (drivetemp.rst).", sata.join(", ")));
        } else if !temps.iter().any(|t| t.driver == "smartctl") {
            v.push(format!("{}: no temperature sensor, and this kernel has no drivetemp module; smartctl (smartmontools, as root) reads the drives' own.", sata.join(", ")));
        }
    }
    let bare = root.read_string("/proc/cpuinfo").is_some_and(|c| !c.lines().any(|l| l.starts_with("flags") && l.split_whitespace().any(|w| w == "hypervisor")));
    let board = root.exists("/sys/class/dmi/id/board_vendor");
    let fans = root.list("/sys/class/hwmon").iter().any(|h| root.list(&format!("/sys/class/hwmon/{h}")).iter().any(|f| f.starts_with("fan") && f.ends_with("_input")));
    if bare && board && !fans && !IPMI_DEVS.iter().any(|p| root.exists(p)) {
        v.push("No fan or motherboard sensor is read: the board's sensor chip has no driver loaded. sensors-detect (lm-sensors) finds the chip and names its module (nct6775 for Nuvoton chips, it87 for ITE).".into());
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::startup::testutil::tree;

    /// The levels as (level, degrees, assumed), for comparing.
    fn lv(t: &[Limit]) -> Vec<(Heat, f64, bool)> {
        t.iter().map(|l| (l.level, l.celsius, l.assumed)).collect()
    }

    /// A CPU package and core, an NVMe drive and a SATA drive through drivetemp, with their
    /// limits and the device names their labels come from.
    #[test]
    fn hwmon_sensors() {
        let root = tree(
            "hwmon",
            &[
                ("/sys/class/hwmon/hwmon0/name", "coretemp\n"),
                ("/sys/class/hwmon/hwmon0/temp1_input", "54000\n"),
                ("/sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n"),
                ("/sys/class/hwmon/hwmon0/temp1_max", "100000\n"),
                ("/sys/class/hwmon/hwmon0/temp1_crit", "100000\n"),
                ("/sys/class/hwmon/hwmon0/temp2_input", "51000\n"),
                ("/sys/class/hwmon/hwmon0/temp2_label", "Core 0\n"),
                ("/sys/class/hwmon/hwmon0/temp2_max", "90000\n"),
                ("/sys/class/hwmon/hwmon0/temp2_crit", "100000\n"),
                ("/sys/class/hwmon/hwmon1/name", "nvme\n"),
                ("/sys/class/hwmon/hwmon1/temp1_input", "71850\n"),
                ("/sys/class/hwmon/hwmon1/temp1_label", "Composite\n"),
                ("/sys/class/hwmon/hwmon1/temp1_max", "70850\n"),
                ("/sys/class/hwmon/hwmon1/temp1_min", "-273150\n"),
                ("/sys/class/hwmon/hwmon1/temp1_crit", "84850\n"),
                // a secondary sensor with its threshold unset: 65535 K
                ("/sys/class/hwmon/hwmon1/temp2_input", "60850\n"),
                ("/sys/class/hwmon/hwmon1/temp2_label", "Sensor 1\n"),
                ("/sys/class/hwmon/hwmon1/temp2_max", "65261850\n"),
                ("/sys/class/hwmon/hwmon2/name", "drivetemp\n"),
                ("/sys/class/hwmon/hwmon2/temp1_input", "38000\n"),
                ("/sys/class/hwmon/hwmon2/temp1_highest", "47000\n"),
                ("/sys/class/hwmon/hwmon3/name", "drivetemp\n"),
                ("/sys/class/hwmon/hwmon3/temp1_input", "57000\n"),
                ("/sys/class/hwmon/hwmon3/temp1_max", "60000\n"),
                ("/sys/class/hwmon/hwmon3/temp1_crit", "70000\n"),
                ("/sys/devices/scsi/0:0:0:0/block/sda/size", "1\n"),
                ("/sys/devices/scsi/1:0:0:0/block/sdb/size", "1\n"),
                ("/sys/devices/nvme/nvme0/x", ""),
            ],
        );
        std::os::unix::fs::symlink(root.p("/sys/devices/nvme/nvme0"), root.p("/sys/class/hwmon/hwmon1/device")).unwrap();
        std::os::unix::fs::symlink(root.p("/sys/devices/scsi/0:0:0:0"), root.p("/sys/class/hwmon/hwmon2/device")).unwrap();
        std::os::unix::fs::symlink(root.p("/sys/devices/scsi/1:0:0:0"), root.p("/sys/class/hwmon/hwmon3/device")).unwrap();
        let t = temps(&root);
        let got: Vec<(&str, f64, Heat)> = t.iter().map(|x| (x.label.as_str(), x.celsius, x.level())).collect();
        assert_eq!(got, [("CPU Core 0", 51.0, Heat::Good), ("CPU package", 54.0, Heat::Good), ("nvme0 Composite", 71.85, Heat::Hot), ("nvme0 Sensor 1", 60.85, Heat::Good), ("sda", 38.0, Heat::Good), ("sdb", 57.0, Heat::Warm)]);
        // coretemp: max equal to crit is one limit, TjMax; warm 10 under it, ctrlpanel's
        assert_eq!(lv(&t[1].limits), [(Heat::Warm, 90.0, true), (Heat::Critical, 100.0, false)]);
        assert!(t[1].limits[1].source.starts_with("TjMax") && t[1].limits[1].source.ends_with("(temp1_crit)"), "{:?}", t[1].limits);
        // a core with Tcontrol under TjMax
        assert_eq!(lv(&t[0].limits), [(Heat::Warm, 80.0, true), (Heat::Hot, 90.0, false), (Heat::Critical, 100.0, false)]);
        // NVMe: over its threshold, so hot, with the limit it passed and the next one
        assert_eq!(lv(&t[2].limits), [(Heat::Warm, 70.85 - 10.0, true), (Heat::Hot, 70.85, false), (Heat::Critical, 84.85, false)]);
        assert_eq!(t[2].passed().map(|l| l.celsius), Some(70.85));
        assert_eq!(t[2].next().map(|l| l.level), Some(Heat::Critical));
        // the unset secondary threshold is no limit: ctrlpanel's defaults, said so
        assert!(t[3].limits.iter().all(|l| l.assumed) && t[3].read.is_empty());
        // a SATA drive with no SCT limits: the drive manuals' 60 °C, and the highest it remembers
        assert_eq!(lv(&t[4].limits), [(Heat::Warm, 50.0, true), (Heat::Hot, 60.0, true)]);
        assert_eq!(t[4].highest, Some(47.0));
        // with them: the drive's own
        assert_eq!(lv(&t[5].limits), [(Heat::Warm, 50.0, true), (Heat::Hot, 60.0, false), (Heat::Critical, 70.0, false)]);
        assert!((t[5].scale() - 70.0).abs() < 1e-9);
    }

    /// Each driver's limits read the way it documents them, and the generic reading of max,
    /// crit and emergency.
    #[test]
    fn per_driver_limits() {
        let r = |v: &[(&'static str, f64)]| v.iter().map(|(k, c)| (*k, *c, format!("temp1_{k}"))).collect::<Vec<_>>();
        // k10temp before Zen: Tctl max 70 is where cooling peaks, crit is HTC (throttling)
        assert_eq!(lv(&thresholds("k10temp", &r(&[("max", 70.0), ("crit", 90.0)]))), [(Heat::Warm, 70.0, false), (Heat::Hot, 90.0, false)]);
        // Zen: no limits from the driver; AMD's Tjmax
        let zen = thresholds("k10temp", &[]);
        assert_eq!(lv(&zen), [(Heat::Warm, 85.0, true), (Heat::Hot, 95.0, true)]);
        assert!(zen[1].source.contains("Tjmax"));
        // amdgpu: crit and emergency, no max: hot and critical
        assert_eq!(lv(&thresholds("amdgpu", &r(&[("crit", 100.0), ("emergency", 105.0)]))), [(Heat::Warm, 90.0, true), (Heat::Hot, 100.0, false), (Heat::Critical, 105.0, false)]);
        // three limits: warm, hot, critical, all the chip's
        assert_eq!(lv(&thresholds("it8721", &r(&[("max", 70.0), ("crit", 85.0), ("emergency", 95.0)]))), [(Heat::Warm, 70.0, false), (Heat::Hot, 85.0, false), (Heat::Critical, 95.0, false)]);
        // one: crit alone is critical, max alone is hot
        assert_eq!(lv(&thresholds("pch_cannonlake", &r(&[("crit", 105.0)]))), [(Heat::Warm, 95.0, true), (Heat::Critical, 105.0, false)]);
        assert_eq!(lv(&thresholds("lm75", &r(&[("max", 80.0)]))), [(Heat::Warm, 70.0, true), (Heat::Hot, 80.0, false)]);
        // nothing usable (0 is "none"): ctrlpanel's defaults
        assert_eq!(lv(&thresholds("nct6775", &r(&[("max", 0.0)]))), [(Heat::Warm, 70.0, true), (Heat::Hot, 80.0, true), (Heat::Critical, 95.0, true)]);
        // a zone's passive trip under the sensor's max wins hot; its critical trip's meaning is shown
        let z = thresholds("acpitz", &[("crit", 105.0, "temp1_crit".into()), ("critical", 105.0, "thermal_zone0 trip_point_0".into()), ("hot", 95.0, "thermal_zone0 trip_point_1".into()), ("passive", 85.0, "thermal_zone0 trip_point_2".into())]);
        assert_eq!(lv(&z), [(Heat::Warm, 75.0, true), (Heat::Hot, 85.0, false), (Heat::Critical, 105.0, false)]);
        assert!(z[1].source.contains("passive trip point") && z[2].source.contains("shuts the machine down"), "{z:?}");
    }

    /// Thermal zones: matched to their hwmon reading (tempK for the Kth zone of a type) for their
    /// trip points; zones with no hwmon reading listed on their own; x86_pkg_temp skipped where
    /// coretemp reads the same sensor; active trips (fans) are not limits.
    #[test]
    fn thermal_zones() {
        let mut files = vec![
            ("/sys/class/hwmon/hwmon0/name", "acpitz\n"),
            ("/sys/class/hwmon/hwmon0/temp1_input", "45000\n"),
            ("/sys/class/hwmon/hwmon0/temp1_crit", "105000\n"),
            ("/sys/class/hwmon/hwmon0/temp2_input", "88000\n"),
            ("/sys/class/hwmon/hwmon0/temp2_crit", "100000\n"),
            ("/sys/class/hwmon/hwmon1/name", "coretemp\n"),
            ("/sys/class/hwmon/hwmon1/temp1_input", "50000\n"),
            ("/sys/class/hwmon/hwmon1/temp1_label", "Package id 0\n"),
            ("/sys/class/hwmon/hwmon1/temp1_max", "100000\n"),
            ("/sys/class/hwmon/hwmon1/temp1_crit", "100000\n"),
        ];
        let zone = |n: u8, kind: &'static str, temp: &'static str, trips: &[(&'static str, &'static str)]| {
            let mut v: Vec<(String, String)> = vec![(format!("/sys/class/thermal/thermal_zone{n}/type"), format!("{kind}\n")), (format!("/sys/class/thermal/thermal_zone{n}/temp"), format!("{temp}\n"))];
            for (i, (k, c)) in trips.iter().enumerate() {
                v.push((format!("/sys/class/thermal/thermal_zone{n}/trip_point_{i}_type"), format!("{k}\n")));
                v.push((format!("/sys/class/thermal/thermal_zone{n}/trip_point_{i}_temp"), format!("{c}\n")));
            }
            v
        };
        let mut z: Vec<(String, String)> = Vec::new();
        z.extend(zone(0, "acpitz", "45000", &[("critical", "105000"), ("hot", "95000"), ("passive", "85000"), ("active", "60000")]));
        z.extend(zone(1, "acpitz", "88000", &[("critical", "100000"), ("passive", "85000")]));
        z.extend(zone(2, "x86_pkg_temp", "50000", &[("passive", "-274000"), ("passive", "0")]));
        z.extend(zone(3, "cpu-thermal", "70000", &[("passive", "75000"), ("critical", "90000")]));
        z.extend(zone(10, "gpu-thermal", "40000", &[]));
        for (p, c) in &z {
            files.push((p.as_str(), c.as_str()));
        }
        let root = tree("thermal", &files);
        let t = temps(&root);
        let find = |l: &str| t.iter().find(|x| x.label == l).unwrap_or_else(|| panic!("{l} in {:?}", t.iter().map(|x| &x.label).collect::<Vec<_>>()));
        assert!(!t.iter().any(|x| x.label.contains("x86_pkg_temp")), "the package sensor twice");
        let a1 = find("acpitz temp1");
        assert_eq!((a1.zone.as_deref(), a1.level()), (Some("thermal_zone0"), Heat::Good));
        assert_eq!(lv(&a1.limits), [(Heat::Warm, 75.0, true), (Heat::Hot, 85.0, false), (Heat::Critical, 105.0, false)]);
        // the fan's active trip is read as nothing
        assert!(!a1.read.iter().any(|r| r.0.contains("trip_point_3")), "{:?}", a1.read);
        let a2 = find("acpitz temp2");
        assert_eq!((a2.zone.as_deref(), a2.level()), (Some("thermal_zone1"), Heat::Hot));
        assert_eq!(lv(&a2.limits), [(Heat::Warm, 75.0, true), (Heat::Hot, 85.0, false), (Heat::Critical, 100.0, false)]);
        // an ARM board's zone with no hwmon: its trips, listed with the CPU
        let cpu = find("cpu-thermal");
        assert_eq!((cpu.driver.as_str(), cpu.level()), ("thermal", Heat::Warm));
        assert_eq!(lv(&cpu.limits), [(Heat::Warm, 65.0, true), (Heat::Hot, 75.0, false), (Heat::Critical, 90.0, false)]);
        assert!(t.iter().position(|x| x.label == "cpu-thermal") < t.iter().position(|x| x.label == "acpitz temp1"));
        // a zone with no trips: ctrlpanel's defaults
        assert!(find("gpu-thermal").limits.iter().all(|l| l.assumed));
        // without coretemp, x86_pkg_temp is the only package reading and is kept
        let mut files2: Vec<(&str, &str)> = Vec::new();
        let z2 = zone(2, "x86_pkg_temp", "50000", &[]);
        for (p, c) in &z2 {
            files2.push((p.as_str(), c.as_str()));
        }
        assert_eq!(temps(&tree("thermal2", &files2)).iter().map(|x| x.label.as_str()).collect::<Vec<_>>(), ["x86_pkg_temp"]);
    }

    /// Batteries from the power-supply class, their hwmon twin skipped; the limits a battery
    /// gives, or the Li-ion rules of thumb; mains adapters left out.
    #[test]
    fn batteries_read() {
        let root = tree(
            "battery",
            &[
                ("/sys/class/power_supply/BAT0/type", "Battery\n"),
                ("/sys/class/power_supply/BAT0/temp", "312\n"),
                ("/sys/class/power_supply/BAT0/temp_max", "500\n"),
                ("/sys/class/power_supply/BAT1/type", "Battery\n"),
                ("/sys/class/power_supply/BAT1/temp", "465\n"),
                ("/sys/class/power_supply/AC/type", "Mains\n"),
                ("/sys/class/power_supply/AC/temp", "300\n"),
                ("/sys/devices/x/power_supply/BAT0/type", "Battery\n"),
                ("/sys/class/hwmon/hwmon4/name", "BAT0\n"),
                ("/sys/class/hwmon/hwmon4/temp1_input", "31200\n"),
            ],
        );
        std::os::unix::fs::symlink(root.p("/sys/devices/x/power_supply/BAT0"), root.p("/sys/class/hwmon/hwmon4/device")).unwrap();
        let t = temps(&root);
        assert_eq!(t.iter().map(|x| (x.label.as_str(), x.celsius)).collect::<Vec<_>>(), [("Battery BAT0", 31.2), ("Battery BAT1", 46.5)]);
        assert_eq!(lv(&t[0].limits), [(Heat::Warm, 40.0, true), (Heat::Hot, 50.0, false)]);
        assert!(t[0].limits[1].source.contains("charging stops"));
        assert_eq!(lv(&t[1].limits), [(Heat::Warm, 45.0, true), (Heat::Hot, 60.0, true)]);
        assert_eq!(t[1].level(), Heat::Warm);
    }

    /// nvidia-smi: each GPU by its PCI address, warm at its target, hot at the lower of max
    /// operating and slowdown, critical at shutdown; memory only where it has a limit.
    #[test]
    fn nvidia() {
        let out = "==============NVSMI LOG==============\n\nTimestamp                                 : Sun Dec 13 00:40:00 2026\nDriver Version                            : 550.54.14\n\nAttached GPUs                             : 2\nGPU 00000000:01:00.0\n    Temperature\n        GPU Current Temp                  : 67 C\n        GPU T.Limit Temp                  : N/A\n        GPU Shutdown Temp                 : 98 C\n        GPU Slowdown Temp                 : 95 C\n        GPU Max Operating Temp            : 93 C\n        GPU Target Temperature            : 83 C\n        Memory Current Temp               : N/A\n        Memory Max Operating Temp         : N/A\n\nGPU 00000000:41:00.0\n    Temperature\n        GPU Current Temp                  : 85 C\n        GPU Shutdown Temp                 : 90 C\n        GPU Slowdown Temp                 : 87 C\n        GPU Max Operating Temp            : 83 C\n        GPU Target Temperature            : N/A\n        Memory Current Temp               : 80 C\n        Memory Max Operating Temp         : 95 C\n";
        let t = parse_nvidia(out);
        assert_eq!(t.iter().map(|x| (x.label.as_str(), x.celsius, x.level())).collect::<Vec<_>>(), [("NVIDIA GPU 01:00.0", 67.0, Heat::Good), ("NVIDIA GPU 41:00.0", 85.0, Heat::Hot), ("NVIDIA GPU 41:00.0 memory", 80.0, Heat::Good)]);
        assert_eq!(lv(&t[0].limits), [(Heat::Warm, 83.0, false), (Heat::Hot, 93.0, false), (Heat::Critical, 98.0, false)]);
        assert_eq!(lv(&t[1].limits), [(Heat::Warm, 73.0, true), (Heat::Hot, 83.0, false), (Heat::Critical, 90.0, false)]);
        assert_eq!(lv(&t[2].limits), [(Heat::Warm, 85.0, true), (Heat::Hot, 95.0, false)]);
        assert!(parse_nvidia("No devices were found\n").is_empty());
    }

    /// ipmitool's CSV: temperature sensors only, a reading of na skipped, hot at upper
    /// non-critical, critical at upper critical (non-recoverable where no critical is set).
    #[test]
    fn ipmi() {
        let out = "CPU1 Temp,38.000,degrees C,ok,0.000,0.000,5.000,85.000,90.000,90.000\nSystem Temp,30.000,degrees C,ok,-9.000,-7.000,-5.000,80.000,85.000,90.000\nPeripheral Temp,na,degrees C,na,na,na,na,na,na,na\nFAN1,3400.000,RPM,ok,300.000,500.000,700.000,25300.000,25400.000,25500.000\nInlet Temp,24.000,degrees C,ok,na,-7.000,3.000,na,na,42.000\nDIMMA1 Temp,91.000,degrees C,cr,na,na,na,na,90.000,na\n";
        let t = parse_ipmi(out);
        assert_eq!(t.iter().map(|x| (x.label.as_str(), x.level())).collect::<Vec<_>>(), [("BMC CPU1 Temp", Heat::Good), ("BMC System Temp", Heat::Good), ("BMC Inlet Temp", Heat::Good), ("BMC DIMMA1 Temp", Heat::Critical)]);
        assert_eq!(lv(&t[0].limits), [(Heat::Warm, 75.0, true), (Heat::Hot, 85.0, false), (Heat::Critical, 90.0, false)]);
        assert_eq!(lv(&t[2].limits), [(Heat::Warm, 32.0, true), (Heat::Critical, 42.0, false)]);
        assert!(t[2].limits[1].source.contains("non-recoverable"));
    }

    /// SMART temperatures for the drives with no hwmon sensor, with the limits each protocol
    /// reports; a covered drive and a sleeping one are left out.
    #[test]
    fn smart_drive_temps() {
        use crate::sys::smart::Drive;
        let d = |name: &str, proto: &str, rot: Option<u64>, c: f64, lim: &[(&str, f64)], asleep: bool| Drive { name: name.into(), protocol: proto.into(), rotation: rot, celsius: Some(c), temp_limits: lim.iter().map(|(k, x)| (k.to_string(), *x)).collect(), asleep, ..Default::default() };
        let drives = [
            d("sda", "ATA", Some(7200), 41.0, &[("op_limit_max", 60.0), ("limit_max", 70.0)], false),
            d("sdb", "ATA", Some(7200), 38.0, &[], false),
            d("sdc", "ATA", Some(0), 66.0, &[], false),
            d("sdd", "ATA", Some(5400), 30.0, &[], true),
            d("nvme0", "NVMe", Some(0), 50.0, &[("op_limit_max", 82.0), ("critical_limit_max", 85.0)], false),
            d("nvme1", "NVMe", Some(0), 83.0, &[("op_limit_max", 82.0), ("critical_limit_max", 85.0)], false),
            d("sde", "SCSI", Some(10000), 40.0, &[("drive_trip", 65.0)], false),
        ];
        let have = |label: &str, driver: &str| Temp { label: label.into(), driver: driver.into(), celsius: 40.0, read: vec![], limits: vec![], zone: None, highest: None };
        let t = smart_temps(&drives, &[have("sdb", "drivetemp"), have("nvme0 Composite", "nvme")]);
        assert_eq!(t.iter().map(|x| (x.label.as_str(), x.level())).collect::<Vec<_>>(), [("sda", Heat::Good), ("sdc", Heat::Warm), ("nvme1", Heat::Hot), ("sde", Heat::Good)]);
        assert_eq!(lv(&t[0].limits), [(Heat::Warm, 50.0, true), (Heat::Hot, 60.0, false), (Heat::Critical, 70.0, false)]);
        assert_eq!(lv(&t[1].limits), [(Heat::Warm, 60.0, true), (Heat::Hot, 70.0, true)]);
        assert!(t[2].limits[1].source.starts_with("WCTEMP"));
        assert_eq!(lv(&t[3].limits), [(Heat::Warm, 55.0, true), (Heat::Critical, 65.0, false)]);
    }

    /// The hints: SATA drives with no drivetemp sensor where the module exists, and a bare-metal
    /// PC with no fan readings and no BMC; neither in a VM or with a sensor chip loaded.
    #[test]
    fn sensor_hints() {
        let base = [
            ("/sys/block/sda/device/vendor", "ATA     \n"),
            ("/sys/block/sdb/device/vendor", "ATA     \n"),
            ("/sys/block/sdc/device/vendor", "SEAGATE \n"),
            ("/proc/sys/kernel/osrelease", "6.8.0-1\n"),
            ("/lib/modules/6.8.0-1/modules.dep", "kernel/drivers/hwmon/drivetemp.ko.zst:\nkernel/drivers/hwmon/nct6775.ko.zst: kernel/drivers/hwmon/nct6775-core.ko.zst\n"),
            ("/proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu vme de pse\n"),
            ("/sys/class/dmi/id/board_vendor", "ASUSTeK COMPUTER INC.\n"),
        ];
        let sdb = Temp { label: "sdb".into(), driver: "drivetemp".into(), celsius: 40.0, read: vec![], limits: vec![], zone: None, highest: None };
        let h = hints(&tree("hints", &base), std::slice::from_ref(&sdb));
        assert_eq!(h.len(), 2, "{h:?}");
        assert!(h[0].starts_with("sda: no live temperature sensor. The drivetemp module"), "{h:?}");
        assert!(h[1].contains("sensors-detect"));
        // a VM, with drivetemp loaded: nothing
        let mut vm: Vec<(&str, &str)> = base.iter().filter(|(p, _)| *p != "/proc/cpuinfo").copied().collect();
        vm.push(("/proc/cpuinfo", "flags\t\t: fpu vme hypervisor\n"));
        vm.push(("/sys/module/drivetemp/refcnt", "0\n"));
        assert!(hints(&tree("hints-vm", &vm), &[]).is_empty());
        // a sensor chip with fans: no board hint
        let mut chip: Vec<(&str, &str)> = base.to_vec();
        chip.push(("/sys/class/hwmon/hwmon2/fan1_input", "900\n"));
        assert_eq!(hints(&tree("hints-chip", &chip), &[sdb]).len(), 1);
    }
}
