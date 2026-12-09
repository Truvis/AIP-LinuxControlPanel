// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Hardware health for the Dashboard: temperatures from the kernel's hwmon sensors (CPU
//! packages and cores, NVMe drives, SATA drives through the drivetemp driver, chipsets), and
//! SMART health from smartctl where it is installed.
//!
//! | Source | What it says | Reference |
//! |---|---|---|
//! | /sys/class/hwmon/hwmonN/name | the driver: coretemp, k10temp, nvme, drivetemp, acpitz... | Documentation/hwmon/sysfs-interface.rst |
//! | tempN_input, tempN_label, tempN_max, tempN_crit | millidegrees Celsius; the sensor's label and its limits | same |
//! | hwmonN/device | the device the sensor belongs to (an NVMe controller, a SCSI disk) | same |
//! | `smartctl -j -H -A /dev/X` | smart_status.passed, temperature.current, model_name | smartctl(8), JSON output |

use serde::Serialize;
use serde_json::Value;

use crate::fsys::Root;

/// One temperature reading.
#[derive(Clone, Debug, Serialize)]
pub struct Temp {
    /// What it measures: "CPU package", "nvme0 Composite", "sda".
    pub label: String,
    /// The hwmon driver.
    pub driver: String,
    /// Degrees Celsius.
    pub celsius: f64,
    /// The temperature the sensor calls high, if it gives one.
    pub high: Option<f64>,
    /// The critical temperature, if it gives one.
    pub crit: Option<f64>,
}

impl Temp {
    /// How close to its limits: 0 fine, 1 at or over high (or 80 °C without limits), 2 at or
    /// over critical (or 95 °C).
    pub fn level(&self) -> u8 {
        let crit = self.crit.unwrap_or(95.0);
        let high = self.high.unwrap_or((crit - 10.0).min(80.0));
        if self.celsius >= crit {
            2
        } else if self.celsius >= high {
            1
        } else {
            0
        }
    }
}

/// A millidegree file as degrees; None when missing or not a number. 0 and negative limits
/// are what some drivers write for "none".
fn milli(root: &Root, path: &str) -> Option<f64> {
    root.read_string(path)?.trim().parse::<f64>().ok().map(|m| m / 1000.0)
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

/// Every temperature hwmon offers, CPU first, then drives, then the rest.
pub fn temps(root: &Root) -> Vec<Temp> {
    let mut v = Vec::new();
    for h in root.list("/sys/class/hwmon") {
        let hw = format!("/sys/class/hwmon/{h}");
        let driver = root.read_string(&format!("{hw}/name")).unwrap_or_default().trim().to_string();
        let dev = device_name(root, &hw);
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
            let lim = |s: &str| milli(root, &format!("{hw}/{base}_{s}")).filter(|x| *x > 0.0 && *x < 200.0);
            v.push(Temp { label, driver: driver.clone(), celsius: c, high: lim("max"), crit: lim("crit") });
        }
    }
    let rank = |t: &Temp| match t.driver.as_str() {
        "coretemp" | "k10temp" | "zenpower" => 0,
        "nvme" | "drivetemp" => 1,
        _ => 2,
    };
    v.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| crate::ui::natural(&a.label, &b.label)));
    v
}

/// One drive's SMART verdict.
#[derive(Clone, Debug, Serialize)]
pub struct Smart {
    /// The device: /dev/sda, /dev/nvme0.
    pub dev: String,
    /// Its model.
    pub model: String,
    /// The overall health self-assessment passed (None: not reported).
    pub passed: Option<bool>,
    /// The drive's own temperature.
    pub celsius: Option<f64>,
}

/// smartctl's JSON for one drive.
pub fn parse_smart(dev: &str, json: &str) -> Option<Smart> {
    let v: Value = serde_json::from_str(json).ok()?;
    Some(Smart {
        dev: dev.to_string(),
        model: v.get("model_name").and_then(Value::as_str).unwrap_or("").to_string(),
        passed: v.get("smart_status").and_then(|s| s.get("passed")).and_then(Value::as_bool),
        celsius: v.get("temperature").and_then(|t| t.get("current")).and_then(Value::as_f64),
    })
}

/// SMART health of every physical drive, when smartctl is installed and this runs as root
/// (it opens the devices). Partitions, loop, RAM and device-mapper devices are skipped.
pub fn smart() -> Vec<Smart> {
    if !crate::util::is_root() || !crate::util::which("smartctl") {
        return Vec::new();
    }
    let root = Root::default();
    root.list("/sys/block")
        .into_iter()
        .filter(|d| d.starts_with("sd") || d.starts_with("hd") || (d.starts_with("nvme") && d.contains('n')))
        .filter_map(|d| {
            // nvme0n1 → the controller nvme0, which SMART reports on
            let dev = if d.starts_with("nvme") { format!("/dev/{}", d.split('n').take(2).collect::<Vec<_>>().join("n")) } else { format!("/dev/{d}") };
            let o = crate::util::run_timeout(&["smartctl", "-j", "-H", "-A", &dev], std::time::Duration::from_secs(10));
            parse_smart(&dev, &o.out)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::startup::testutil::tree;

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
                ("/sys/class/hwmon/hwmon1/name", "nvme\n"),
                ("/sys/class/hwmon/hwmon1/temp1_input", "71850\n"),
                ("/sys/class/hwmon/hwmon1/temp1_label", "Composite\n"),
                ("/sys/class/hwmon/hwmon1/temp1_max", "70850\n"),
                ("/sys/class/hwmon/hwmon1/temp1_crit", "84850\n"),
                ("/sys/class/hwmon/hwmon2/name", "drivetemp\n"),
                ("/sys/class/hwmon/hwmon2/temp1_input", "38000\n"),
                ("/sys/devices/scsi/0:0:0:0/block/sda/size", "1\n"),
                ("/sys/devices/nvme/nvme0/x", ""),
            ],
        );
        std::os::unix::fs::symlink(root.p("/sys/devices/nvme/nvme0"), root.p("/sys/class/hwmon/hwmon1/device")).unwrap();
        std::os::unix::fs::symlink(root.p("/sys/devices/scsi/0:0:0:0"), root.p("/sys/class/hwmon/hwmon2/device")).unwrap();
        let t = temps(&root);
        let got: Vec<(String, f64, u8)> = t.iter().map(|x| (x.label.clone(), x.celsius, x.level())).collect();
        assert_eq!(got, [("CPU Core 0".to_string(), 51.0, 0), ("CPU package".to_string(), 54.0, 0), ("nvme0 Composite".to_string(), 71.85, 1), ("sda".to_string(), 38.0, 0)]);
        assert_eq!(t[2].crit, Some(84.85));
    }

    /// smartctl's JSON: model, the health verdict and the temperature.
    #[test]
    fn smartctl_json() {
        let s = parse_smart("/dev/sda", r#"{"model_name":"Samsung SSD 870","smart_status":{"passed":true},"temperature":{"current":33}}"#).unwrap();
        assert_eq!((s.model.as_str(), s.passed, s.celsius), ("Samsung SSD 870", Some(true), Some(33.0)));
        assert!(parse_smart("/dev/sdb", "not json").is_none());
    }
}
