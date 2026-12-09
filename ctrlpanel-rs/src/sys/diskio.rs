// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Disk I/O and system activity counters, for the Dashboard's rates: bytes read and written per
//! disk and how busy each is, and context switches, process creation and the run queue.
//!
//! | What | Read from | Reference |
//! |---|---|---|
//! | per-disk reads, writes, time busy | /proc/diskstats: the counters after the device name numbered as iostats.rst does, 3 (sectors read), 7 (sectors written) and 10 (ms doing I/O); a sector is 512 bytes there whatever the device's own size | kernel admin-guide/iostats.rst |
//! | whole disks, not partitions | the names in /sys/block | sysfs-block ABI |
//! | context switches, forks, run queue | /proc/stat: ctxt, processes, procs_running, procs_blocked | proc(5) |

use std::collections::HashMap;

/// One disk's counters (totals since boot).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DiskCounters {
    /// Bytes read.
    pub read: u64,
    /// Bytes written.
    pub written: u64,
    /// Milliseconds the disk had I/O in flight (its busy time).
    pub busy_ms: u64,
}

/// /proc/diskstats as counters per device name, for the names in `whole` (whole disks).
pub fn parse_diskstats(text: &str, whole: &dyn Fn(&str) -> bool) -> HashMap<String, DiskCounters> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // major minor name, then the counters: iostats.rst's counter N is f[N + 2]
            if f.len() < 13 || !whole(f[2]) {
                return None;
            }
            let n = |i: usize| f[i].parse::<u64>().unwrap_or(0);
            Some((f[2].to_string(), DiskCounters { read: n(5) * 512, written: n(9) * 512, busy_ms: n(12) }))
        })
        .collect()
}

/// The disks worth showing: whole devices (in /sys/block), without loop, ram and zram devices
/// that have never done I/O.
pub fn read() -> HashMap<String, DiskCounters> {
    let whole = |n: &str| std::path::Path::new(&format!("/sys/block/{n}")).exists();
    let mut m = parse_diskstats(&crate::util::read("/proc/diskstats"), &whole);
    m.retain(|name, c| !(["loop", "ram", "zram"].iter().any(|p| name.starts_with(p)) && c.read == 0 && c.written == 0));
    m
}

/// /proc/stat's activity totals: (context switches, processes created, running now, blocked
/// on I/O now).
pub fn parse_stat(text: &str) -> (u64, u64, u64, u64) {
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    (get("ctxt "), get("processes "), get("procs_running "), get("procs_blocked "))
}

/// Read /proc/stat's activity totals.
pub fn activity() -> (u64, u64, u64, u64) {
    parse_stat(&crate::util::read("/proc/stat"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// diskstats in 512-byte sectors, whole disks only; /proc/stat's counters.
    #[test]
    fn parses() {
        let t = "   7       0 loop0 2479 0 115602 94 181 176 93432 18 0 104 128 4 0 819216 2 102 12\n 259       0 loop0p1 28 0 2080 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n 252       0 vda 100 0 2000 5 50 0 1000 7 0 300 12\n";
        let m = parse_diskstats(t, &|n| !n.ends_with("p1"));
        assert_eq!(m["loop0"], DiskCounters { read: 115_602 * 512, written: 93_432 * 512, busy_ms: 104 });
        assert_eq!(m["vda"].busy_ms, 300);
        assert!(!m.contains_key("loop0p1"));
        assert_eq!(parse_stat("cpu 1 2 3\nctxt 3791888\nbtime 1\nprocesses 36985\nprocs_running 1\nprocs_blocked 0\n"), (3_791_888, 36_985, 1, 0));
    }
}
