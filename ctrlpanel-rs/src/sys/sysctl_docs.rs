// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! A line on what each kernel parameter does, and where it is documented: 636 keys from the
//! kernel's sysctl documentation (admin-guide/sysctl, networking/ip-sysctl, nf_conntrack,
//! Yama), written for ctrlpanel in its own words (the kernel's text is GPL-2.0). Per-interface
//! keys are listed once with `*` for the interface (net.ipv4.conf.*.rp_filter).

use std::collections::HashMap;
use std::sync::OnceLock;

/// `KEY<TAB>DESCRIPTION<TAB>URL` lines, sorted by key.
const DATA: &str = include_str!("../data/sysctl-descriptions.tsv");

/// The descriptions by exact key, and the wildcard entries (prefix, suffix, text) in order.
type Table = (HashMap<&'static str, (&'static str, &'static str)>, Vec<(&'static str, &'static str, &'static str)>);

/// The parsed table, built on first use.
fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| {
        let mut exact = HashMap::new();
        let mut wild = Vec::new();
        for line in DATA.lines() {
            let mut f = line.splitn(3, '\t');
            let (Some(k), Some(d), Some(u)) = (f.next(), f.next(), f.next()) else { continue };
            if k.contains('*') {
                wild.push((k, d, u));
            } else {
                exact.insert(k, (d, u));
            }
        }
        (exact, wild)
    })
}

/// Whether `key` matches `pattern`, a `*` standing for one dot-separated part.
fn matches(pattern: &str, key: &str) -> bool {
    let (p, k): (Vec<&str>, Vec<&str>) = (pattern.split('.').collect(), key.split('.').collect());
    p.len() == k.len() && p.iter().zip(&k).all(|(a, b)| *a == "*" || a == b)
}

/// What `key` (dotted, as /proc/sys names it) does and the documentation page, if known.
pub fn describe(key: &str) -> Option<(&'static str, &'static str)> {
    let (exact, wild) = table();
    exact.get(key).copied().or_else(|| wild.iter().find(|(p, _, _)| matches(p, key)).map(|(_, d, u)| (*d, *u)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_is_well_formed_and_found() {
        let mut keys = std::collections::BTreeSet::new();
        for line in DATA.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 3, "{line}");
            assert!(keys.insert(f[0]), "duplicate {}", f[0]);
            assert!(!f[1].is_empty() && f[1].chars().count() <= 90, "{line}");
            assert!(f[2].starts_with("https://docs.kernel.org/"), "{line}");
            assert!(!f[1].contains('\u{2014}') && !f[1].contains('\u{2013}'), "no dashes: {line}");
        }
        assert!(keys.len() > 600);
        assert!(describe("vm.swappiness").is_some());
        // a per-interface key through its * entry; not a key with more parts
        assert!(describe("net.ipv4.conf.eth0.rp_filter").is_some());
        assert_eq!(describe("net.ipv4.conf.eth0.rp_filter"), describe("net.ipv4.conf.all.rp_filter"));
        assert!(describe("no.such.key").is_none());
    }
}
