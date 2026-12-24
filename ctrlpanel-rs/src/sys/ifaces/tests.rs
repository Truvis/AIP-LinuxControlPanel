// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Interface discovery and plans for each tool, against temporary trees and scripted command
//! output. netplan staging needs the real netplan, so the netplan plans run in the e2e suite.
use super::*;
use crate::distro::Family;
use crate::fsys::Root;

/// A temporary root holding these files, unique to this test and process.
fn tree(tag: &str, files: &[(&str, &str)]) -> Root {
    let dir = std::env::temp_dir().join(format!("ctrlpanel-ifaces-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let root = Root(dir);
    for (p, c) in files {
        root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
    }
    root
}

/// Interface names as the kernel would list them.
fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The keep timer's script: the last argument of the plan's Guard step.
fn script(plan: &Plan) -> String {
    plan.steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last().cloned() } else { None }).unwrap_or_default()
}

/// Switching IPv6 on where it was off has the kernel make the link-local address before the wait for the
/// interface; anywhere else nothing is added. The script, run by sh on a file in /proc's place: the mode is
/// written twice where the address is missing, and it ends well where the mode stays off.
#[test]
fn ipv6_switched_on_again_gets_its_link_local_address() {
    let add = |mode: &str| {
        let root = tree(&format!("ll-{}", mode.trim()), &[("/proc/sys/net/ipv6/conf/eth0/addr_gen_mode", mode)]);
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let mut p = Plan::new("t", "t");
        p.after = vec![owned(&["netplan", "apply"]), owned(&["/lib/systemd/systemd-networkd-wait-online", "--interface=eth0:routable"])];
        link_local_again(&ctx, "eth0", &mut p);
        (root, p.after)
    };
    let (root, after) = add("1\n");
    assert!(after.len() == 3 && after[1][0] == "sh" && after[1][5] == "eth0", "{after:?}");
    let f = root.p("/proc/sys/net/ipv6/conf/eth0/addr_gen_mode");
    std::fs::write(&f, "0\n").unwrap();
    let mut argv = after[1].clone();
    argv[4] = f.to_string_lossy().into_owned();
    argv[5] = "no-such-interface".into();
    assert!(crate::util::run_owned(&argv).ok());
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "0\n", "the mode it had");
    assert_eq!(add("0\n").1.len(), 2, "on already");
    let _ = std::fs::remove_dir_all(&root.0);
}

/// The form's values: addresses with prefixes, IPv4 and IPv6 DNS, MTU bounds, and the
/// combinations that make no sense; plus the off-link gateway check.
#[test]
fn form_values_are_checked() {
    let c = Cfg::parse("static", "192.0.2.10/24, 192.0.2.11/24", "192.0.2.1", "192.0.2.53 2001:db8::53", "1400").unwrap();
    assert_eq!(c.addrs, ["192.0.2.10/24", "192.0.2.11/24"]);
    assert_eq!(c.dns, ["192.0.2.53", "2001:db8::53"]);
    assert_eq!(Cfg::parse("DHCP", "", "", "", "").unwrap(), Cfg { dhcp: true, ..Default::default() });
    for (m, a, g, d, mtu) in [("bogus", "", "", "", ""), ("static", "", "", "", ""), ("static", "192.0.2.10", "", "", ""), ("static", "192.0.2.10/33", "", "", ""), ("static", "192.0.2.10/24", "gw", "", ""), ("static", "192.0.2.10/24", "", "x", ""), ("static", "192.0.2.10/24", "", "", "9"), ("dhcp", "192.0.2.10/24", "", "", ""), ("dhcp", "", "192.0.2.1", "", "")] {
        assert!(Cfg::parse(m, a, g, d, mtu).is_err(), "{m} {a} {g} {d} {mtu}");
    }
    assert!(gateway_outside(&Cfg::parse("static", "203.0.113.5/32", "172.31.1.1", "", "").unwrap()));
    assert!(!gateway_outside(&c));
}

/// IPv6: keep by default, the mode words the tools use, static addresses with prefixes and a
/// gateway that may be link-local, and the combinations that make no sense.
#[test]
fn ipv6_values_are_checked() {
    let dhcp = Cfg::parse("dhcp", "", "", "", "").unwrap();
    assert_eq!(dhcp.clone().with_v6("", "", "").unwrap(), dhcp, "keep: IPv6 isn't touched");
    assert_eq!(dhcp.clone().with_v6("keep", "", "").unwrap().v6, "");
    assert_eq!(dhcp.clone().with_v6("Auto", "", "").unwrap().v6, "auto");
    assert_eq!(dhcp.clone().with_v6("disabled", "", "").unwrap().v6, "off");
    let s = dhcp.clone().with_v6("manual", "2001:db8::10/64, 2001:db8:1::10/64", "fe80::1").unwrap();
    assert_eq!((s.v6.as_str(), s.addrs6.clone(), s.gateway6.as_str()), ("static", vec!["2001:db8::10/64".to_string(), "2001:db8:1::10/64".into()], "fe80::1"));
    for (m, a, g) in [("bogus", "", ""), ("static", "", ""), ("static", "2001:db8::10", ""), ("static", "2001:db8::10/129", ""), ("static", "192.0.2.10/24", ""), ("static", "::/0", ""), ("static", "ff02::1/64", ""), ("static", "::1/128", ""), ("static", "2001:db8::10/64", "192.0.2.1"), ("auto", "2001:db8::10/64", ""), ("off", "", "fe80::1"), ("keep", "2001:db8::10/64", "")] {
        assert!(dhcp.clone().with_v6(m, a, g).is_err(), "{m} {a} {g}");
    }
    assert!(describe(&s).ends_with(", IPv6 2001:db8::10/64, 2001:db8:1::10/64 via fe80::1"), "{}", describe(&s));
}

/// nmcli's terse escapes: \: inside a field and \\ for a backslash.
#[test]
fn nmcli_terse_fields() {
    assert_eq!(terse(r"Wired connection 1:39a1:802-3-ethernet:eth0:/etc/NetworkManager/system-connections/a\:b.nmconnection"), ["Wired connection 1", "39a1", "802-3-ethernet", "eth0", "/etc/NetworkManager/system-connections/a:b.nmconnection"]);
    assert_eq!(terse(r"x\\y:"), [r"x\y", ""]);
}

/// `netplan get` output with an address carrying options, IPv6 next to IPv4, a default route
/// and another route, and a VLAN.
const NETPLAN_GET: &str = "network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    tnp0:\n      addresses:\n      - \"10.10.1.2/24\"\n      - \"2001:db8::2/64\"\n      - \"10.10.1.3/24\":\n          label: \"tnp0:1\"\n      nameservers:\n        addresses:\n        - 10.10.1.1\n        search: [lan]\n      dhcp4: false\n      mtu: 1400\n      routes:\n      - to: \"default\"\n        via: \"10.10.1.1\"\n      - metric: 50\n        to: \"10.20.0.0/16\"\n        via: \"10.10.1.9\"\n  vlans:\n    vlan10:\n      id: 10\n      link: tnp0\n";

/// The YAML subset parses netplan's output, and what goes back to `netplan set` keeps IPv6
/// addresses and other routes while replacing the default route.
#[test]
fn netplan_yaml_subset() {
    let y = yaml(NETPLAN_GET);
    let (kind, node) = netplan_node(&y, "tnp0").unwrap();
    assert_eq!(kind, "ethernets");
    let c = netplan_cfg(&node);
    assert_eq!(c, Cfg { dhcp: false, addrs: vec!["10.10.1.2/24".into(), "10.10.1.3/24".into()], gateway: "10.10.1.1".into(), dns: vec!["10.10.1.1".into()], mtu: "1400".into(), routes: Some(vec![Route { to: "10.20.0.0/16".into(), via: "10.10.1.9".into(), metric: Some(50) }]), ..Default::default() });
    assert_eq!(netplan_node(&y, "vlan10").unwrap().0, "vlans");
    assert_eq!(node.get("nameservers").unwrap().get("search"), Some(&Y::L(vec![Y::S("lan".into(), false)])));
    // what goes back to netplan set: IPv6 addresses and other routes survive, the default route is replaced
    let new = Cfg { dhcp: false, addrs: vec!["10.10.1.5/24".into()], gateway: "10.10.1.254".into(), ..Default::default() };
    let (addrs, routes) = netplan_values(&new, Some(&node)).unwrap();
    assert_eq!(addrs.flow(), r#"["10.10.1.5/24", "2001:db8::2/64"]"#);
    assert_eq!(routes.flow(), r#"[{to: "default", via: "10.10.1.254"}, {metric: 50, to: "10.20.0.0/16", via: "10.10.1.9"}]"#);
    assert_eq!(yaml("a: [x, \"y z\", {k: v}]\nb: 'q'  # c\n"), Y::M(vec![("a".into(), Y::L(vec![Y::S("x".into(), false), Y::S("y z".into(), true), Y::M(vec![("k".into(), Y::S("v".into(), false))])])), ("b".into(), Y::S("q".into(), true))]));
    assert_eq!(netplan_ids(NETPLAN_GET), 2);
    let files = vec![("/etc/netplan/01-a.yaml".to_string(), "network:\n  ethernets:\n    tnp0:\n      dhcp4: true\n".to_string()), ("/etc/netplan/50-b.yaml".to_string(), "network:\n  ethernets:\n    \"tnp0\": # override\n      mtu: 9000\n".to_string())];
    assert_eq!(netplan_file_for(&files, "tnp0").as_deref(), Some("/etc/netplan/50-b.yaml"), "the last file that defines it wins");
    assert_eq!(netplan_file_for(&files, "tnp1"), None);
}

/// A .network file read and rewritten: DHCPv6, the IPv6 address and Domains= stay; a missing
/// section is added; a plain default `[Route]` becomes Gateway=, one with more settings is
/// refused.
#[test]
fn networkd_files() {
    let text = "# lab\n[Match]\nName=tnd0\n\n[Network]\nDHCP=yes\nAddress=10.10.2.2/24\nAddress=2001:db8::2/64\nGateway=10.10.2.1\nDNS=10.10.2.1 10.10.2.2\nDomains=lan\n\n[Link]\nMTUBytes=1400\n";
    let c = nd_cfg(text);
    assert_eq!(c, Cfg { dhcp: true, addrs: vec!["10.10.2.2/24".into()], gateway: "10.10.2.1".into(), dns: vec!["10.10.2.1".into(), "10.10.2.2".into()], mtu: "1400".into(), routes: Some(vec![]), ..Default::default() });
    let out = nd_rewrite(text, &Cfg { dhcp: false, addrs: vec!["10.10.2.7/24".into()], gateway: "10.10.2.254".into(), dns: vec![], mtu: String::new(), ..Default::default() }).unwrap();
    assert_eq!(out, "# lab\n[Match]\nName=tnd0\n\n[Network]\nAddress=2001:db8::2/64\nDomains=lan\nDHCP=ipv6\nAddress=10.10.2.7/24\nGateway=10.10.2.254\n\n[Link]\n", "DHCP for IPv6 stays; the IPv6 address and Domains stay");
    assert_eq!(nd_cfg(&out).addrs, ["10.10.2.7/24"]);
    let fresh = nd_rewrite("[Match]\nName=eth1\n", &Cfg { dhcp: true, mtu: "9000".into(), ..Default::default() }).unwrap();
    assert_eq!(fresh, "[Match]\nName=eth1\n\n[Network]\nDHCP=ipv4\n\n[Link]\nMTUBytes=9000\n");
    let gw = nd_rewrite("[Match]\nName=x\n[Network]\n[Route]\nGateway=1.2.3.4\n", &Cfg { addrs: vec!["1.2.3.5/24".into()], gateway: "1.2.3.4".into(), ..Default::default() }).unwrap();
    assert_eq!(gw, "[Match]\nName=x\n[Network]\nAddress=1.2.3.5/24\nGateway=1.2.3.4\n", "a plain default [Route] becomes Gateway=");
    assert!(nd_rewrite("[Match]\nName=x\n[Network]\n[Route]\nGateway=1.2.3.4\nGatewayOnLink=yes\n", &Cfg::default()).is_err(), "an on-link default route stays the admin's");
}

/// An interfaces(5) file with a sourced directory, a static stanza with comments and a post-up
/// line, an inet6 stanza, and allow-hotplug.
const INTERFACES: &str = "# interfaces(5)\nsource /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet static\n    address 192.0.2.10\n    netmask 255.255.255.0\n    gateway 192.0.2.1\n    dns-nameservers 192.0.2.53\n    # keep\n    post-up echo hi\n\niface eth0 inet6 auto\n\nallow-hotplug eth1 eth2\niface eth1 inet dhcp\n";

/// Stanzas, auto and allow-hotplug, netmask to prefix, and rewrites that keep the other options
/// and stanzas.
#[test]
fn ifupdown_files() {
    let root = tree("ifup", &[("/etc/network/interfaces", INTERFACES), ("/etc/network/interfaces.d/vmbr0", "auto vmbr0\niface vmbr0 inet static\n\taddress 10.0.0.2/24\n\tgateway 10.0.0.1\n\tbridge-ports eno1\n\tbridge-stp off\n\tbridge-fd 0\n")]);
    let ctx = Ctx::fake(root, Family::Debian, &[("ifquery --state", 0, "lo=lo\neth0=eth0\n"), ("ifup", 0, "")]);
    let u = ifupdown_state(&ctx).unwrap();
    assert!(!u.two);
    assert_eq!(u.new_dir.as_deref(), Some("/etc/network/interfaces.d"));
    let names: Vec<(&str, &str)> = u.stanzas.iter().map(|s| (s.name.as_str(), s.family.as_str())).collect();
    assert_eq!(names, [("vmbr0", "inet"), ("lo", "inet"), ("eth0", "inet"), ("eth0", "inet6"), ("eth1", "inet")], "source is followed where it appears");
    assert!(u.auto.contains("eth0") && u.auto.contains("eth2") && u.up.contains("eth0"));
    let eth0 = u.stanzas.iter().find(|s| s.name == "eth0").unwrap();
    assert_eq!(ifup_cfg(eth0), Cfg { dhcp: false, addrs: vec!["192.0.2.10/24".into()], gateway: "192.0.2.1".into(), dns: vec!["192.0.2.53".into()], mtu: String::new(), ..Default::default() }, "netmask becomes a prefix length");
    let vmbr = u.stanzas.iter().find(|s| s.name == "vmbr0").unwrap();
    assert_eq!(ifup_cfg(vmbr).addrs, ["10.0.0.2/24"]);

    let out = ifup_rewrite(INTERFACES, &u.stanzas, "eth0", &Cfg { dhcp: false, addrs: vec!["192.0.2.20/24".into()], gateway: "192.0.2.254".into(), dns: vec![], mtu: "9000".into(), ..Default::default() }, false).unwrap();
    assert!(out.contains("iface eth0 inet static\n    # keep\n    post-up echo hi\n    address 192.0.2.20/24\n    gateway 192.0.2.254\n    mtu 9000\n\niface eth0 inet6 auto\n"), "{out}");
    let dhcp = ifup_rewrite(INTERFACES, &u.stanzas, "eth0", &Cfg { dhcp: true, ..Default::default() }, false).unwrap();
    assert!(dhcp.contains("iface eth0 inet dhcp\n    # keep\n    post-up echo hi\n\niface eth0 inet6"), "{dhcp}");
    assert!(ifup_rewrite(INTERFACES, &u.stanzas, "eth0", &Cfg { addrs: vec!["192.0.2.20/24".into(), "192.0.2.21/24".into()], ..Default::default() }, false).is_err(), "classic ifupdown: one address per stanza");
    assert!(ifup_rewrite(INTERFACES, &u.stanzas, "eth0", &Cfg { addrs: vec!["192.0.2.20/24".into(), "192.0.2.21/24".into()], ..Default::default() }, true).is_ok());

    let gone = ifup_remove(INTERFACES, &u.stanzas, "eth0");
    assert!(!gone.contains("eth0") && gone.contains("allow-hotplug eth1 eth2\niface eth1 inet dhcp"), "{gone}");
    let gone1 = ifup_remove(INTERFACES, &u.stanzas, "eth1");
    assert!(gone1.contains("allow-hotplug eth2\n") && !gone1.contains("iface eth1"), "{gone1}");
    assert_eq!(add_auto(&ifup_rewrite("", &[], "eth3", &Cfg { dhcp: true, ..Default::default() }, false).unwrap(), "eth3"), "auto eth3\niface eth3 inet dhcp\n");
}

/// nmcli output for a host with an active profile, an inactive netplan-backed one bound by
/// interface name, loopback, and an unmanaged veth.
fn nm_cmds() -> Vec<(&'static str, i32, &'static str)> {
    vec![
        ("nmcli -t -f RUNNING general", 0, "running\n"),
        ("nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device", 0, "enp1s0:ethernet:connected:office\nenp2s0:ethernet:disconnected:\nlo:loopback:connected (externally):lo\nveth9:ethernet:unmanaged:\n"),
        ("nmcli -t -f NAME,UUID,TYPE,DEVICE,FILENAME connection show", 0, "office:1111-aaaa:802-3-ethernet:enp1s0:/etc/NetworkManager/system-connections/office.nmconnection\nlab:2222-bbbb:802-3-ethernet::/run/NetworkManager/system-connections/netplan-NM-2222-bbbb.nmconnection\nlo:3333:loopback:lo:/run/NetworkManager/system-connections/lo.nmconnection\n"),
        ("nmcli -t connection show uuid 1111-aaaa", 0, "connection.id:office\nconnection.type:802-3-ethernet\n802-3-ethernet.mtu:auto\nipv4.method:manual\nipv4.addresses:192.0.2.10/24,192.0.2.11/24\nipv4.gateway:192.0.2.1\nipv4.dns:192.0.2.53\nipv6.method:auto\nipv6.dns:\n"),
        ("nmcli -g connection.interface-name connection show uuid 2222-bbbb", 0, "enp2s0\n"),
        ("nmcli -t connection show uuid 2222-bbbb", 0, "connection.type:802-3-ethernet\n802-3-ethernet.mtu:1400\nipv4.method:auto\nipv4.addresses:\nipv4.gateway:\nipv4.dns:\n"),
        ("systemd-run", 0, ""),
    ]
}

/// NetworkManager: ownership, profile lookup and storage; nmcli modify with an exact undo; the
/// keep timer for an active profile and none for an inactive one; removal and up/down.
#[test]
fn networkmanager_interfaces_and_plans() {
    let root = tree("nm", &[("/etc/netplan/90-NM-2222-bbbb.yaml", "network:\n  ethernets:\n    NM-2222-bbbb:\n      renderer: NetworkManager\n")]);
    let ctx = Ctx::fake(root, Family::Debian, &nm_cmds());
    let net = discover(&ctx, &names(&["lo", "enp1s0", "enp2s0", "veth9"]));
    assert_eq!(net.default, Owner::NetworkManager, "NetworkManager runs (and saves to netplan itself on Ubuntu)");
    let e1 = net.get("enp1s0").unwrap();
    assert_eq!((e1.owner, e1.id.as_str(), e1.file.as_str(), e1.active), (Owner::NetworkManager, "1111-aaaa", "/etc/NetworkManager/system-connections/office.nmconnection", true));
    assert_eq!(e1.cfg.as_ref().unwrap().addrs, ["192.0.2.10/24", "192.0.2.11/24"]);
    let e2 = net.get("enp2s0").unwrap();
    assert_eq!((e2.profile.as_str(), e2.file.as_str(), e2.active), ("lab", "/etc/netplan/90-NM-2222-bbbb.yaml", false), "an inactive profile is found by its interface name; its storage is netplan");
    assert_eq!(e2.cfg.as_ref().unwrap(), &Cfg { dhcp: true, mtu: "1400".into(), routes: Some(vec![]), ..Default::default() });
    assert_eq!(net.get("veth9").unwrap().owner, Owner::None, "unmanaged by NetworkManager and nothing else");
    assert!(!net.get("lo").unwrap().block.is_empty());

    let new = Cfg { dhcp: false, addrs: vec!["192.0.2.20/24".into()], gateway: "192.0.2.1".into(), dns: vec!["192.0.2.53".into(), "2001:db8::53".into()], mtu: "9000".into(), ..Default::default() };
    let plan = set_plan(&ctx, &net, e1, &new, Some("enp1s0")).unwrap();
    let Step::Run { argv, undo: Some(back) } = plan.steps.iter().find(|s| matches!(s, Step::Run { argv, .. } if argv.get(2).is_some_and(|a| a == "modify"))).unwrap() else { panic!() };
    assert_eq!(argv.join(" "), "nmcli connection modify uuid 1111-aaaa ipv4.method manual ipv4.addresses 192.0.2.20/24 ipv4.gateway 192.0.2.1 ipv4.dns 192.0.2.53 ipv6.dns 2001:db8::53 802-3-ethernet.mtu 9000");
    assert_eq!(back.join(" "), "nmcli connection modify uuid 1111-aaaa ipv4.method manual ipv4.addresses 192.0.2.10/24,192.0.2.11/24 ipv4.gateway 192.0.2.1 ipv4.dns 192.0.2.53 ipv6.dns  802-3-ethernet.mtu auto", "the undo puts back exactly what was read");
    assert_eq!(plan.after, [owned(&["nmcli", "--wait", "30", "connection", "up", "uuid", "1111-aaaa"])]);
    assert!(plan.keep.is_some() && script(&plan).starts_with("nmcli connection modify uuid 1111-aaaa ipv4.method manual ipv4.addresses 192.0.2.10/24,192.0.2.11/24"), "{}", script(&plan));
    assert!(plan.notes[0].contains("SSH session"), "{:?}", plan.notes);

    let p2 = set_plan(&ctx, &net, e2, &Cfg { dhcp: true, ..Default::default() }, None).unwrap();
    assert!(p2.keep.is_none() && p2.after.is_empty(), "an inactive profile can't cut anything off: no timer, nothing to bring up");
    assert!(remove_plan(&ctx, &net, e1, None).unwrap().steps.iter().any(|s| matches!(s, Step::Remove { path } if path.ends_with("office.nmconnection"))));
    let down = updown_plan(&net, e1, false, None).unwrap();
    assert!(down.keep.is_some() && matches!(down.steps.last(), Some(Step::Run { argv, .. }) if argv.join(" ") == "nmcli connection down uuid 1111-aaaa"));
    assert!(updown_plan(&net, e1, true, None).unwrap().keep.is_none());
}

/// networkd and netplan: netplan's generated files make netplan the owner, a .network rewrite
/// reloads and waits, a vendor file is copied to /etc, and an unmanaged interface is nobody's.
/// tnd0's entry has systemd 249's SetupState in place of AdministrativeState.
#[test]
fn networkd_and_netplan_interfaces() {
    let json = r#"{"Interfaces":[{"Name":"tnp0","AdministrativeState":"configured","OperationalState":"routable","NetworkFile":"/run/systemd/network/10-netplan-tnp0.network"},{"Name":"tnd0","SetupState":"configured","OperationalState":"routable","NetworkFile":"/etc/systemd/network/50-tnd0.network"},{"Name":"host0","AdministrativeState":"configured","OperationalState":"routable","NetworkFile":"/usr/lib/systemd/network/80-container-host0.network"},{"Name":"tnx0","AdministrativeState":"unmanaged","OperationalState":"off","NetworkFile":null}]}"#;
    let root = tree("nd", &[("/etc/netplan/50-test.yaml", "network:\n  ethernets:\n    tnp0:\n      dhcp4: true\n"), ("/etc/systemd/network/50-tnd0.network", "[Match]\nName=tnd0\n\n[Network]\nAddress=10.10.2.2/24\nGateway=10.10.2.1\n"), ("/usr/lib/systemd/network/80-container-host0.network", "[Match]\nVirtualization=container\nName=host0\n\n[Network]\nDHCP=yes\n")]);
    let ctx = Ctx::fake(root, Family::Debian, &[("networkctl list --json=short", 0, json), ("systemctl is-active systemd-networkd.service", 0, "active\n"), ("netplan get", 0, NETPLAN_GET), ("systemd-run", 0, "")]);
    let net = discover(&ctx, &names(&["tnp0", "tnd0", "host0", "tnx0"]));
    assert_eq!(net.default, Owner::Netplan);
    let np = net.get("tnp0").unwrap();
    assert_eq!((np.owner, np.via.as_str(), np.id.as_str(), np.kind.as_str(), np.file.as_str()), (Owner::Netplan, "networkd", "tnp0", "ethernets", "/etc/netplan/50-test.yaml"));
    assert_eq!(np.cfg.as_ref().unwrap().gateway, "10.10.1.1", "netplan get is the merged view");
    let nd = net.get("tnd0").unwrap();
    assert_eq!((nd.owner, nd.cfg.as_ref().unwrap().addrs.clone()), (Owner::Networkd, vec!["10.10.2.2/24".to_string()]));
    let plan = set_plan(&ctx, &net, nd, &Cfg { dhcp: false, addrs: vec!["10.10.2.7/24".into()], gateway: "10.10.2.1".into(), ..Default::default() }, None).unwrap();
    assert!(plan.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == "/etc/systemd/network/50-tnd0.network" && content.contains("Address=10.10.2.7/24"))));
    assert_eq!(plan.after[0], owned(&["networkctl", "reload"]));
    assert_eq!(plan.after[1], owned(&["networkctl", "reconfigure", "tnd0"]));
    assert!(plan.after[2][1] == "--interface=tnd0:routable", "it was up: it must come back up, or the change is undone");
    assert!(script(&plan).contains("networkctl reload; networkctl reconfigure 'tnd0'"), "{}", script(&plan));
    // a vendor file is copied to /etc, which then covers every interface it matches
    let host0 = net.get("host0").unwrap();
    let (path, initial) = edit_target(&ctx, host0).unwrap();
    assert_eq!(path, "/etc/systemd/network/80-container-host0.network");
    assert!(initial.unwrap().contains("Virtualization=container"));
    assert!(remove_plan(&ctx, &net, host0, None).is_err());
    let tnx = net.get("tnx0").unwrap();
    assert_eq!(tnx.owner, Owner::None);
    assert!(set_plan(&ctx, &net, tnx, &Cfg::default(), None).is_err());
    // one nothing configures has no settings to read: say what to do instead, on the command line too
    let e = set_plan(&ctx, &net, &Iface { name: "eth9".into(), ..Default::default() }, &Cfg { dhcp: true, ..Default::default() }, None).unwrap_err();
    assert!(e.contains("nothing configures eth9 yet") && e.contains("ctrlpanel net add eth9"), "{e}");
    let rm = remove_plan(&ctx, &net, nd, None).unwrap();
    assert!(rm.steps.iter().any(|s| matches!(s, Step::Remove { path } if path == "/etc/systemd/network/50-tnd0.network")));
}

/// ifupdown: the cycle after a change, ifdown before the file changes on removal, an added
/// stanza in interfaces.d with auto; and Proxmox's pending interfaces.new blocking it all.
#[test]
fn ifupdown_plans_and_proxmox() {
    let root = tree("ifplans", &[("/etc/network/interfaces", INTERFACES), ("/etc/network/interfaces.d/.keep", "")]);
    let cmds = [("ifquery --state", 0, "eth0=eth0\n"), ("ifup", 0, ""), ("ifquery", 0, ""), ("systemd-run", 0, "")];
    let ctx = Ctx::fake(root.clone(), Family::Debian, &cmds);
    let net = discover(&ctx, &names(&["eth0", "eth1", "eth3"]));
    assert_eq!(net.default, Owner::Ifupdown);
    let eth0 = net.get("eth0").unwrap();
    assert_eq!((eth0.owner, eth0.active, eth0.state.as_str()), (Owner::Ifupdown, true, "up, auto"));
    let plan = set_plan(&ctx, &net, eth0, &Cfg { dhcp: false, addrs: vec!["192.0.2.20/24".into()], gateway: "192.0.2.1".into(), dns: vec!["192.0.2.53".into()], mtu: String::new(), ..Default::default() }, None).unwrap();
    assert!(plan.steps.iter().any(|s| matches!(s, Step::Check { argv } if argv.join(" ") == "ifquery --list")));
    assert_eq!(plan.after, [vec!["sh".to_string(), "-c".into(), "ifdown --force 'eth0' >/dev/null 2>&1; ifup 'eth0'".into()]]);
    let rm = remove_plan(&ctx, &net, eth0, None).unwrap();
    let pos_down = rm.steps.iter().position(|s| matches!(s, Step::Run { argv, .. } if argv[0] == "ifdown")).unwrap();
    let pos_write = rm.steps.iter().position(|s| matches!(s, Step::Write { .. })).unwrap();
    assert!(pos_down < pos_write, "ifdown runs with the configuration the interface came up with");
    assert!(script(&rm).ends_with("ifup 'eth0'; }"), "{}", script(&rm));
    let add = add_plan(&ctx, &net, net.get("eth3").unwrap(), &Cfg { dhcp: true, ..Default::default() }, None).unwrap();
    assert!(add.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == "/etc/network/interfaces.d/ctrlpanel-eth3" && content == "auto eth3\niface eth3 inet dhcp\n")));
    assert!(matches!(add.steps.last(), Some(Step::Run { argv, undo: Some(u) }) if argv.join(" ") == "ifup eth3" && u.join(" ") == "ifdown --force eth3"));

    // Proxmox VE: changes waiting in interfaces.new block edits
    root.write_atomic("/etc/network/interfaces.new", b"auto vmbr0\n", 0o644, None).unwrap();
    let ctx = Ctx::fake(root, Family::Debian, &cmds);
    let net = discover(&ctx, &names(&["eth0", "eth3"]));
    assert!(!net.pending.is_empty());
    let eth0 = net.get("eth0").unwrap();
    assert!(set_plan(&ctx, &net, eth0, &Cfg { dhcp: true, ..Default::default() }, None).unwrap_err().contains("interfaces.new"));
    assert!(edit_target(&ctx, eth0).is_err() && add_plan(&ctx, &net, net.get("eth3").unwrap(), &Cfg { dhcp: true, ..Default::default() }, None).is_err());
}

/// A configuration with IPv6 set as `mode`, addresses and gateway as the form takes them.
fn v6(c: Cfg, mode: &str, addrs: &str, gw: &str) -> Cfg {
    c.with_v6(mode, addrs, gw).unwrap()
}

/// NetworkManager: IPv6 properties only when asked; addresses and the gateway cleared with
/// every method but manual (NetworkManager refuses them otherwise); ignore before 1.20.
#[test]
fn networkmanager_ipv6_properties() {
    let i = Iface { kind: "802-3-ethernet".into(), ..Default::default() };
    let base = Cfg { dhcp: true, ..Default::default() };
    let props = |c: &Cfg, ok: bool| nm_props_for(&i, c, ok).unwrap().into_iter().filter(|(k, _)| k.starts_with("ipv6.")).map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ");
    assert_eq!(props(&base, true), "", "keep: IPv6 isn't touched");
    assert_eq!(props(&v6(base.clone(), "auto", "", ""), true), "ipv6.method=auto ipv6.addresses= ipv6.gateway=");
    assert_eq!(props(&v6(base.clone(), "static", "2001:db8::10/64,2001:db8::11/64", "fe80::1"), true), "ipv6.method=manual ipv6.addresses=2001:db8::10/64,2001:db8::11/64 ipv6.gateway=fe80::1");
    assert_eq!(props(&v6(base.clone(), "off", "", ""), true), "ipv6.method=disabled ipv6.addresses= ipv6.gateway=");
    assert_eq!(props(&v6(base, "off", "", ""), false), "ipv6.method=ignore ipv6.addresses= ipv6.gateway=", "NetworkManager before 1.20");
    let dns6 = v6(Cfg { dhcp: true, dns: vec!["2001:db8::53".into()], ..Default::default() }, "off", "", "");
    assert!(nm_props_for(&i, &dns6, true).unwrap_err().contains("2001:db8::53"), "NetworkManager refuses IPv6 name servers without IPv6");
}

/// netplan: dhcp6 and accept-ra, the link-local list, IPv6 addresses and the IPv6 default route
/// replaced only when IPv6 changes (netplan 0.107 renders these as checked in the e2e).
#[test]
fn netplan_ipv6_values() {
    let node = netplan_node(&yaml(NETPLAN_GET), "tnp0").unwrap().1;
    let new = Cfg { addrs: vec!["10.10.1.5/24".into()], gateway: "10.10.1.254".into(), ..Default::default() };
    assert_eq!(netplan_v6(&new, Some(&node)), (vec![], None), "keep");
    let st = v6(new.clone(), "static", "2001:db8::5/64", "fe80::1");
    let (addrs, routes) = netplan_values(&st, Some(&node)).unwrap();
    assert_eq!(addrs.flow(), r#"["10.10.1.5/24", "2001:db8::5/64"]"#, "the old IPv6 address goes");
    assert_eq!(routes.flow(), r#"[{to: "default", via: "10.10.1.254"}, {to: "default", via: "fe80::1"}, {metric: 50, to: "10.20.0.0/16", via: "10.10.1.9"}]"#);
    let (sc, ll) = netplan_v6(&st, Some(&node));
    assert_eq!((Y::M(sc).flow(), ll), ("{dhcp6: false, accept-ra: false}".to_string(), None));
    let (sc, ll) = netplan_v6(&v6(new.clone(), "auto", "", ""), Some(&node));
    assert_eq!((Y::M(sc).flow(), ll), ("{dhcp6: true, accept-ra: true}".to_string(), None));
    assert_eq!(netplan_v6(&v6(new.clone(), "off", "", ""), Some(&node)).1, Some(vec![]), "off: link-local: []");
    let ll4 = yaml("link-local: [ipv4]\n");
    assert_eq!(netplan_v6(&v6(new.clone(), "off", "", ""), Some(&ll4)).1, None, "no IPv6 link-local already");
    assert_eq!(netplan_v6(&v6(new.clone(), "auto", "", ""), Some(&ll4)).1, Some(vec!["ipv4".into(), "ipv6".into()]), "IPv6 gets its link-local address back");
    let (addrs, routes) = netplan_values(&v6(new, "off", "", ""), Some(&yaml("addresses: [\"2001:db8::2/64\"]\nroutes:\n  - to: \"::/0\"\n    via: \"2001:db8::1\"\n"))).unwrap();
    assert_eq!((addrs.flow(), routes.flow()), (r#"["10.10.1.5/24"]"#.to_string(), r#"[{to: "default", via: "10.10.1.254"}]"#.to_string()));
}

/// systemd-networkd: IPv6 Address= and Gateway=, IPv6AcceptRA=, LinkLocalAddressing= and the
/// DHCPv6 half, each only when IPv6 changes.
#[test]
fn networkd_ipv6_rewrite() {
    let text = "[Match]\nName=tnd0\n\n[Network]\nDHCP=yes\nAddress=2001:db8::2/64\nGateway=2001:db8::1\nDomains=lan\n";
    let dhcp = Cfg { dhcp: true, ..Default::default() };
    let keep = nd_rewrite(text, &dhcp).unwrap();
    assert!(keep.contains("Address=2001:db8::2/64\nGateway=2001:db8::1\n") && keep.contains("DHCP=yes"), "{keep}");
    let st = nd_rewrite(text, &v6(dhcp.clone(), "static", "2001:db8::7/64", "fe80::1")).unwrap();
    assert_eq!(st, "[Match]\nName=tnd0\n\n[Network]\nDomains=lan\nDHCP=ipv4\nAddress=2001:db8::7/64\nGateway=fe80::1\nIPv6AcceptRA=no\n");
    let auto = nd_rewrite(&st, &v6(dhcp.clone(), "auto", "", "")).unwrap();
    assert_eq!(auto, "[Match]\nName=tnd0\n\n[Network]\nDomains=lan\nDHCP=ipv4\nIPv6AcceptRA=yes\n");
    let off = nd_rewrite(text, &v6(dhcp.clone(), "off", "", "")).unwrap();
    assert_eq!(off, "[Match]\nName=tnd0\n\n[Network]\nDomains=lan\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n");
    let back = nd_rewrite(&off, &v6(dhcp.clone(), "auto", "", "")).unwrap();
    assert_eq!(back, "[Match]\nName=tnd0\n\n[Network]\nDomains=lan\nDHCP=ipv4\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\n", "the link-local address comes back");
    let ll4 = nd_rewrite("[Network]\nLinkLocalAddressing=yes\n", &v6(dhcp, "off", "", "")).unwrap();
    assert!(ll4.contains("LinkLocalAddressing=ipv4\n"), "{ll4}");
}

/// ifupdown and ifupdown2: inet6 stanzas for auto and static, the hook for off, and an
/// ifupdown2 stanza whose IPv6 lines survive an IPv4 change.
#[test]
fn ifupdown_ipv6_rewrite() {
    let root = tree("ifup6", &[("/etc/network/interfaces", INTERFACES)]);
    let ctx = Ctx::fake(root, Family::Debian, &[("ifquery --state", 0, ""), ("ifup", 0, "")]);
    let u = ifupdown_state(&ctx).unwrap();
    let base = Cfg { dhcp: false, addrs: vec!["192.0.2.10/24".into()], gateway: "192.0.2.1".into(), ..Default::default() };
    let st = ifup_rewrite(INTERFACES, &u.stanzas, "eth0", &v6(base.clone(), "static", "2001:db8::10/64 2001:db8::11/64", "fe80::1"), false).unwrap();
    assert!(st.contains("    post-up echo hi\n    address 192.0.2.10/24\n    gateway 192.0.2.1\n\niface eth0 inet6 static\n    address 2001:db8::10/64\n    gateway fe80::1\n    accept_ra 0\n\niface eth0 inet6 static\n    address 2001:db8::11/64\n\nallow-hotplug"), "{st}");
    assert_eq!(st.matches("inet6").count(), 2, "the old inet6 auto stanza goes: {st}");
    let off = ifup_rewrite(INTERFACES, &u.stanzas, "eth0", &v6(base.clone(), "off", "", ""), false).unwrap();
    assert!(off.contains(&format!("    {IFUP_V6_OFF}\n")) && !off.contains("inet6"), "{off}");
    // and back: the hook goes, an inet6 auto stanza comes
    let root2 = tree("ifup6b", &[("/etc/network/interfaces", &off)]);
    let u2 = ifupdown_state(&Ctx::fake(root2, Family::Debian, &[("ifquery --state", 0, ""), ("ifup", 0, "")])).unwrap();
    let auto = ifup_rewrite(&off, &u2.stanzas, "eth0", &v6(base.clone(), "auto", "", ""), false).unwrap();
    assert!(!auto.contains("disable_ipv6") && auto.contains("    gateway 192.0.2.1\n\niface eth0 inet6 auto\n\nallow-hotplug"), "{auto}");

    // ifupdown2: IPv4 and IPv6 in one stanza without a family
    let two = "auto eth0\niface eth0\n    address 192.0.2.10/24\n    address 2001:db8::10/64\n    gateway 192.0.2.1\n    gateway 2001:db8::1\n\niface eth0 inet6 dhcp\n";
    let root3 = tree("ifup6c", &[("/etc/network/interfaces", two)]);
    let u3 = ifupdown_state(&Ctx::fake(root3, Family::Debian, &[("ifquery --state", 0, ""), ("ifup", 0, ""), ("ifreload", 0, "")])).unwrap();
    assert!(u3.two);
    assert_eq!(ifup_cfg(&u3.stanzas[0]).gateway, "192.0.2.1", "the IPv4 gateway, not the IPv6 one");
    let ctx3 = Ctx::fake(tree("ifup6d", &[("/etc/network/interfaces", two)]), Family::Debian, &[("ifup", 0, ""), ("ifreload", 0, ""), ("ip -br link show dev eth0", 0, "eth0 UP \n")]);
    let net3 = discover(&ctx3, &names(&["eth0"]));
    let e = net3.get("eth0").unwrap();
    assert_eq!((e.owner, e.cfg.as_ref().map(|c| c.addrs.clone())), (Owner::Ifupdown2, Some(vec!["192.0.2.10/24".to_string()])), "a stanza without a family is inet static to ifupdown2");
    let keep = ifup_rewrite(two, &u3.stanzas, "eth0", &Cfg { addrs: vec!["192.0.2.20/24".into()], gateway: "192.0.2.254".into(), ..Default::default() }, true).unwrap();
    assert!(keep.contains("iface eth0 inet static\n    address 2001:db8::10/64\n    gateway 2001:db8::1\n    address 192.0.2.20/24\n    gateway 192.0.2.254\n\niface eth0 inet6 dhcp\n"), "IPv6 lines stay with keep: {keep}");
    let st2 = ifup_rewrite(two, &u3.stanzas, "eth0", &v6(base.clone(), "static", "2001:db8::10/64, 2001:db8::11/64", "fe80::1"), true).unwrap();
    assert!(st2.ends_with("    gateway 192.0.2.1\n\niface eth0 inet6 static\n    address 2001:db8::10/64\n    address 2001:db8::11/64\n    gateway fe80::1\n"), "{st2}");
    let auto2 = ifup_rewrite(two, &u3.stanzas, "eth0", &v6(base, "auto", "", ""), true).unwrap();
    assert!(auto2.ends_with("    gateway 192.0.2.1\n\niface eth0 inet6 dhcp\n") && !auto2.contains("2001:db8"), "ifupdown2 has no inet6 auto; DHCPv6 stays: {auto2}");
}

/// The ifupdown plan turns IPv6 back on before the interface comes up again, and the keep
/// timer does the same before its reapply.
#[test]
fn ifupdown_ipv6_plan() {
    let root = tree("ifup6p", &[("/etc/network/interfaces", INTERFACES)]);
    let ctx = Ctx::fake(root, Family::Debian, &[("ifquery --state", 0, "eth0=eth0\n"), ("ifup", 0, ""), ("ifquery", 0, ""), ("systemd-run", 0, "")]);
    let net = discover(&ctx, &names(&["eth0"]));
    let eth0 = net.get("eth0").unwrap();
    let cur = eth0.cfg.clone().unwrap();
    let plan = set_plan(&ctx, &net, eth0, &v6(cur, "off", "", ""), None).unwrap();
    let on = "{ test ! -e /proc/sys/net/ipv6/conf/'eth0'/disable_ipv6 || echo 0 > /proc/sys/net/ipv6/conf/'eth0'/disable_ipv6; }; ";
    assert_eq!(plan.after, [vec!["sh".to_string(), "-c".into(), format!("{on}ifdown --force 'eth0' >/dev/null 2>&1; ifup 'eth0'")]]);
    assert!(script(&plan).contains(on), "{}", script(&plan));
    assert!(plan.title.ends_with(", IPv6 off"), "{}", plan.title);
}

/// A route as the tests write one.
fn rt(to: &str, via: &str, metric: Option<u32>) -> Route {
    Route { to: to.into(), via: via.into(), metric }
}

/// Routes as typed: the panel's and nmcli's forms, IPv6, and what is refused.
#[test]
fn routes_typed() {
    assert_eq!(parse_routes("10.20.0.0/16 via 192.0.2.1, 198.51.100.0/24 via 192.0.2.254 metric 50").unwrap(), vec![rt("10.20.0.0/16", "192.0.2.1", None), rt("198.51.100.0/24", "192.0.2.254", Some(50))]);
    assert_eq!(parse_routes("10.20.0.0/16 192.0.2.1 100; 2001:db8:5::/48 via 2001:db8::1").unwrap(), vec![rt("10.20.0.0/16", "192.0.2.1", Some(100)), rt("2001:db8:5::/48", "2001:db8::1", None)]);
    assert_eq!(parse_routes("").unwrap(), vec![]);
    assert_eq!(parse_routes("none").unwrap(), vec![]);
    for (bad, why) in [
        ("10.20.0.1/16 via 192.0.2.1", "bits set"),
        ("0.0.0.0/0 via 192.0.2.1", "default route"),
        ("10.20.0.0 via 192.0.2.1", "NETWORK/PREFIX"),
        ("10.20.0.0/16 via 2001:db8::1", "other IP family"),
        ("10.20.0.0/16 via 192.0.2.1 table 5", "NETWORK/PREFIX"),
        ("10.20.0.0/16 via 192.0.2.1, 10.20.0.0/16 via 192.0.2.2", "twice"),
        ("10.20.0.0/33 via 192.0.2.1", "prefix"),
        ("10.20.0.0/16 via 224.0.0.1", "can't be a router"),
    ] {
        let e = parse_routes(bad).unwrap_err();
        assert!(e.contains(why), "{bad}: {e}");
    }
    assert_eq!(routes_text(&[rt("10.20.0.0/16", "192.0.2.1", Some(5)), rt("2001:db8:5::/48", "2001:db8::1", None)]), "10.20.0.0/16 via 192.0.2.1 metric 5, 2001:db8:5::/48 via 2001:db8::1");
    assert_eq!(rt("2001:db8:5::/48", "2001:db8::1", Some(5)).ip("replace").join(" "), "ip -6 route replace 2001:db8:5::/48 via 2001:db8::1 metric 5");
}

/// NetworkManager: routes read from ipv4.routes and ipv6.routes (attributes make them the
/// admin's), written only when they change, put back by the undo, and IPv6 routes refused with
/// IPv6 off.
#[test]
fn networkmanager_routes() {
    assert_eq!(nm_routes("10.30.0.0/16 10.20.0.1 100, 192.168.77.0/24 10.20.0.254", "2001:db8:99::/48 2001:db8:20::1"), Some(vec![rt("10.30.0.0/16", "10.20.0.1", Some(100)), rt("192.168.77.0/24", "10.20.0.254", None), rt("2001:db8:99::/48", "2001:db8:20::1", None)]));
    assert_eq!(nm_routes("10.31.0.0/16 10.20.0.1 table=200", ""), None, "nmcli 1.50's output for a route in another table");
    assert_eq!(nm_routes("", ""), Some(vec![]));
    let old = Cfg { addrs: vec!["10.20.0.2/24".into()], routes: Some(vec![rt("10.30.0.0/16", "10.20.0.1", Some(100))]), ..Default::default() };
    let raw: BTreeMap<String, String> = [("ipv4.routes", "10.30.0.0/16 10.20.0.1 100"), ("ipv6.routes", ""), ("ipv6.method", "auto")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let i = Iface { kind: "802-3-ethernet".into(), cfg: Some(old.clone()), raw, ..Default::default() };
    let p = nm_props_for(&i, &old, true).unwrap();
    assert!(!p.iter().any(|(k, _)| k.ends_with(".routes")), "unchanged routes aren't touched");
    let new = Cfg { routes: Some(vec![rt("10.40.0.0/16", "10.20.0.9", None), rt("2001:db8:7::/48", "2001:db8:20::1", Some(5))]), ..old.clone() };
    let p = nm_props_for(&i, &new, true).unwrap();
    assert!(p.contains(&("ipv4.routes".into(), "10.40.0.0/16 10.20.0.9".into())) && p.contains(&("ipv6.routes".into(), "2001:db8:7::/48 2001:db8:20::1 5".into())), "{p:?}");
    let off = Cfg { v6: "off".into(), ..new.clone() };
    assert!(nm_props_for(&i, &off, true).unwrap_err().contains("IPv6 routes need IPv6"));
    let gone = Cfg { routes: Some(vec![]), ..old.clone() };
    assert!(nm_props_for(&i, &gone, true).unwrap().contains(&("ipv4.routes".into(), String::new())), "taking them all away empties the property");
}

/// netplan: routes other than the default read as static routes (a table makes them the
/// admin's); new ones take the place of the old, the default route stays first.
#[test]
fn netplan_routes_values() {
    let node = yaml("routes:\n  - to: default\n    via: 10.10.1.1\n  - to: 10.20.0.0/16\n    via: 10.10.1.9\n    metric: 50\naddresses: [10.10.1.2/24]\n");
    assert_eq!(netplan_routes(&node), Some(vec![rt("10.20.0.0/16", "10.10.1.9", Some(50))]));
    assert_eq!(netplan_routes(&yaml("routes:\n  - to: 10.20.0.0/16\n    via: 10.10.1.9\n    table: 100\n")), None);
    let mut new = netplan_cfg(&node);
    new.routes = Some(vec![rt("10.40.0.0/16", "10.10.1.8", None), rt("2001:db8:7::/48", "2001:db8::1", Some(3))]);
    let (_, routes) = netplan_values(&new, Some(&node)).unwrap();
    assert_eq!(routes.flow(), r#"[{to: "default", via: "10.10.1.1"}, {to: "10.40.0.0/16", via: "10.10.1.8"}, {to: "2001:db8:7::/48", via: "2001:db8::1", metric: 3}]"#);
    new.routes = None;
    let (_, routes) = netplan_values(&new, Some(&node)).unwrap();
    assert!(routes.flow().contains("10.20.0.0/16"), "routes left alone stay");
}

/// systemd-networkd: [Route] sections read (the default one as the gateway), replaced when new
/// routes are set and kept when not; one with a table is kept, and stops a change of routes.
#[test]
fn networkd_routes() {
    let text = "[Match]\nName=tnd0\n\n[Network]\nAddress=10.10.2.2/24\n\n[Route]\nGateway=10.10.2.1\n\n[Route]\nDestination=10.30.0.0/16\nGateway=10.10.2.9\nMetric=20\n\n[Route]\nDestination=2001:db8:9::/48\nGateway=2001:db8::1\n";
    let c = nd_cfg(text);
    assert_eq!((c.gateway.as_str(), c.routes.clone()), ("10.10.2.1", Some(vec![rt("10.30.0.0/16", "10.10.2.9", Some(20)), rt("2001:db8:9::/48", "2001:db8::1", None)])));
    let same = nd_rewrite(text, &Cfg { routes: None, ..c.clone() }).unwrap();
    assert_eq!(same, "[Match]\nName=tnd0\n\n[Network]\nAddress=10.10.2.2/24\nGateway=10.10.2.1\n\n[Route]\nDestination=10.30.0.0/16\nGateway=10.10.2.9\nMetric=20\n\n[Route]\nDestination=2001:db8:9::/48\nGateway=2001:db8::1\n", "routes left alone stay; the default [Route] becomes Gateway=");
    assert_eq!(nd_cfg(&same), c, "read back the same");
    let out = nd_rewrite(text, &Cfg { routes: Some(vec![rt("10.40.0.0/16", "10.10.2.8", None)]), ..c.clone() }).unwrap();
    assert_eq!(out, "[Match]\nName=tnd0\n\n[Network]\nAddress=10.10.2.2/24\nGateway=10.10.2.1\n\n[Route]\nDestination=10.40.0.0/16\nGateway=10.10.2.8\n");
    let table = "[Match]\nName=tnd0\n[Network]\nAddress=10.10.2.2/24\n[Route]\nDestination=10.50.0.0/16\nGateway=10.10.2.7\nTable=100\n";
    assert_eq!(nd_cfg(table).routes, None);
    assert!(nd_rewrite(table, &Cfg { addrs: vec!["10.10.2.3/24".into()], ..Default::default() }).unwrap().contains("Table=100"), "kept when routes aren't changed");
    assert!(nd_rewrite(table, &Cfg { routes: Some(vec![]), ..Default::default() }).unwrap_err().contains("table"));
}

/// ifupdown: `up ip route` commands read as routes (net-tools' route and a table make them the
/// admin's), rewritten in the inet stanza (IPv6 ones in inet6) with their `down` deletions
/// gone; ifupdown2's plan deletes the routes taken away (ifreload doesn't), and its keep timer
/// the routes added.
#[test]
fn ifupdown_routes() {
    let text = "auto eth0\niface eth0 inet static\n    address 192.0.2.10/24\n    up ip route add 10.30.0.0/16 via 192.0.2.9 metric 20\n    down ip route del 10.30.0.0/16 via 192.0.2.9\n    post-up echo hi\n\niface eth0 inet6 static\n    address 2001:db8::10/64\n    post-up ip -6 route replace 2001:db8:9::/48 via 2001:db8::1 dev eth0\n";
    assert_eq!(ifup_route_cmd("ip route add 10.30.0.0/16 via 192.0.2.9 metric 20", "eth0"), Some(Some(rt("10.30.0.0/16", "192.0.2.9", Some(20)))));
    assert_eq!(ifup_route_cmd("/sbin/ip route add 10.30.0.0/16 via 192.0.2.9 table 5", "eth0"), Some(None));
    assert_eq!(ifup_route_cmd("route add -net 10.30.0.0/16 gw 192.0.2.9", "eth0"), Some(None));
    assert_eq!(ifup_route_cmd("echo hi", "eth0"), None);
    let root = tree("ifroutes", &[("/etc/network/interfaces", text)]);
    let ctx = Ctx::fake(root.clone(), Family::Debian, &[("ifquery --state", 0, "eth0=eth0\n"), ("ifup", 0, ""), ("ifquery", 0, ""), ("systemd-run", 0, "")]);
    let net = discover(&ctx, &names(&["eth0"]));
    let eth0 = net.get("eth0").unwrap();
    let cur = eth0.cfg.clone().unwrap();
    assert_eq!(cur.routes, Some(vec![rt("10.30.0.0/16", "192.0.2.9", Some(20)), rt("2001:db8:9::/48", "2001:db8::1", None)]));
    let new = Cfg { routes: Some(vec![rt("10.40.0.0/16", "192.0.2.8", None), rt("2001:db8:7::/48", "2001:db8::1", Some(3))]), ..cur.clone() };
    let out = ifup_set_routes(text, "eth0", new.routes.as_ref().unwrap(), false).unwrap();
    assert_eq!(out, "auto eth0\niface eth0 inet static\n    address 192.0.2.10/24\n    post-up echo hi\n    up ip route replace 10.40.0.0/16 via 192.0.2.8\n\niface eth0 inet6 static\n    address 2001:db8::10/64\n    up ip -6 route replace 2001:db8:7::/48 via 2001:db8::1 metric 3\n");
    let plan = set_plan(&ctx, &net, eth0, &new, None).unwrap();
    assert!(plan.steps.iter().any(|s| matches!(s, Step::Write { content, .. } if content.contains("up ip route replace 10.40.0.0/16 via 192.0.2.8"))));
    assert!(!plan.steps.iter().any(|s| matches!(s, Step::Run { argv, .. } if argv.join(" ").contains("route del"))), "ifupdown's ifdown and ifup clear the old routes");
    assert!(plan.title.ends_with(", 2 static routes"), "{}", plan.title);
    // ifupdown2
    let ctx2 = Ctx::fake(root, Family::Debian, &[("ifup", 0, ""), ("ifquery", 0, ""), ("ifreload", 0, ""), ("ip -br link show dev eth0", 0, "eth0             UP             192.0.2.10/24 \n"), ("systemd-run", 0, "")]);
    let net2 = discover(&ctx2, &names(&["eth0"]));
    let e2 = net2.get("eth0").unwrap();
    assert_eq!(e2.owner, Owner::Ifupdown2);
    let plan = set_plan(&ctx2, &net2, e2, &new, None).unwrap();
    let dels: Vec<String> = plan.steps.iter().filter_map(|s| match s { Step::Run { argv, undo: Some(u) } if argv[0] == "sh" => Some(format!("{} | {}", argv[2], u[2])), _ => None }).collect();
    assert_eq!(
        dels,
        [
            "'ip' 'route' 'del' '10.30.0.0/16' 'via' '192.0.2.9' 'metric' '20' 2>/dev/null; exit 0 | 'ip' 'route' 'replace' '10.30.0.0/16' 'via' '192.0.2.9' 'metric' '20' 2>/dev/null; exit 0",
            "'ip' '-6' 'route' 'del' '2001:db8:9::/48' 'via' '2001:db8::1' 2>/dev/null; exit 0 | 'ip' '-6' 'route' 'replace' '2001:db8:9::/48' 'via' '2001:db8::1' 2>/dev/null; exit 0",
            "'ip' 'route' 'replace' '10.40.0.0/16' 'via' '192.0.2.8' 2>/dev/null; exit 0 | 'ip' 'route' 'del' '10.40.0.0/16' 'via' '192.0.2.8' 2>/dev/null; exit 0",
            "'ip' '-6' 'route' 'replace' '2001:db8:7::/48' 'via' '2001:db8::1' 'metric' '3' 2>/dev/null; exit 0 | 'ip' '-6' 'route' 'del' '2001:db8:7::/48' 'via' '2001:db8::1' 'metric' '3' 2>/dev/null; exit 0",
        ],
        "the routes taken away deleted, the new ones added, each undone by a rollback"
    );
    assert!(script(&plan).contains("'ip' 'route' 'del' '10.40.0.0/16' 'via' '192.0.2.8' 2>/dev/null; 'ip' '-6' 'route' 'del' '2001:db8:7::/48'"), "{}", script(&plan));
    // a route the panel doesn't model: kept, and a change of routes refused
    let mut t = Cfg { routes: None, ..cur.clone() };
    t.addrs = vec!["192.0.2.11/24".into()];
    let i_unmodeled = Iface { cfg: Some(Cfg { routes: None, ..cur.clone() }), ..eth0.clone() };
    assert!(set_plan(&ctx, &net, &i_unmodeled, &Cfg { routes: Some(vec![]), ..cur.clone() }, None).unwrap_err().contains("doesn't model"));
    assert!(set_plan(&ctx, &net, &i_unmodeled, &t, None).is_ok());
}
