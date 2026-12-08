// Copyright (c) 2026 TRUValue Information Security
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
    assert_eq!(c, Cfg { dhcp: false, addrs: vec!["10.10.1.2/24".into(), "10.10.1.3/24".into()], gateway: "10.10.1.1".into(), dns: vec!["10.10.1.1".into()], mtu: "1400".into() });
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
/// section is added; `[Route]` sections are refused.
#[test]
fn networkd_files() {
    let text = "# lab\n[Match]\nName=tnd0\n\n[Network]\nDHCP=yes\nAddress=10.10.2.2/24\nAddress=2001:db8::2/64\nGateway=10.10.2.1\nDNS=10.10.2.1 10.10.2.2\nDomains=lan\n\n[Link]\nMTUBytes=1400\n";
    let c = nd_cfg(text);
    assert_eq!(c, Cfg { dhcp: true, addrs: vec!["10.10.2.2/24".into()], gateway: "10.10.2.1".into(), dns: vec!["10.10.2.1".into(), "10.10.2.2".into()], mtu: "1400".into() });
    let out = nd_rewrite(text, &Cfg { dhcp: false, addrs: vec!["10.10.2.7/24".into()], gateway: "10.10.2.254".into(), dns: vec![], mtu: String::new() }).unwrap();
    assert_eq!(out, "# lab\n[Match]\nName=tnd0\n\n[Network]\nAddress=2001:db8::2/64\nDomains=lan\nDHCP=ipv6\nAddress=10.10.2.7/24\nGateway=10.10.2.254\n\n[Link]\n", "DHCP for IPv6 stays; the IPv6 address and Domains stay");
    assert_eq!(nd_cfg(&out).addrs, ["10.10.2.7/24"]);
    let fresh = nd_rewrite("[Match]\nName=eth1\n", &Cfg { dhcp: true, mtu: "9000".into(), ..Default::default() }).unwrap();
    assert_eq!(fresh, "[Match]\nName=eth1\n\n[Network]\nDHCP=ipv4\n\n[Link]\nMTUBytes=9000\n");
    assert!(nd_rewrite("[Match]\nName=x\n[Network]\n[Route]\nGateway=1.2.3.4\n", &Cfg::default()).is_err());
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
    assert_eq!(ifup_cfg(eth0), Cfg { dhcp: false, addrs: vec!["192.0.2.10/24".into()], gateway: "192.0.2.1".into(), dns: vec!["192.0.2.53".into()], mtu: String::new() }, "netmask becomes a prefix length");
    let vmbr = u.stanzas.iter().find(|s| s.name == "vmbr0").unwrap();
    assert_eq!(ifup_cfg(vmbr).addrs, ["10.0.0.2/24"]);

    let out = ifup_rewrite(INTERFACES, &u.stanzas, "eth0", &Cfg { dhcp: false, addrs: vec!["192.0.2.20/24".into()], gateway: "192.0.2.254".into(), dns: vec![], mtu: "9000".into() }, false).unwrap();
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
    assert_eq!(e2.cfg.as_ref().unwrap(), &Cfg { dhcp: true, mtu: "1400".into(), ..Default::default() });
    assert_eq!(net.get("veth9").unwrap().owner, Owner::None, "unmanaged by NetworkManager and nothing else");
    assert!(!net.get("lo").unwrap().block.is_empty());

    let new = Cfg { dhcp: false, addrs: vec!["192.0.2.20/24".into()], gateway: "192.0.2.1".into(), dns: vec!["192.0.2.53".into(), "2001:db8::53".into()], mtu: "9000".into() };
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
#[test]
fn networkd_and_netplan_interfaces() {
    let json = r#"{"Interfaces":[{"Name":"tnp0","AdministrativeState":"configured","OperationalState":"routable","NetworkFile":"/run/systemd/network/10-netplan-tnp0.network"},{"Name":"tnd0","AdministrativeState":"configured","OperationalState":"routable","NetworkFile":"/etc/systemd/network/50-tnd0.network"},{"Name":"host0","AdministrativeState":"configured","OperationalState":"routable","NetworkFile":"/usr/lib/systemd/network/80-container-host0.network"},{"Name":"tnx0","AdministrativeState":"unmanaged","OperationalState":"off","NetworkFile":null}]}"#;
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
    let plan = set_plan(&ctx, &net, eth0, &Cfg { dhcp: false, addrs: vec!["192.0.2.20/24".into()], gateway: "192.0.2.1".into(), dns: vec!["192.0.2.53".into()], mtu: String::new() }, None).unwrap();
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
