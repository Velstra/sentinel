use super::*;

/// Two routers on one link, `default_action` on the zone, and what `more` adds.
fn edge(default_action: &str, more: &str) -> String {
    format!(
        r#"
[system]
hostname = "edge"
[[interface]]
name = "eth1"
zone = "wan"
address = "10.10.0.1/24"
address6 = "2001:db8::1/64"
[[interface]]
name = "eth2"
zone = "lan"
address = "10.20.0.1/24"
[zone.wan]
default_action = "{default_action}"
[protocols]
router-id = "10.10.0.1"
[protocols.bgp]
local-as = 65001
[[protocols.bgp.neighbor]]
address = "10.10.0.2"
remote-as = 65002
bfd = true
{more}
"#
    )
}

fn rule(fields: &str) -> String {
    format!("[[rule]]\nname = \"bfd-wan\"\nfrom = \"wan\"\naction = \"accept\"\n{fields}\n")
}

fn neighbor(address: &str, more: &str) -> String {
    format!(
        "[[protocols.bgp.neighbor]]\naddress = \"{address}\"\nremote-as = 65003\nbfd = true\n{more}\n"
    )
}

fn said(text: &str) -> Vec<String> {
    let a = Appliance::from_toml(text).expect("valid");
    let ours = warnings(&a);
    let all = a.warnings();
    assert!(
        ours.iter().all(|w| all.contains(w)),
        "commit does not say it"
    );
    ours
}

#[test]
fn a_zone_that_drops_by_default_is_named_with_the_lines_to_set() {
    assert_eq!(
        said(&edge("drop", "")),
        [
            "protocols bfd: zone \"wan\" drops BFD (udp/3784) from bgp neighbor 10.10.0.2. The \
             session stays down, and a failure is noticed only by the timers of the routing \
             protocol. To let it in:\n  \
             set firewall rule bfd-wan from wan\n  \
             set firewall rule bfd-wan proto udp\n  \
             set firewall rule bfd-wan port 3784\n  \
             set firewall rule bfd-wan source 10.10.0.2/32\n  \
             set firewall rule bfd-wan action accept"
        ]
    );
}

/// The lines have to work as printed: entered as they are, the warning is gone.
#[test]
fn the_lines_in_the_warning_do_what_it_says() {
    let more = [
        neighbor("10.10.0.3", "passive = true"),
        neighbor("2001:db8::2", ""),
        rule("proto = \"tcp\"\nport = 22"),
        "[protocols.babel]\ninterfaces = [\"eth2\"]\nbfd = true\n[zone.lan]\ndefault_action = \"drop\""
            .into(),
    ];
    let text = edge("drop", &more.join("\n"));
    let warned = said(&text);
    assert_eq!(warned.len(), 3, "{warned:#?}");
    let all = warned.join("\n");
    assert!(all.contains("bfd-wan-2 source 10.10.0.0/24"), "{all}");
    assert!(all.contains("bfd-wan-3 source 2001:db8::2/128"), "{all}");
    assert!(all.contains("bgp-wan source 10.10.0.3/32"), "{all}");
    assert!(!all.contains("rule bfd-wan "), "that rule exists: {all}");
    assert!(!all.contains("bfd-lan source"), "{all}");

    let mut session = crate::session::Session::empty();
    session.replace_candidate(Appliance::from_toml(&text).unwrap());
    for line in all.lines().filter_map(|l| l.strip_prefix("  set ")) {
        let words: Vec<&str> = line.split(' ').collect();
        session.set(&words).expect(line);
    }
    let after = session.preview().expect("valid");
    assert_eq!(warnings(&after), [""; 0]);
}

#[test]
fn a_zone_that_lets_bfd_in_draws_no_warning() {
    assert_eq!(said(&edge("accept", "")), [""; 0]);
    // The zone without a default of its own: the global one, or a broad rule.
    let inherits =
        |more: &str| edge("drop", more).replace("[zone.wan]\ndefault_action = \"drop\"\n", "");
    assert_eq!(said(&inherits("")).len(), 1, "drops from the factory");
    let accepts = "[firewall]\ndefault_action = \"accept\"";
    for more in [accepts.to_string(), rule("")] {
        assert_eq!(said(&inherits(&more)), [""; 0], "{more}");
    }
    for fields in [
        "proto = \"udp\"\nport = 3784",
        "proto = \"tcp_udp\"\nport = 3784",
        "proto = \"udp\"\nport = \"3780-3790\"",
        "proto = \"udp\"\nport = 3784\nsource = \"10.10.0.2/32\"",
        "proto = \"udp\"\nport = 3784\nsource = \"10.0.0.0/8\"",
        "proto = \"udp\"\nport = 3784\nto = \"firewall\"",
        "proto = \"udp\"\nport-group = \"ports\"\nsource-group = \"peers\"",
        "proto = \"udp\"\nport = 3784\ninterface-group = \"links\"",
        "proto = \"udp\"\nport = 3784\n[rule.schedule]\ndays = [\"mon\"]\nstart = \"08:00\"\nend = \"08:01\"",
        "source-mac-group = \"routers\"",
    ] {
        let groups = "[zone.firewall]\nlocal = true\n[firewall.group.address]\npeers = [\"10.10.0.2/32\"]\n\
                      [firewall.group.port]\nports = [\"3784\"]\n\
                      [firewall.group.interface]\nlinks = [\"eth1\"]\n\
                      [firewall.group.mac]\nrouters = [\"02:00:00:00:00:02\"]\n";
        let text = edge("drop", &format!("{}{groups}", rule(fields)));
        assert_eq!(said(&text), [""; 0], "{fields}");
    }
}

#[test]
fn a_rule_for_something_else_does_not_count() {
    for fields in [
        "proto = \"tcp\"\nport = 3784",
        "proto = \"udp\"\nport = 4784",
        "proto = \"udp\"\nport = 3784\nsource = \"10.10.0.77/32\"",
        "proto = \"udp\"\nport = 3784\nfamily = \"ipv6\"",
        "proto = \"udp\"\nport = 3784\ndirection = \"out\"",
        "proto = \"udp\"\nport = 3784\ndisabled = true",
    ] {
        let said = said(&edge("drop", &rule(fields)));
        assert_eq!(said.len(), 1, "{fields}: {said:?}");
    }
}

#[test]
fn every_protocol_that_runs_bfd_is_asked_for() {
    let igps = r#"
[protocols.ospf]
interfaces = ["eth1", "eth2"]
passive-interfaces = ["eth2"]
bfd = true
[protocols.ospf3]
interfaces = ["eth1"]
bfd = true
[protocols.rip]
interfaces = ["eth1"]
bfd = true
[protocols.babel]
interfaces = ["eth1"]
bfd = true
[protocols.isis]
interfaces = ["eth1"]
system-id = "0000.0000.0001"
area = "49.0001"
bfd = true
"#;
    let all = said(&edge("drop", igps)).join("\n");
    for who in ["ospf", "ospf3", "rip", "babel", "isis"] {
        assert!(all.contains(&format!("{who} on eth1")), "{who}: {all}");
    }
    assert!(!all.contains("eth2"), "no neighbour there: {all}");
    let off = edge("drop", igps).replace("bfd = true", "bfd = false");
    assert_eq!(said(&off), [""; 0]);
}

/// Nothing is said about a neighbour whose way in is not known.
#[test]
fn a_neighbour_that_may_come_in_another_way_draws_no_warning() {
    let text = edge("drop", "");
    for (what, other) in [
        (
            "shut down",
            text.replace("bfd = true", "bfd = true\nshutdown = true"),
        ),
        ("no zone", text.replacen("zone = \"wan\"\n", "", 1)),
        ("no subnet", text.replace("10.10.0.2", "192.0.2.9")),
        (
            "dhcp",
            text.replace("address = \"10.10.0.1/24\"", "address = \"dhcp\""),
        ),
        (
            "a second link that accepts",
            text.replace("address = \"10.20.0.1/24\"", "address = \"10.10.0.9/24\"")
                + "[zone.lan]\ndefault_action = \"accept\"\n",
        ),
        (
            "ipsec",
            text.clone()
                + "[[vpn.ipsec]]\nname = \"site\"\nlocal = \"10.10.0.1\"\nremote = \"203.0.113.1\"\n\
                   local-subnet = \"10.20.0.0/24\"\nremote-subnet = \"10.10.0.0/28\"\npsk = \"zq-long-enough\"\n",
        ),
    ] {
        assert_eq!(said(&other), [""; 0], "{what}");
    }
}

#[test]
fn a_passive_bgp_neighbour_needs_the_way_in_for_bgp_too() {
    let passive =
        |fields: &str| edge("drop", fields).replace("bfd = true", "bfd = false\npassive = true");
    let all = said(&passive(""));
    assert_eq!(all.len(), 1, "{all:?}");
    for part in [
        "protocols bgp",
        "tcp/179",
        "bgp neighbor 10.10.0.2",
        "rule bgp-wan port 179",
    ] {
        assert!(all[0].contains(part), "{part}: {all:?}");
    }
    assert_eq!(
        said(&passive(&rule("proto = \"tcp\"\nport = 179"))),
        [""; 0]
    );
}
