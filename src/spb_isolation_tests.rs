use super::*;

/// A management port, two backbone ports and a customer port.
const BASE: &str = "[system]\nhostname = \"bridge\"\n\
    [[interface]]\nname = \"eth0\"\nzone = \"mgmt\"\naddress = \"192.0.2.1/24\"\n\
    [[interface]]\nname = \"eth1\"\nhw-id = \"52:54:00:00:01:01\"\nmtu = 1522\n\
    [[interface]]\nname = \"eth2\"\nmtu = 1522\n\
    [[interface]]\nname = \"eth3\"\n";

const SPB: &str = "[protocols.spb]\n\
    [[protocols.spb.interface]]\nname = \"eth1\"\n\
    [[protocols.spb.interface]]\nname = \"eth2\"\n\
    [[protocols.spb.bvid]]\nvid = 4051\nmode = \"spbm\"\n\
    [[protocols.spb.service]]\nisid = 10000\nbvid = 4051\n\
    [[protocols.spb.service.attachment]]\ninterface = \"eth3\"\nvid = 300\n";

fn parsed(base: &str) -> Appliance {
    let mut a: Appliance = toml::from_str(&format!("{base}{SPB}")).expect("parses");
    a.normalize();
    a
}

fn refusal(base: &str) -> String {
    match crate::spb::validate(&parsed(base)) {
        Ok(()) => panic!("accepted:\n{base}"),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn every_backbone_and_customer_port_is_an_spb_port() {
    let all: Vec<String> = ports(&parsed(BASE)).into_iter().collect();
    assert_eq!(all, ["eth1", "eth2", "eth3"]);
    let mut none: Appliance = toml::from_str(BASE).unwrap();
    none.normalize();
    assert!(ports(&none).is_empty());
}

#[test]
fn an_spb_port_takes_no_layer3_setting_and_carries_no_other_link() {
    crate::spb::validate(&parsed(BASE)).unwrap();
    let customer = "[[interface]]\nname = \"eth3\"\n";
    let backbone = "[[interface]]\nname = \"eth2\"\nmtu = 1522\n";
    for (from, to, want) in [
        (
            customer,
            "[[interface]]\nname = \"eth3\"\naddress = \"198.51.100.1/24\"\n",
            "eth3 has `address`",
        ),
        (
            customer,
            "[[interface]]\nname = \"eth3\"\naddress = \"dhcp\"\n",
            "eth3 has `address`",
        ),
        (
            backbone,
            "[[interface]]\nname = \"eth2\"\nmtu = 1522\naddress6 = \"auto\"\n",
            "eth2 has `address6`",
        ),
        (
            customer,
            "[[interface]]\nname = \"eth3\"\n\
             [[interface]]\nname = \"eth3.9\"\nparent = \"eth3\"\nvlan = 9\n",
            "eth3.9 is stacked on eth3",
        ),
        (
            customer,
            "[[interface]]\nname = \"eth3\"\n\
             [[interface]]\nname = \"br0\"\ntype = \"bridge\"\nmember = [\"eth3\"]\n",
            "eth3 is a member of br0",
        ),
    ] {
        assert!(BASE.contains(from), "{from}");
        let e = refusal(&BASE.replacen(from, to, 1));
        assert!(e.contains(want), "want {want:?}, got: {e}");
        assert!(e.contains("bridged frames only"), "{e}");
    }
}

#[test]
fn spb_needs_a_zoned_port_for_the_agent_to_attach_its_firewall_to() {
    let unzoned = BASE.replace("zone = \"mgmt\"\n", "");
    let e = refusal(&unzoned);
    assert!(e.contains("no enabled interface has a zone"), "{e}");
    let disabled = BASE.replace("zone = \"mgmt\"\n", "zone = \"mgmt\"\ndisabled = true\n");
    let e = refusal(&disabled);
    assert!(e.contains("no enabled interface has a zone"), "{e}");
}

#[test]
fn the_ruleset_drops_ip_and_arp_on_spb_ports_and_nothing_else() {
    let ports: BTreeSet<String> = ["eth1", "eth3"].map(String::from).into();
    let rules = render(&ports);
    // Replaced whether or not the table exists, in one transaction.
    assert!(rules.starts_with(
        "table inet sentinel_spb_isolation {}\ndelete table inet sentinel_spb_isolation\n\
         table arp sentinel_spb_isolation {}\ndelete table arp sentinel_spb_isolation\n"
    ));
    for (hook, dir) in [
        ("hook input", "iifname"),
        ("hook forward", "iifname"),
        ("hook forward", "oifname"),
        ("hook output", "oifname"),
    ] {
        assert!(rules.contains(hook), "{rules}");
        assert!(
            rules.contains(&format!("{dir} {{ \"eth1\", \"eth3\" }} counter drop")),
            "{rules}"
        );
    }
    assert!(
        rules.contains("table arp sentinel_spb_isolation {\n"),
        "{rules}"
    );
    // No accept, no other match: it filters SPB ports and nothing else.
    assert_eq!(rules.matches("counter drop").count(), 6, "{rules}");
    assert!(!rules.contains("accept\n"), "{rules}");
    // Without SPB ports it only takes the table away.
    let gone = render(&BTreeSet::new());
    assert!(!gone.contains("chain"), "{gone}");
    assert!(gone.contains("delete table inet sentinel_spb_isolation"));
}

#[test]
fn a_port_name_outside_the_kernel_alphabet_never_reaches_the_ruleset() {
    let bad: BTreeSet<String> = ["eth1\" } accept".to_string()].into();
    let e = format!("{:#}", check_names(&bad).unwrap_err());
    assert!(e.contains("is not an interface name"), "{e}");
    let good: BTreeSet<String> = ["eth1", "enp3s0.7", "lan_2-a"].map(String::from).into();
    check_names(&good).unwrap();
}

#[test]
fn an_spb_port_gets_no_ipv6_no_forwarding_and_answers_no_arp() {
    let a = parsed(BASE);
    let sys: Vec<String> = crate::net::link_sysctls(&a)
        .into_iter()
        .filter(|(_, iface, _, _)| iface == "eth3")
        .map(|(dir, iface, knob, v)| format!("{dir}.{iface}.{knob}={v}"))
        .collect();
    assert_eq!(
        sys,
        [
            "net.ipv6.conf.eth3.disable_ipv6=1",
            "net.ipv6.conf.eth3.forwarding=0",
            "net.ipv4.conf.eth3.forwarding=0",
            "net.ipv4.conf.eth3.rp_filter=1",
            "net.ipv4.conf.eth3.arp_ignore=8",
            "net.ipv4.conf.eth3.arp_announce=2",
            "net.ipv4.conf.eth3.accept_local=0",
        ]
    );
    // The management port keeps what its own blocks say.
    assert!(
        crate::net::link_sysctls(&a)
            .iter()
            .all(|(_, iface, knob, _)| iface != "eth0" || *knob != "disable_ipv6")
    );
    for line in [
        "LinkLocalAddressing=no",
        "IPv6AcceptRA=no",
        "DHCP=no",
        "IPv4Forwarding=no",
    ] {
        assert!(NETWORK.contains(line), "{NETWORK}");
    }
}

#[test]
fn an_spb_port_is_a_physical_port() {
    let customer = "[[interface]]\nname = \"eth3\"\n";
    for (to, want) in [
        (
            "[[interface]]\nname = \"eth3\"\nparent = \"eth4\"\nvlan = 30\n\
             [[interface]]\nname = \"eth4\"\n",
            "eth3 rides on eth4",
        ),
        (
            "[[interface]]\nname = \"eth3\"\ntype = \"bridge\"\n",
            "eth3 is a bridge device",
        ),
        (
            "[[interface]]\nname = \"eth3\"\ntype = \"bond\"\n",
            "eth3 is a bond device",
        ),
        (
            "[[interface]]\nname = \"eth3\"\ntype = \"gretap\"\n\
             local = \"192.0.2.1\"\nremote = \"192.0.2.2\"\n",
            "eth3 is a gretap device",
        ),
    ] {
        let config = format!("{}{SPB}", BASE.replacen(customer, to, 1));
        let mut a: Appliance = match toml::from_str(&config) {
            Ok(a) => a,
            Err(e) => panic!("{to}: {e}"),
        };
        a.normalize();
        let e = format!("{:#}", crate::spb::validate(&a).unwrap_err());
        assert!(e.contains(want), "want {want:?}, got: {e}");
    }
}

#[test]
fn a_failure_to_close_the_ports_refuses_a_commit_and_holds_them_down_at_boot() {
    let e = on_failure(ApplyMode::Live, anyhow::anyhow!("nft: no such table")).unwrap_err();
    assert!(format!("{e:#}").contains("nft: no such table"));
    match on_failure(ApplyMode::Boot, anyhow::anyhow!("nft: no such table")).unwrap() {
        Isolation::HeldDown(why) => {
            assert!(
                why.contains("held down") && why.contains("nft: no such table"),
                "{why}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_port_that_leaves_spb_gets_a_fresh_links_parameters_back() {
    let now: BTreeSet<String> = ["eth1".to_string()].into();
    let left = left_spb("eth1\neth2\n\neth3\n", &now);
    assert_eq!(left, ["eth2".to_string(), "eth3".to_string()].into());
    assert!(left_spb("", &now).is_empty());

    let default = |dir: &str, knob: &str| match (dir, knob) {
        ("net.ipv6.conf", "disable_ipv6") => Some("0".to_string()),
        ("net.ipv4.conf", "arp_ignore") => Some("0".to_string()),
        ("net.ipv4.conf", "rp_filter") => Some("2".to_string()),
        _ => None,
    };
    let only: BTreeSet<String> = ["eth2".to_string()].into();
    let sys: Vec<String> = resets(&only, default)
        .into_iter()
        .map(|(dir, port, knob, v)| format!("{dir}.{port}.{knob}={v}"))
        .collect();
    assert_eq!(
        sys,
        [
            "net.ipv6.conf.eth2.disable_ipv6=0",
            "net.ipv4.conf.eth2.rp_filter=2",
            "net.ipv4.conf.eth2.arp_ignore=0",
        ]
    );
    // Every knob an SPB port gets is one that is given back.
    let all = |_: &str, _: &str| Some("0".to_string());
    assert_eq!(resets(&only, all).len(), SYSCTLS.len());
}
