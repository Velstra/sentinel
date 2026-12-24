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

/// What commit, the API and every other way in for a new configuration say.
fn refusal(text: &str) -> String {
    let a = Appliance::from_toml(text).expect("a configuration of an earlier version loads");
    format!(
        "{:#}",
        crate::admission::check(None, &a).expect_err("refused")
    )
}

/// The saved configuration as the boot loads it.
fn booted(text: &str) -> (Appliance, Vec<crate::config::BootLegacy>) {
    Appliance::saved_lenient_noted(std::path::Path::new("appliance.toml"), text)
        .expect("a saved configuration has to boot")
}

fn rendered(a: &Appliance) -> toml::Value {
    toml::from_str(&crate::wren::compile_wren(a).to_toml().unwrap()).unwrap()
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

/// `text` after entering the lines of its warnings, exactly as printed.
fn with_the_lines(text: &str) -> Appliance {
    let mut session = crate::session::Session::empty();
    session.replace_candidate(Appliance::from_toml(text).unwrap());
    let all = said(text).join("\n");
    for line in all.lines().filter_map(|l| l.strip_prefix("  set ")) {
        let words: Vec<&str> = line.split(' ').collect();
        session.set(&words).expect(line);
    }
    session.preview().expect("valid")
}

/// Who may reach `proto`/`port` from the zone "wan", by the rules in the data plane.
fn admitted(a: &Appliance, proto: &str, port: u16) -> Vec<String> {
    let cfg = crate::compile::compile(a);
    let wan = cfg.policies.iter().find(|p| p.name == "wan").unwrap();
    let rules = wan.port_rules.iter();
    let ours = rules.filter(|r| r.proto == proto && r.port == port && r.action == "pass");
    let mut out: Vec<String> = ours
        .map(|r| r.src.clone().unwrap_or("anybody".into()))
        .collect();
    out.sort();
    out
}

const EVERY_IGP: &str = r#"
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

/// Entered as they are, the lines end the warning, and they admit the neighbours
/// and nobody else.
#[test]
fn the_lines_in_the_warning_admit_the_neighbours_only() {
    let one = with_the_lines(&edge("drop", ""));
    assert_eq!(admitted(&one, "udp", 3784), ["10.10.0.2/32"]);

    let taken = rule("proto = \"tcp\"\nport = 22");
    let several = edge(
        "drop",
        &[
            neighbor("10.10.0.3", "passive = true"),
            neighbor("2001:db8::2", ""),
            taken,
        ]
        .concat(),
    );
    let after = with_the_lines(&several);
    assert_eq!(warnings(&after), [""; 0]);
    assert_eq!(
        admitted(&after, "udp", 3784),
        ["10.10.0.2/32", "10.10.0.3/32", "2001:db8::2/128"]
    );
    assert_eq!(admitted(&after, "tcp", 179), ["10.10.0.3/32"]);
    assert_eq!(admitted(&after, "tcp", 22), ["anybody"], "the rule there");
}

/// An IGP finds its neighbours by itself: their source is the subnet of the link,
/// or the link-local addresses. A BGP neighbour beside it keeps its own.
#[test]
fn an_igp_gets_no_more_than_its_link() {
    let with = |igp: &str| {
        let after = with_the_lines(&edge("drop", igp));
        assert_eq!(warnings(&after), [""; 0], "{igp}");
        admitted(&after, "udp", 3784)
    };
    let (own, link, local) = ("10.10.0.2/32", "10.10.0.0/24", "fe80::/10");
    assert_eq!(with(EVERY_IGP), [link, own, local]);
    let on_eth1 = "interfaces = [\"eth1\"]\nbfd = true";
    for (igp, source) in [
        ("ospf", link),
        ("rip", link),
        ("ospf3", local),
        ("babel", local),
    ] {
        let mut want = [own, source];
        want.sort();
        assert_eq!(
            with(&format!("[protocols.{igp}]\n{on_eth1}")),
            want,
            "{igp}"
        );
    }
    let isis =
        format!("[protocols.isis]\nsystem-id = \"0000.0000.0001\"\narea = \"49.0001\"\n{on_eth1}");
    assert_eq!(with(&isis), [link, own]);
    // Without an IPv4 address on the link IS-IS runs BFD over link-local ones.
    let v6_only = edge("drop", &isis)
        .replace("address = \"10.10.0.1/24\"\n", "")
        .replace("bfd = true\n[protocols.isis]", "[protocols.isis]");
    assert_eq!(admitted(&with_the_lines(&v6_only), "udp", 3784), [local]);
    // The subnet of a /32 is this box alone: no line would let a neighbour in.
    for igp in ["ospf", "rip", "isis"] {
        let text = edge("drop", &format!("[protocols.{igp}]\n{on_eth1}"))
            .replace("\"10.10.0.1/24\"", "\"10.10.0.1/32\"")
            .replace("bfd = true\n[protocols.", "[protocols.");
        let text = text.replace(
            "[protocols.isis]",
            "[protocols.isis]\nsystem-id = \"0000.0000.0001\"\narea = \"49.0001\"",
        );
        assert!(!said(&text).iter().any(|w| w.contains(igp)), "{igp}");
    }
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
        "proto = \"udp\"\nport = 3784\nsource = \"10.10.0.2\"",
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

/// A scheduled drop beside an accept closes the way in for a while, not for good.
#[test]
fn a_scheduled_drop_draws_no_warning() {
    let night = "[rule.schedule]\ndays = [\"mon\"]\nstart = \"01:00\"\nend = \"02:00\"";
    for port in ["3784", "\"3780-3790\""] {
        let drop = format!(
            "[[rule]]\nname = \"night\"\nfrom = \"wan\"\naction = \"drop\"\nproto = \"udp\"\n\
             port = {port}\n{night}\n"
        );
        let accept = rule("proto = \"udp\"\nport = 3784");
        assert_eq!(
            said(&edge("drop", &format!("{accept}{drop}"))),
            [""; 0],
            "{port}"
        );
        assert_eq!(said(&edge("drop", &drop)).len(), 1, "nothing accepts");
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
        "proto = \"udp\"\nport = 3784\nsource = \"fe80::/10\"",
        "proto = \"udp\"\nport = 3784\ndisabled = true",
    ] {
        let said = said(&edge("drop", &rule(fields)));
        assert_eq!(said.len(), 1, "{fields}: {said:?}");
    }
}

#[test]
fn every_protocol_that_runs_bfd_is_asked_for() {
    let all = said(&edge("drop", EVERY_IGP)).join("\n");
    for who in ["ospf", "ospf3", "rip", "babel", "isis"] {
        assert!(all.contains(&format!("{who} on eth1")), "{who}: {all}");
    }
    assert!(!all.contains("eth2"), "no neighbour there: {all}");
    let off = edge("drop", EVERY_IGP).replace("bfd = true", "bfd = false");
    assert_eq!(said(&off), [""; 0]);
}

/// Babel also runs on a link that only its own cost names.
#[test]
fn a_babel_link_with_a_cost_is_asked_for_too() {
    let babel = "[protocols.babel]\nbfd = true\n[[protocols.babel.interface]]\nname = \"eth1\"\nrxcost = 96\n";
    let all = said(&edge("drop", babel));
    assert!(all.iter().any(|s| s.contains("babel on eth1")), "{all:?}");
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

/// Each key the routing daemon does not start with, as `[protocols.bfd]`
/// spells it, and what the refusal has to say.
const UNUSABLE: [(&str, &str); 5] = [
    ("auth-type = \"keyed-sha1\"", "auth-key is not"),
    ("auth-key = \"zq-secret\"", "auth-type is not"),
    ("auth-key-id = 7", "auth-type is not"),
    (
        "auth-type = \"keyed-sha1\"\nauth-key = \"\"",
        "must not be empty",
    ),
    (
        "auth-type = \"simple\"\nauth-key = \"zq-secret-over-16\"",
        "at most 16 bytes",
    ),
];

fn for_neighbor(fields: &str) -> String {
    fields.replace("auth-", "bfd-auth-")
}

#[test]
fn commit_refuses_a_key_that_cannot_be_used() {
    for (fields, why) in UNUSABLE {
        let general = refusal(&edge("accept", &format!("[protocols.bfd]\n{fields}")));
        assert!(general.contains("protocols bfd: "), "{general}");
        assert!(general.contains(why), "{fields}: {general}");
        let own = refusal(&edge("accept", &for_neighbor(fields)));
        assert!(own.contains("protocols bgp neighbor 10.10.0.2: "), "{own}");
        assert!(own.contains(why), "{fields}: {own}");
        assert!(!format!("{general}{own}").contains("zq-secret"), "the key");
    }
}

#[test]
fn a_key_that_can_be_used_is_accepted_and_rendered() {
    let key = "auth-type = \"simple\"\nauth-key = \"exactly-16-bytes\"\nauth-key-id = 7";
    let text = edge(
        "accept",
        &format!("{}\n[protocols.bfd]\n{key}", for_neighbor(key)),
    );
    let a = Appliance::from_toml(&text).unwrap();
    crate::admission::check(None, &a).expect("admitted");
    let out = rendered(&a);
    assert_eq!(out["bfd"]["auth-key"].as_str(), Some("exactly-16-bytes"));
    assert_eq!(out["bfd"]["auth-key-id"].as_integer(), Some(7));
    let n = &out["bgp"]["neighbor"][0];
    assert_eq!(n["bfd-auth-type"].as_str(), Some("simple"));
    assert_eq!(n["bfd-auth-key"].as_str(), Some("exactly-16-bytes"));
}

#[test]
fn a_saved_key_that_cannot_be_used_boots_without_it_and_says_so() {
    for (fields, why) in UNUSABLE {
        let text = edge(
            "accept",
            &format!(
                "{}\n[protocols.bfd]\nmin-tx = 250\n{fields}",
                for_neighbor(fields)
            ),
        );
        let (a, notes) = booted(&text);
        // The routing daemon gets everything but the key.
        let out = rendered(&a);
        assert_eq!(out["bfd"]["min-tx"].as_integer(), Some(250));
        let n = &out["bgp"]["neighbor"][0];
        assert_eq!(n["bfd"].as_bool(), Some(true));
        for name in ["auth-type", "auth-key", "auth-key-id"] {
            assert!(out["bfd"].get(name).is_none(), "{fields}: {name}");
            assert!(n.get(format!("bfd-{name}")).is_none(), "{fields}: {name}");
        }
        // It is said, without the key: the note is world-readable.
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes.iter().all(|n| n.message.contains(why)), "{notes:?}");
        let stored = serde_json::to_string(&notes).unwrap();
        assert!(!stored.contains("zq-secret"), "{stored}");
        let shown = crate::boot_fallback::describe_legacy(&notes).unwrap();
        assert!(shown.contains("SAVED BFD KEYS"), "{shown}");
        assert!(
            shown.contains("protocols bgp neighbor 10.10.0.2"),
            "{shown}"
        );
        assert!(!shown.contains("SAVED RULES"), "{shown}");
        // The configuration still holds what was written. It can be read back, as
        // every revert does, and commit refuses it.
        assert_eq!(
            rendered(&a),
            rendered(&Appliance::from_toml(&text).unwrap())
        );
        assert!(refusal(&a.to_toml().unwrap()).contains(why), "{fields}");
    }
}

#[test]
fn a_saved_key_that_can_be_used_is_no_note() {
    let key = "[protocols.bfd]\nauth-type = \"keyed-sha1\"\nauth-key = \"k\"";
    let (a, notes) = booted(&edge("accept", key));
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(rendered(&a)["bfd"]["auth-key"].as_str(), Some("k"));
}

/// `edge` with its neighbour moved to 192.0.2.9, on none of our links.
fn far(remote_as: u32, more: &str) -> String {
    edge("drop", more)
        .replace("10.10.0.2", "192.0.2.9")
        .replace("65002", &remote_as.to_string())
}

fn runs_multihop(text: &str) -> Option<bool> {
    let a = Appliance::from_toml(text).expect("valid");
    let bgp = a.protocols.bgp.as_ref().unwrap();
    is_multihop(&a, bgp, &bgp.neighbors[0])
}

/// The same table as the routing daemon's `path_options`.
#[test]
fn the_kind_of_session_follows_what_the_routing_daemon_decides() {
    // On the link: single-hop, whatever the session is.
    let ibgp = edge("drop", "").replace("65002", "65001");
    let link_local = ibgp.replace("10.10.0.2", "fe80::2");
    for text in [&edge("drop", "ebgp-multihop = 4"), &ibgp, &link_local] {
        assert_eq!(runs_multihop(text), Some(false), "{text}");
    }
    let forced = edge("drop", "bfd-multihop = true");
    assert_eq!(runs_multihop(&forced), Some(true));
    // Further away.
    for (remote_as, more, multihop) in [
        (65002, "", false),
        (65002, "ebgp-multihop = 1", false),
        (65002, "ebgp-multihop = 2", true),
        (65002, "ttl-security = 3", true),
        (65001, "", true),
        (65001, "local-as = 65009", false),
        (65009, "local-as = 65009", true),
        (65001, "bfd-multihop = false", false),
        (65002, "bfd-multihop = true", true),
    ] {
        let kind = runs_multihop(&far(remote_as, more));
        assert_eq!(kind, Some(multihop), "{remote_as} {more}");
    }
    // The neighbour may be on the link that gets its address at run time.
    let dhcp = far(65001, "").replace("\"10.20.0.1/24\"", "\"dhcp\"");
    assert_eq!(runs_multihop(&dhcp), None);
    assert_eq!(said(&dhcp), [""; 0]);
}

const OWN_KEY: &str = "bfd-auth-type = \"keyed-sha1\"\nbfd-auth-key = \"k\"";

/// A multihop session needs its own port, and the lines open that one for the
/// neighbour alone.
#[test]
fn a_multihop_session_is_named_with_its_port() {
    let near = edge("drop", &format!("bfd-multihop = true\n{OWN_KEY}"));
    let after = with_the_lines(&near);
    assert_eq!(warnings(&after), [""; 0]);
    assert_eq!(admitted(&after, "udp", 4784), ["10.10.0.2/32"]);
    assert_eq!(admitted(&after, "udp", 3784), [""; 0]);

    // One zone holds every link, so the neighbour comes in by it.
    let one_zone = far(65001, OWN_KEY).replace("zone = \"lan\"", "zone = \"wan\"");
    let after = with_the_lines(&one_zone);
    assert_eq!(warnings(&after), [""; 0]);
    assert_eq!(admitted(&after, "udp", 4784), ["192.0.2.9/32"]);
}

/// Which of two zones a far neighbour comes in by depends on the routes, so the
/// warning names both and guesses none. If one lets it in, nothing is certain.
#[test]
fn a_far_neighbour_can_come_in_by_every_zone() {
    let lan = "[zone.lan]\ndefault_action = \"drop\"\n";
    let text = far(65001, &format!("{OWN_KEY}\n{lan}"));
    let warned = said(&text);
    assert_eq!(warned.len(), 1, "{warned:?}");
    for part in [
        "zones \"lan\", \"wan\" drop BFD (udp/4784) from bgp neighbor 192.0.2.9.",
        "with the zone it arrives in as ZONE:",
        "\n  set firewall rule bfd-multihop from ZONE",
        "\n  set firewall rule bfd-multihop source 192.0.2.9/32",
    ] {
        assert!(warned[0].contains(part), "{part}: {warned:?}");
    }
    let rule = |zone: &str| {
        format!(
            "[[rule]]\nname = \"r\"\nfrom = \"{zone}\"\naction = \"accept\"\nproto = \"udp\"\n\
             port = 4784\n"
        )
    };
    for zone in ["lan", "wan"] {
        let open = far(65001, &format!("{OWN_KEY}\n{lan}{}", rule(zone)));
        assert_eq!(said(&open), [""; 0], "{zone}");
    }
    let accepting = text.replace(lan, &lan.replace("drop", "accept"));
    assert_eq!(said(&accepting), [""; 0]);
}

/// Nothing arrives on the link that only holds the loopback address of iBGP, so
/// it does not count as an open way in.
#[test]
fn a_dummy_link_is_no_way_in() {
    let dummy = "[[interface]]\nname = \"loop0\"\ntype = \"dummy\"\naddress = \"10.255.0.1/32\"\n";
    let lan = "[zone.lan]\ndefault_action = \"drop\"\n[zone.loop]\ndefault_action = \"accept\"\n";
    let closed = format!("{OWN_KEY}\n{lan}");
    let want = said(&far(65001, &closed));
    assert_eq!(want.len(), 1, "{want:?}");
    for zone in ["", "zone = \"loop\"\n"] {
        let text = far(65001, &format!("{closed}{dummy}{zone}"));
        assert_eq!(said(&text), want, "{zone:?}");
    }
}

/// The provider assigns the address of a PPPoE line, so none is configured.
#[test]
fn a_far_neighbour_can_come_in_by_pppoe() {
    let lan = "[zone.lan]\ndefault_action = \"drop\"\n[zone.dsl]\ndefault_action = \"DSL\"\n";
    let line = "[[interface]]\nname = \"ppp0\"\ntype = \"pppoe\"\nparent = \"eth1\"\nzone = \"dsl\"\n\
                [interface.pppoe]\nusername = \"u\"\npassword = \"p\"\n";
    let with = |action: &str| {
        let zones = lan.replace("DSL", action);
        said(&far(65001, &format!("{OWN_KEY}\n{zones}{line}")))
    };
    let warned = with("drop");
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(
        warned[0].contains("zones \"dsl\", \"lan\", \"wan\" drop BFD"),
        "{warned:?}"
    );
    assert_eq!(with("accept"), [""; 0]);
}

#[test]
fn a_multihop_session_without_a_key_is_named() {
    let open = |more: &str| said(&far(65001, more).replace("\"drop\"", "\"accept\""));
    let warned = open("");
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains("neighbor 192.0.2.9: multihop BFD without a key"));
    let key = "auth-type = \"keyed-sha1\"\nauth-key = \"k\"";
    assert_eq!(open(OWN_KEY), [""; 0]);
    assert_eq!(open(&format!("[protocols.bfd]\n{key}")), [""; 0]);
    assert_eq!(open("bfd-multihop = false"), [""; 0]);
}

/// What `validate` refuses, on every load: no earlier version knew these settings.
fn invalid(text: &str) -> String {
    format!("{:#}", Appliance::from_toml(text).expect_err("refused"))
}

#[test]
fn multihop_settings_the_routing_daemon_refuses_are_refused() {
    for (more, why) in [
        ("bfd-min-ttl = 0", "bfd-min-ttl must be 1..=255"),
        (
            "bfd-min-ttl = 250\nbfd-multihop = false",
            "bfd-min-ttl is for multihop BFD",
        ),
        (
            "[protocols.bfd.multihop]\nmin-tx = 0",
            "multihop min-tx must be >= 1",
        ),
        (
            "[protocols.bfd.multihop]\nmin-rx = 0",
            "multihop min-rx must be >= 1",
        ),
        (
            "[protocols.bfd.multihop]\ndetect-mult = 0",
            "multihop detect-mult must be >= 1",
        ),
    ] {
        let said = invalid(&far(65001, more));
        assert!(said.contains(why), "{more}: {said}");
    }
    let link_local = edge("drop", "bfd-multihop = true").replace("10.10.0.2", "fe80::2");
    assert!(invalid(&link_local).contains("not link-local"));
}

#[test]
fn multihop_settings_are_rendered_and_unset_ones_are_not() {
    let out = rendered(&Appliance::from_toml(&edge("accept", "[protocols.bfd]")).unwrap());
    assert!(out["bfd"].get("multihop").is_none());
    let n = &out["bgp"]["neighbor"][0];
    assert!(n.get("bfd-multihop").is_none() && n.get("bfd-min-ttl").is_none());

    let more = "bfd-multihop = true\nbfd-min-ttl = 250\n[protocols.bfd.multihop]\nmin-tx = 2000";
    let out = rendered(&Appliance::from_toml(&far(65001, more)).unwrap());
    let n = &out["bgp"]["neighbor"][0];
    assert_eq!(n["bfd-multihop"].as_bool(), Some(true));
    assert_eq!(n["bfd-min-ttl"].as_integer(), Some(250));
    let multihop = out["bfd"]["multihop"].as_table().unwrap();
    assert_eq!(multihop.len(), 1);
    assert_eq!(multihop["min-tx"].as_integer(), Some(2000));
}
