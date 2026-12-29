use super::*;
use crate::compile::{Schedules, compile_with, zone_policy_ids};

const BASE: &str = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[[pki.ca]]
name = "ca"
common-name = "ca"
[[pki.certificate]]
name = "vpn"
ca = "ca"
common-name = "vpn"
"#;

fn openconnect(settings: &str) -> String {
    format!(
        "{BASE}[vpn.openconnect]\ncertificate = \"vpn\"\npool = \"10.99.0.0/24\"\n{settings}\n\
         [[vpn.openconnect.user]]\nname = \"alice\"\npassword = \"pw\"\n"
    )
}

fn pppoe(settings: &str) -> String {
    format!(
        "{BASE}[services.pppoe-server]\ninterface = \"eth0\"\nlocal-address = \"10.90.0.1\"\n\
         pool-start = \"10.90.0.100\"\n{settings}\n"
    )
}

fn appliance(toml: &str) -> Appliance {
    Appliance::from_toml(toml).unwrap_or_else(|error| panic!("{error:#}\n{toml}"))
}

/// The names and policies the agent gets for links that are not `eth0`.
fn links(appliance: &Appliance) -> Vec<(String, u32)> {
    let compiled = compile_with(appliance, Schedules::All);
    let links = compiled.interfaces.iter().filter(|i| i.name != "eth0");
    links.map(|i| (i.name.clone(), i.policy)).collect()
}

#[test]
fn every_possible_session_gets_the_policy_of_its_zone() {
    for (toml, count, first, last) in [
        (openconnect("zone = \"people\""), 128, "vpn00", "vpn0127"),
        (pppoe("zone = \"people\""), 64, "sub0", "sub63"),
        (
            pppoe("zone = \"people\"\nmax-sessions = 3"),
            3,
            "sub0",
            "sub2",
        ),
    ] {
        // Nothing but sessions is in the zone, and rules may name it.
        let appliance = appliance(&format!(
            "{toml}[[rule]]\nname = \"web\"\nfrom = \"people\"\nproto = \"tcp\"\nport = \"443\"\n\
             action = \"accept\"\n"
        ));
        let id = zone_policy_ids(&appliance)["people"];
        let links = links(&appliance);
        assert_eq!(links.len(), count);
        assert_eq!(links[0], (first.to_owned(), id));
        assert_eq!(links[count - 1], (last.to_owned(), id));
        let compiled = compile_with(&appliance, Schedules::All);
        let policy = compiled.policies.iter().find(|p| p.id == id).unwrap();
        assert_eq!(policy.default_action, "drop");
        assert_eq!(policy.port_rules[0].port, 443);
        // None of them is held for the agent to raise.
        assert!(
            compiled
                .interfaces
                .iter()
                .all(|i| i.name == "eth0" || !i.activate)
        );
        assert!(warnings(&appliance).is_empty());
    }
}

/// A client sends only from the address of its session, whatever its zone says about
/// source validation, and the interfaces next to it in the zone are left alone.
#[test]
fn only_the_links_of_sessions_check_every_source() {
    let shared = "zone = \"lan\"";
    for toml in [
        openconnect(shared),
        openconnect(""),
        pppoe(shared),
        pppoe(""),
    ] {
        let appliance = appliance(&format!(
            "{toml}[zone.lan]\nsource-validation = \"disable\"\n"
        ));
        let compiled = compile_with(&appliance, Schedules::All);
        assert!(compiled.interfaces.len() > 1);
        for link in &compiled.interfaces {
            assert_eq!(link.strict_source, link.name != "eth0", "{}", link.name);
            assert_eq!(link.vni, (link.name != "eth0").then_some(0));
        }
        let policies = compiled.policies.iter();
        assert!(
            policies
                .map(|p| p.source_validation)
                .all(|m| m == "disable")
        );
        // The agent refuses a key that it does not know, so it is named only there.
        let written = toml::to_string(&compiled).unwrap();
        let count = written.matches("strict_source = true").count();
        assert_eq!(count, compiled.interfaces.len() - 1);
        assert!(!written.contains("strict_source = false"));
    }
}

#[test]
fn a_session_in_the_zone_of_the_underlay_brings_no_tunnel_packets() {
    // The agent refuses `strict_source` on an underlay.
    let evpn = "[protocols]\nrouter-id = \"10.0.0.1\"\n[protocols.bgp]\nlocal-as = 65001\n\
                [[protocols.bgp.neighbor]]\naddress = \"10.0.0.2\"\nremote-as = 65001\n\
                evpn = true\n[evpn]\nvtep-ip = \"10.0.0.1\"\nunderlay-interface = \"eth0\"\n";
    for toml in [openconnect("zone = \"lan\""), pppoe("zone = \"lan\"")] {
        let appliance = appliance(&format!("{toml}{evpn}"));
        assert_eq!(crate::evpn::underlays(&appliance), ["eth0"]);
        let compiled = compile_with(&appliance, Schedules::All);
        let strict = compiled.interfaces.iter().filter(|i| i.strict_source);
        assert!(strict.clone().count() > 1);
        assert!(strict.clone().all(|i| i.name != "eth0"));
        let said = crate::evpn::underlay_warnings(&appliance);
        assert!(
            said.iter()
                .all(|w| !w.contains("vpn0") && !w.contains("sub"))
        );
    }
}

#[test]
fn without_a_zone_the_default_action_of_the_firewall_holds() {
    for toml in [openconnect(""), pppoe("")] {
        let appliance = appliance(&toml);
        let links = links(&appliance);
        assert!(!links.is_empty());
        assert!(links.iter().all(|(_, policy)| *policy == 0), "{links:?}");
        // The other answer to the same question, should it be wanted.
        assert!(filtered_with(&appliance, false).is_empty());
        assert!(warnings_with(&appliance, false)[0].contains("nothing filters"));
    }
}

#[test]
fn without_any_zone_there_is_no_firewall_to_wait_for() {
    for toml in [openconnect(""), pppoe("")] {
        let bare = appliance(&toml.replace("zone = \"lan\"\n", ""));
        assert!(filtered(&bare).is_empty());
        assert!(warnings(&bare)[0].contains("nothing filters"));
        refuse_unusable(&bare).unwrap();
    }
    for toml in [openconnect("zone = \"people\""), pppoe("zone = \"people\"")] {
        let bare = appliance(&toml.replace("zone = \"lan\"\n", ""));
        let error = refuse_unusable(&bare).unwrap_err();
        assert!(
            format!("{error:#}").contains("no interface has a zone"),
            "{error:#}"
        );
    }
}

#[test]
fn a_server_that_does_not_run_has_no_links() {
    for toml in [
        openconnect("disabled = true\nzone = \"people\""),
        format!("{BASE}[services.pppoe-server]\nzone = \"people\"\n"),
    ] {
        let appliance = appliance(&toml);
        assert_eq!(links(&appliance), []);
        assert!(warnings(&appliance).is_empty());
        assert!(!zone_policy_ids(&appliance).contains_key("people"));
    }
}

#[test]
fn a_commit_says_when_the_people_are_cut_off() {
    let says = |toml: &str| warnings(&appliance(toml)).join("\n");
    for (server, setting) in [
        (openconnect as fn(&str) -> String, "vpn openconnect"),
        (pppoe, "services pppoe-server"),
    ] {
        let none = says(&server(""));
        assert!(
            none.contains("It is `drop`") && none.contains("reach nothing"),
            "{none}"
        );
        assert!(
            none.contains(&format!("set {setting} zone <zone>")),
            "{none}"
        );

        let accept = "[firewall]\ndefault_action = \"accept\"\n";
        let open = says(&format!("{}{accept}", server("")));
        assert!(open.contains("reach every zone"), "{open}");

        let zoned = server("zone = \"people\"");
        let closed = says(&zoned);
        assert!(closed.contains("no rule accepts anything"), "{closed}");
        for opened in [
            "[zone.people]\ndefault_action = \"accept\"\n",
            "[[rule]]\nname = \"all\"\nfrom = \"people\"\naction = \"accept\"\n",
            accept,
        ] {
            assert_eq!(says(&format!("{zoned}{opened}")), "", "{opened}");
        }
        let off =
            "[[rule]]\nname = \"all\"\nfrom = \"people\"\naction = \"accept\"\ndisabled = true\n";
        assert!(says(&format!("{zoned}{off}")).contains("no rule accepts"));
    }
}

#[test]
fn a_rule_to_the_zone_means_the_addresses_of_the_sessions() {
    let rule = "[[rule]]\nname = \"ssh\"\nfrom = \"lan\"\nto = \"people\"\nproto = \"tcp\"\nport = \"22\"\n\
                action = \"accept\"\n";
    let destinations = |toml: String| -> Vec<String> {
        let compiled = compile_with(&appliance(&format!("{toml}{rule}")), Schedules::All);
        let rules = compiled.policies.iter().flat_map(|p| &p.port_rules);
        rules
            .map(|r| r.dst.clone().expect("a destination"))
            .collect()
    };
    assert_eq!(
        destinations(openconnect("zone = \"people\"")),
        ["10.99.0.0/24"]
    );
    let subscribers = pppoe(
        "zone = \"people\"\nmax-sessions = 5\n[[services.pppoe-server.user]]\nname = \"a\"\n\
         password = \"pw\"\naddress = \"10.91.0.7\"",
    );
    assert_eq!(
        destinations(subscribers),
        ["10.90.0.100/30", "10.90.0.104/32", "10.91.0.7/32"]
    );
}

#[test]
fn prefixes_cover_a_range_exactly() {
    let cover = |first: &str, count| cover(first.parse().unwrap(), count);
    assert_eq!(cover("10.0.0.1", 1), ["10.0.0.1/32"]);
    assert_eq!(cover("10.0.0.0", 256), ["10.0.0.0/24"]);
    assert_eq!(
        cover("10.0.0.3", 6),
        ["10.0.0.3/32", "10.0.0.4/30", "10.0.0.8/32"]
    );
    // The end of the address space ends the pool.
    assert_eq!(cover("255.255.255.254", 64), ["255.255.255.254/31"]);
    assert_eq!(cover("0.0.0.0", 2), ["0.0.0.0/31"]);
}

#[test]
fn an_interface_cannot_have_the_name_of_a_session() {
    for (toml, name) in [
        (openconnect(""), "vpn0127"),
        (pppoe("max-sessions = 5"), "sub4"),
    ] {
        let taken =
            format!("{toml}[[interface]]\nname = \"{name}\"\ntype = \"dummy\"\nzone = \"dmz\"\n");
        let booted = appliance(&taken);
        let error = refuse_unusable(&booted).unwrap_err();
        assert!(format!("{error:#}").contains("another name"), "{error:#}");
        // A saved configuration boots with it: as many sessions as before, and
        // the agent gets no name twice.
        let mut links = links(&booted);
        let interface = links.iter().find(|(n, _)| n == name).unwrap();
        assert_ne!(interface.1, 0, "it keeps its own zone");
        // While the interface is absent a server can give a session its name.
        let error = refuse_taken(&booted, name).unwrap_err();
        assert!(
            format!("{error:#}").contains("session refused"),
            "{error:#}"
        );
        for free in filtered(&booted)[0].links(&booted) {
            refuse_taken(&booted, &free).unwrap();
        }
        let sessions = filtered(&booted)[0].sessions;
        links.sort();
        links.dedup_by(|a, b| a.0 == b.0);
        assert_eq!(links.len(), usize::from(sessions) + 1);
        // The next number is not a session's.
        let next = taken.replace("vpn0127", "vpn0128").replace("sub4", "sub5");
        refuse_unusable(&appliance(&next)).unwrap();
    }
}

#[test]
fn the_number_of_sessions_has_a_limit() {
    appliance(&pppoe("max-sessions = 512"));
    for sessions in [0, 513] {
        let toml = pppoe(&format!("max-sessions = {sessions}"));
        let error = Appliance::from_toml(&toml).unwrap_err();
        assert!(
            format!("{error:#}").contains("must be 1 to 512"),
            "{error:#}"
        );
    }
    // A saved one boots with as many as there is room for.
    let path = std::path::Path::new("appliance.toml");
    let booted = Appliance::saved_lenient(path, &pppoe("max-sessions = 2000")).unwrap();
    assert_eq!(links(&booted).len(), 512);
}

/// A login changes no rule `to` a local zone: the address this box has on the
/// links of sessions is one of its own before the first and after the last.
#[test]
fn the_address_of_the_servers_is_known_before_the_first_login() {
    let known = |toml: &str| {
        let compiled = compile_with(&appliance(toml), Schedules::All);
        for address in &compiled.virtual_addresses {
            assert!(compiled.local_hint.contains(address), "{address}");
        }
        let addresses = compiled.virtual_addresses.iter();
        addresses.map(ToString::to_string).collect::<Vec<_>>()
    };
    let one = |address: &str| vec![address.to_owned()];
    assert_eq!(known(&openconnect("")), one("10.99.0.1"));
    assert_eq!(known(&openconnect("zone = \"people\"")), one("10.99.0.1"));
    assert_eq!(known(&pppoe("")), one("10.90.0.1"));

    // The pool may be written with any address of its network.
    for (pool, address) in [
        ("10.99.3.77/22", "10.99.0.1"),
        ("10.99.0.66/28", "10.99.0.65"),
        // Two addresses, and the client gets the second.
        ("10.99.0.67/31", "10.99.0.66"),
    ] {
        let toml = openconnect("").replace("10.99.0.0/24", pool);
        assert_eq!(known(&toml), one(address), "{pool}");
    }

    // The agent takes none that is no address of a host.
    let odd = pppoe("").replace("\"10.90.0.1\"", "\"127.0.0.2\"");
    assert!(known(&odd).is_empty());
    let disabled = openconnect("disabled = true");
    assert!(known(&disabled).is_empty());
    assert!(known(&openconnect("").replace("zone = \"lan\"\n", "")).is_empty());
}
