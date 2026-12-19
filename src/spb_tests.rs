use super::*;
use crate::config::Appliance;

/// A management port, and two NNI ports, the first pinned to its NIC by `hw-id`.
const BASE: &str = "[system]\nhostname = \"bridge\"\n\
    [[interface]]\nname = \"eth0\"\nzone = \"mgmt\"\n\
    [[interface]]\nname = \"eth1\"\nhw-id = \"52:54:00:00:01:01\"\nmtu = 1522\n\
    [[interface]]\nname = \"eth2\"\nmtu = 1522\n";

/// A section the daemon accepts: two ports, an SPBM B-VID with one service,
/// an SPBV Base VID with one group address.
const SPB: &str = "[protocols.spb]\nsystem-id = \"0200.5e00.0001\"\n\
    [[protocols.spb.interface]]\nname = \"eth1\"\n\
    [[protocols.spb.interface]]\nname = \"eth2\"\nmetric = 20\n\
    [[protocols.spb.bvid]]\nvid = 4051\nmode = \"spbm\"\n\
    [[protocols.spb.bvid]]\nvid = 100\nmode = \"spbv\"\nect = 2\nspvid = 101\n\
    [[protocols.spb.service]]\nisid = 10000\nbvid = 4051\nreceive = false\n\
    [[protocols.spb.spbv-mac]]\nmac = \"01:00:5e:00:00:01\"\nvid = 100\n";

fn parsed(extra: &str) -> Appliance {
    // Parsed without validation, so each test asks `validate` itself.
    let mut a: Appliance = toml::from_str(&format!("{BASE}{extra}")).expect("parses");
    a.normalize();
    a
}

fn link<'a>(a: &'a mut Appliance, name: &str) -> &'a mut crate::config::Interface {
    a.interfaces
        .iter_mut()
        .find(|i| i.name == name)
        .expect(name)
}

fn refusal(extra: &str) -> String {
    match validate(&parsed(extra)) {
        Ok(()) => panic!("accepted:\n{extra}"),
        Err(e) => format!("{e:#}"),
    }
}

/// `SPB` with `from` replaced by `to` (which must occur).
fn with(from: &str, to: &str) -> String {
    assert!(SPB.contains(from), "{from}");
    SPB.replacen(from, to, 1)
}

#[test]
fn a_complete_section_validates_and_loads() {
    validate(&parsed(SPB)).unwrap();
    Appliance::from_toml(&format!("{BASE}{SPB}")).unwrap();
}

#[test]
fn the_system_id_is_written_or_derived_from_the_first_port() {
    let written = parsed(SPB);
    assert_eq!(system_id(&written).as_deref(), Some("0200.5e00.0001"));

    let derived = parsed(&with("system-id = \"0200.5e00.0001\"\n", ""));
    assert_eq!(system_id(&derived).as_deref(), Some("52:54:00:00:01:01"));
    validate(&derived).unwrap();

    // A configured MAC wins over the NIC's own: it is the address the port has.
    let mut cloned = derived.clone();
    link(&mut cloned, "eth1").mac = Some("02:00:00:00:aa:01".into());
    assert_eq!(system_id(&cloned).as_deref(), Some("02:00:00:00:aa:01"));

    // The port whose name sorts first names it, wherever it is listed...
    let mut swapped = derived.clone();
    swapped
        .protocols
        .spb
        .as_mut()
        .unwrap()
        .interfaces
        .swap(0, 1);
    assert_eq!(system_id(&swapped).as_deref(), Some("52:54:00:00:01:01"));
    // ...and while it is derived, every commit says how to pin it.
    let said = warnings(&swapped);
    assert!(
        said.len() == 1
            && said[0].contains("derived from eth1")
            && said[0].contains("set protocols spb system-id 52:54:00:00:01:01"),
        "{said:?}"
    );
    assert!(warnings(&parsed(SPB)).is_empty());

    // Without eth1, eth2 names it, and eth2 has neither.
    let mut without = swapped.clone();
    without
        .protocols
        .spb
        .as_mut()
        .unwrap()
        .interfaces
        .retain(|p| p.name != "eth1");
    assert_eq!(system_id(&without), None);
    let e = format!("{:#}", validate(&without).unwrap_err());
    assert!(
        e.contains("needs a System ID") && e.contains("hw-id"),
        "{e}"
    );
}

#[test]
fn a_system_id_must_be_a_unicast_non_zero_mac() {
    for (id, want) in [
        ("0200.5e00", "12 hex digits"),
        ("0000.0000.0000", "must not be zero"),
        ("0100.5e00.0001", "group MAC"),
    ] {
        let e = refusal(&with("0200.5e00.0001", id));
        assert!(e.contains(want), "{id}: {e}");
    }
}

#[test]
fn global_ranges_mirror_the_daemon() {
    let add = |line: &str| {
        with(
            "[[protocols.spb.interface]]",
            &format!("{line}\n[[protocols.spb.interface]]"),
        )
    };
    for (line, want) in [
        ("sp-source-id = 0", "not yet allocated"),
        ("sp-source-id = 1048576", "20 bits"),
        ("mt-id = 2", "reserved"),
        ("mt-id = 4095", "reserved"),
        ("mt-id = 4096", "out of range"),
        ("bridge-priority = 32769", "multiple of 4096"),
        ("max-lsps = 63", "out of range"),
        ("max-lsps = 32769", "out of range"),
        ("area = \"0\"", "hex"),
        ("area = \"zz\"", "hex"),
        ("hello-interval = 0", "at least 1"),
        ("hello-multiplier = 1", "2–100"),
        ("hello-multiplier = 101", "2–100"),
        (
            "hello-interval = 1000\nhello-multiplier = 100",
            "holding time",
        ),
    ] {
        let e = refusal(&add(line));
        assert!(e.contains(want), "{line}: {e}");
    }
    for line in [
        "sp-source-id = 1048575",
        "mt-id = 0",
        "mt-id = 5",
        "bridge-priority = 61440",
        "max-lsps = 64",
        "area = \"49.0001\"",
        "hello-interval = 1\nhello-multiplier = 2",
    ] {
        validate(&parsed(&add(line))).unwrap_or_else(|e| panic!("{line}: {e:#}"));
    }
}

#[test]
fn an_spbm_bvid_needs_a_non_zero_sp_source_id() {
    // The low 20 bits of this system-id are zero, so the default is 0.
    let e = refusal(&with("0200.5e00.0001", "0200.5e00.0000"));
    assert!(e.contains("sp-source-id"), "{e}");
    validate(&parsed(&with(
        "system-id = \"0200.5e00.0001\"\n",
        "system-id = \"0200.5e00.0000\"\nsp-source-id = 7\n",
    )))
    .unwrap();
}

#[test]
fn authentication_mirrors_the_isis_schema() {
    let add = |lines: &str| {
        with(
            "[[protocols.spb.interface]]",
            &format!("{lines}\n[[protocols.spb.interface]]"),
        )
    };
    for (lines, want) in [
        ("auth-type = \"hmac-sha1\"", "expected one of"),
        ("auth-type = \"hmac-sha256\"", "non-empty auth-key"),
        ("auth-key = \"k\"", "auth-type is not"),
        ("auth-type = \"none\"\nauth-key = \"k\"", "auth-type is not"),
    ] {
        let e = refusal(&add(lines));
        assert!(e.contains(want), "{lines}: {e}");
    }
    let long = format!("auth-type = \"text\"\nauth-key = \"{}\"", "k".repeat(255));
    assert!(refusal(&add(&long)).contains("at most 254"));
    for lines in [
        "auth-type = \"none\"",
        "auth-type = \"text\"\nauth-key = \"secret\"",
        "auth-type = \"hmac-md5\"\nauth-key = \"secret\"",
        "auth-type = \"hmac-sha256\"\nauth-key = \"secret\"\nauth-key-id = 7",
    ] {
        validate(&parsed(&add(lines))).unwrap_or_else(|e| panic!("{lines}: {e:#}"));
    }
}

#[test]
fn ports_are_declared_distinct_and_not_isis_ports() {
    assert!(
        refusal(&with("name = \"eth2\"", "name = \"eth9\"")).contains("not a declared interface")
    );
    assert!(refusal(&with("name = \"eth2\"", "name = \"eth1\"")).contains("listed twice"));
    assert!(refusal(&with("metric = 20", "metric = 16777215")).contains("out of range"));
    assert!(refusal(&with("metric = 20", "metric = 0")).contains("out of range"));
    assert!(refusal(&with("metric = 20", "port-id = 32768")).contains("port number"));
    // eth2 would default to 0x8002; pin eth2 to eth1's 0x8001.
    assert!(refusal(&with("metric = 20", "port-id = 4097")).contains("share port number"));
    let isis = format!(
        "{SPB}[protocols.isis]\ninterfaces = [\"eth2\"]\nsystem-id = \"0000.0000.0001\"\n\
         area = \"49.0001\"\n"
    );
    assert!(refusal(&isis).contains("also a protocols isis interface"));
    assert!(
        refusal(
            &with("[[protocols.spb.interface]]\nname = \"eth1\"\n", "").replace(
                "[[protocols.spb.interface]]\nname = \"eth2\"\nmetric = 20\n",
                ""
            )
        )
        .contains("no interface")
    );
}

#[test]
fn vids_are_distinct_and_typed() {
    for (from, to, want) in [
        (
            "vid = 4051\nmode = \"spbm\"",
            "vid = 4095\nmode = \"spbm\"",
            "usable VID",
        ),
        (
            "vid = 4051\nmode = \"spbm\"",
            "vid = 4051",
            "mode is required",
        ),
        ("mode = \"spbm\"", "mode = \"spbx\"", "spbm or spbv"),
        (
            "mode = \"spbm\"",
            "mode = \"spbm\"\nect = 17",
            "out of range",
        ),
        (
            "mode = \"spbm\"",
            "mode = \"spbm\"\nspvid = 7",
            "only for mode spbv",
        ),
        (
            "ect = 2\nspvid = 101",
            "ect = 2",
            "needs this bridge's spvid",
        ),
        ("spvid = 101", "spvid = 4051", "used twice"),
        ("spvid = 101", "spvid = 100", "used twice"),
        ("spvid = 101", "spvid = 0", "usable VID"),
    ] {
        let e = refusal(&with(from, to));
        assert!(e.contains(want), "{to}: {e}");
    }
}

#[test]
fn services_and_spbv_macs_point_at_the_right_kind_of_vid() {
    for (from, to, want) in [
        ("isid = 10000", "isid = 255", "reserved"),
        ("isid = 10000", "isid = 16777216", "1–16777215"),
        (
            "isid = 10000\nbvid = 4051",
            "isid = 10000",
            "bvid is required",
        ),
        (
            "isid = 10000\nbvid = 4051",
            "isid = 10000\nbvid = 100",
            "SPBV Base VID",
        ),
        (
            "isid = 10000\nbvid = 4051",
            "isid = 10000\nbvid = 7",
            "not a configured",
        ),
        (
            "mac = \"01:00:5e:00:00:01\"",
            "mac = \"ff:ff:ff:ff:ff:ff\"",
            "broadcast",
        ),
        (
            "mac = \"01:00:5e:00:00:01\"",
            "mac = \"01:00:5e\"",
            "not a MAC",
        ),
        (
            "mac = \"01:00:5e:00:00:01\"\nvid = 100",
            "mac = \"01:00:5e:00:00:01\"",
            "vid is required",
        ),
        (
            "mac = \"01:00:5e:00:00:01\"\nvid = 100",
            "mac = \"01:00:5e:00:00:01\"\nvid = 4051",
            "SPBM B-VID",
        ),
    ] {
        let e = refusal(&with(from, to));
        assert!(e.contains(want), "{to}: {e}");
    }
    let twice = format!("{SPB}[[protocols.spb.spbv-mac]]\nmac = \"0100.5e00.0001\"\nvid = 100\n");
    assert!(refusal(&twice).contains("listed twice"));
}

#[test]
fn an_ha_pair_or_sync_peers_cannot_share_one_bridge_identity() {
    let mut a = parsed(SPB);
    a.system.config_sync.peers = vec!["192.0.2.9".into()];
    assert!(format!("{:#}", validate(&a).unwrap_err()).contains("config-sync"));
}

#[test]
fn the_rendered_table_carries_enabled_and_the_resolved_system_id() {
    let a = Appliance::from_toml(&format!(
        "{BASE}{}",
        with("system-id = \"0200.5e00.0001\"\n", "")
    ))
    .unwrap();
    let out = crate::wren::compile_wren(&a).to_toml().unwrap();
    let doc: toml::Table = toml::from_str(&out).unwrap();
    let spb = doc["spb"].as_table().unwrap();
    assert_eq!(spb["enabled"].as_bool(), Some(true));
    assert_eq!(spb["system-id"].as_str(), Some("52:54:00:00:01:01"));
    let ports = spb["interface"].as_array().unwrap();
    assert_eq!(ports.len(), 2);
    assert_eq!(ports[1]["metric"].as_integer(), Some(20));
    assert_eq!(
        spb["bvid"].as_array().unwrap()[1]["spvid"].as_integer(),
        Some(101)
    );
    assert_eq!(
        spb["service"].as_array().unwrap()[0]["receive"].as_bool(),
        Some(false)
    );
    assert_eq!(
        spb["spbv-mac"].as_array().unwrap()[0]["mac"].as_str(),
        Some("01:00:5e:00:00:01")
    );
}

#[test]
fn a_missing_system_id_is_refused_by_the_renderer_too() {
    let mut a = parsed(&with("system-id = \"0200.5e00.0001\"\n", ""));
    link(&mut a, "eth1").hw_id = None;
    let e = crate::wren::compile_wren(&a).to_toml().unwrap_err();
    assert!(format!("{e:#}").contains("needs a System ID"), "{e:#}");
}

#[test]
fn a_saved_section_a_later_rule_breaks_boots_with_spb_off() {
    let mut a = parsed(&with("vid = 4051\nmode = \"spbm\"", "vid = 4051"));
    let printed = crate::fieldcheck::quarantine(&mut a);
    assert_eq!(printed.len(), 1, "{printed:#?}");
    assert!(
        printed[0].contains("shortest path bridging is off"),
        "{}",
        printed[0]
    );
    assert!(a.protocols.spb.is_none());
    a.validate().unwrap();
}

#[test]
fn an_image_whose_routing_daemon_predates_spb_refuses_it() {
    assert!(
        refuse_unsupported(None).is_ok(),
        "off the appliance nothing is known"
    );
    assert!(refuse_unsupported(Some("routing spb")).is_ok());
    let e = refuse_unsupported(Some("routing")).unwrap_err();
    assert!(
        format!("{e}").contains("does not support shortest path bridging"),
        "{e}"
    );
    assert!(refuse_unsupported(Some("routing spbx")).is_err());
}

#[test]
fn a_compiled_in_feature_list_wins_and_none_means_unknown() {
    let unset = "SENTINEL_TEST_FEATURES_NEVER_SET";
    assert!(std::env::var(unset).is_err());
    assert_eq!(features(Some("routing"), unset).as_deref(), Some("routing"));
    assert_eq!(features(None, unset), None);
    // The wrapper's variable is read when nothing was compiled in: PATH is
    // set in every test environment.
    assert_eq!(features(None, "PATH"), std::env::var("PATH").ok());
    assert_eq!(
        features(Some("routing"), "PATH").as_deref(),
        Some("routing")
    );
}
