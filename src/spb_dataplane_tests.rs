use super::*;

/// Two NNI ports, two customer ports and a zoned management port.
const BASE: &str = "[system]\nhostname = \"bridge\"\n\
    [[interface]]\nname = \"eth0\"\nzone = \"mgmt\"\naddress = \"192.0.2.1/24\"\n\
    [[interface]]\nname = \"eth1\"\nhw-id = \"52:54:00:00:01:01\"\nmtu = 1522\n\
    [[interface]]\nname = \"eth2\"\nmtu = 1522\n\
    [[interface]]\nname = \"eth3\"\n\
    [[interface]]\nname = \"eth4\"\n";

const SPB: &str = "[protocols.spb]\n\
    [[protocols.spb.interface]]\nname = \"eth1\"\n\
    [[protocols.spb.interface]]\nname = \"eth2\"\n\
    [[protocols.spb.bvid]]\nvid = 4051\nmode = \"spbm\"\n\
    [[protocols.spb.bvid]]\nvid = 100\nmode = \"spbv\"\nspvid = 101\n\
    [[protocols.spb.bvid.attachment]]\ninterface = \"eth4\"\n\
    [[protocols.spb.service]]\nisid = 10000\nbvid = 4051\n\
    [[protocols.spb.service.attachment]]\ninterface = \"eth3\"\n\
    [[protocols.spb.service]]\nisid = 20000\nbvid = 4051\n\
    [[protocols.spb.service.attachment]]\ninterface = \"eth3\"\nvid = 300\n";

fn parsed(spb: &str) -> Appliance {
    let mut a: Appliance = toml::from_str(&format!("{BASE}{spb}")).expect("parses");
    a.normalize();
    a
}

fn refusal(spb: &str) -> String {
    match crate::spb::validate(&parsed(spb)) {
        Ok(()) => panic!("accepted:\n{spb}"),
        Err(e) => format!("{e:#}"),
    }
}

fn with(from: &str, to: &str) -> String {
    assert!(SPB.contains(from), "{from}");
    SPB.replacen(from, to, 1)
}

#[test]
fn attachments_render_the_agents_spb_table() {
    let a = parsed(SPB);
    crate::spb::validate(&a).unwrap();
    let rendered = crate::compile::compile(&a).to_toml().unwrap();
    let table = &rendered[rendered.find("[spb]").expect("an [spb] table")..];
    assert_eq!(
        table,
        r#"[spb]
nni = [
    "eth1",
    "eth2",
]
wren_socket = "/run/wren/wren.sock"

[[spb.service]]
isid = 10000
bvid = 4051
interface = "eth3"
vid = 0

[[spb.service]]
isid = 20000
bvid = 4051
interface = "eth3"
vid = 300

[[spb.spbv]]
base_vid = 100
interface = "eth4"
vid = 0
"#
    );
    // The firewall's own ports are untouched: only the zoned one is a firewall port.
    let fw = crate::compile::compile(&a);
    let names: Vec<&str> = fw.interfaces.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["eth0"]);
}

#[test]
fn a_transit_bridge_without_customers_still_hands_the_agent_its_ports() {
    let transit = "[protocols.spb]\n\
        [[protocols.spb.interface]]\nname = \"eth1\"\n\
        [[protocols.spb.interface]]\nname = \"eth2\"\n\
        [[protocols.spb.bvid]]\nvid = 4051\nmode = \"spbm\"\n";
    let a = parsed(transit);
    crate::spb::validate(&a).unwrap();
    let rendered = crate::compile::compile(&a).to_toml().unwrap();
    assert!(
        rendered.contains("[spb]\nnni = [\n    \"eth1\",\n    \"eth2\",\n]\n"),
        "{rendered}"
    );
    assert!(!rendered.contains("[[spb.service]]"), "{rendered}");
    // And no `protocols spb`, no table.
    let none = crate::compile::compile(&parsed("")).to_toml().unwrap();
    assert!(!none.contains("[spb]"), "{none}");
}

#[test]
fn attachments_are_refused_where_the_agent_would_refuse_them() {
    for (spb, want) in [
        (
            with("interface = \"eth4\"", "interface = \"eth9\""),
            "bvid 100 attachment eth9: not a declared interface",
        ),
        (
            with("interface = \"eth4\"", "interface = \"eth2\""),
            "is a network-to-network port",
        ),
        (with("vid = 300", "vid = 4095"), "not a usable VID"),
        (with("vid = 300", "vid = 0"), "already joins service 10000"),
        (
            with("interface = \"eth4\"", "interface = \"eth3\"\nvid = 300"),
            "eth3 on VLAN 300 already joins service 20000",
        ),
        (
            with(
                "vid = 4051\nmode = \"spbm\"\n",
                "vid = 4051\nmode = \"spbm\"\n\
                 [[protocols.spb.bvid.attachment]]\ninterface = \"eth4\"\nvid = 7\n",
            ),
            "only an spbv Base VID has edge ports",
        ),
    ] {
        let e = refusal(&spb);
        assert!(e.contains(want), "want {want:?}, got: {e}");
    }
}

#[test]
fn no_more_attachments_per_service_than_the_data_plane_holds() {
    let mut a = parsed(SPB);
    for n in 0..MAX_LOCAL as u16 {
        let mut port = a.interfaces[4].clone();
        port.name = format!("c{n}");
        a.interfaces.push(port);
        let s = &mut a.protocols.spb.as_mut().unwrap().services[0];
        s.attachments.push(SpbAttachment {
            interface: format!("c{n}"),
            vid: None,
        });
    }
    let e = format!("{:#}", crate::spb::validate(&a).unwrap_err());
    assert!(e.contains("at most 8 attachments"), "{e}");
}

#[test]
fn an_spb_port_has_no_zone() {
    let e = refusal(&SPB.replacen(
        "[[protocols.spb.interface]]\nname = \"eth1\"\n",
        "system-id = \"0200.5e00.0001\"\n[[protocols.spb.interface]]\nname = \"eth0\"\n",
        1,
    ));
    assert!(e.contains("eth0 is in zone mgmt"), "{e}");
    let e = refusal(&with("interface = \"eth4\"", "interface = \"eth0\""));
    assert!(e.contains("eth0 is in zone mgmt"), "{e}");
}

#[test]
fn the_feature_list_decides_whether_the_data_plane_forwards_spb() {
    assert!(supported(None));
    assert!(supported(Some("spb")));
    assert!(supported(Some("evpn spb")));
    assert!(!supported(Some("")));
    assert!(!supported(Some("spbx")));
}

#[test]
fn a_backbone_port_has_room_for_the_backbone_header() {
    // SPBM: 22 bytes around a 1500-byte customer frame.
    let mut a = parsed(SPB);
    a.interfaces[1].mtu = Some(1521);
    let e = format!("{:#}", crate::spb::validate(&a).unwrap_err());
    assert!(
        e.contains("eth1: MTU 1521") && e.contains("22-byte") && e.contains("mtu 1522"),
        "{e}"
    );
    // A jumbo customer port raises what the backbone needs.
    let mut a = parsed(SPB);
    a.interfaces[3].mtu = Some(9000);
    let e = format!("{:#}", crate::spb::validate(&a).unwrap_err());
    assert!(
        e.contains("9000-byte customer frames") && e.contains("mtu 9022"),
        "{e}"
    );
    // SPBV alone adds only its 4-byte SPVID tag.
    let spbv = "[protocols.spb]\n\
        [[protocols.spb.interface]]\nname = \"eth1\"\n\
        [[protocols.spb.bvid]]\nvid = 100\nmode = \"spbv\"\nspvid = 101\n";
    let mut a = parsed(spbv);
    a.interfaces[1].mtu = Some(1504);
    crate::spb::validate(&a).unwrap();
    a.interfaces[1].mtu = Some(1503);
    let e = format!("{:#}", crate::spb::validate(&a).unwrap_err());
    assert!(e.contains("4-byte") && e.contains("mtu 1504"), "{e}");
}

#[test]
fn every_forwarding_port_is_listed_for_promiscuous_receive() {
    let ports = forwarding_ports(&parsed(SPB));
    let names: Vec<&str> = ports.iter().map(String::as_str).collect();
    assert_eq!(names, ["eth1", "eth2", "eth3", "eth4"]);
    assert!(forwarding_ports(&parsed("")).is_empty());
}

#[test]
fn table_sizes_reach_the_agent_only_when_set_and_in_range() {
    let sized = SPB.replacen(
        "[protocols.spb]\n",
        "[protocols.spb]\nunicast-entries = 65536\nmulticast-entries = 4194304\n\
         learned-macs = 1\n",
        1,
    );
    let a = parsed(&sized);
    crate::spb::validate(&a).unwrap();
    let rendered = crate::compile::compile(&a).to_toml().unwrap();
    assert!(
        rendered
            .contains("unicast_entries = 65536\nmulticast_entries = 4194304\nlearned_macs = 1\n"),
        "{rendered}"
    );
    let plain = crate::compile::compile(&parsed(SPB)).to_toml().unwrap();
    for key in ["unicast_entries", "multicast_entries", "learned_macs"] {
        assert!(!plain.contains(key), "{plain}");
    }
    for (line, want) in [
        (
            "unicast-entries = 0",
            "unicast-entries 0 is out of range (1–4194304)",
        ),
        (
            "multicast-entries = 4194305",
            "multicast-entries 4194305 is out of range (1–4194304)",
        ),
        (
            "learned-macs = 1048577",
            "learned-macs 1048577 is out of range (1–1048576)",
        ),
    ] {
        let e = refusal(&SPB.replacen(
            "[protocols.spb]\n",
            &format!("[protocols.spb]\n{line}\n"),
            1,
        ));
        assert!(e.contains(want), "want {want:?}, got: {e}");
    }
}

/// `count` declared customer ports `c0`… and services of eight attachments
/// spread over them, each (port, VLAN) once.
fn many(ports: usize, attachments: usize) -> String {
    let mut text = String::from(BASE);
    for p in 0..ports {
        text.push_str(&format!("[[interface]]\nname = \"c{p}\"\n"));
    }
    text.push_str(
        "[protocols.spb]\n[[protocols.spb.interface]]\nname = \"eth1\"\n\
         [[protocols.spb.interface]]\nname = \"eth2\"\n\
         [[protocols.spb.bvid]]\nvid = 4051\nmode = \"spbm\"\n",
    );
    for n in 0..attachments {
        if n % MAX_LOCAL == 0 {
            let isid = 1000 + n / MAX_LOCAL;
            text.push_str(&format!(
                "[[protocols.spb.service]]\nisid = {isid}\nbvid = 4051\n"
            ));
        }
        let vid = 1 + n / ports;
        text.push_str(&format!(
            "[[protocols.spb.service.attachment]]\ninterface = \"c{}\"\nvid = {vid}\n",
            n % ports
        ));
    }
    text
}

fn refusal_of(text: &str) -> String {
    let mut a: Appliance = toml::from_str(text).expect("parses");
    a.normalize();
    match crate::spb::validate(&a) {
        Ok(()) => panic!("accepted"),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn no_more_ports_or_attachments_than_the_data_plane_maps_hold() {
    let e = refusal_of(&many(MAX_PORTS - 1, MAX_PORTS - 1));
    assert!(
        e.contains("513 ports, backbone and customer; a bridge holds at most 512"),
        "{e}"
    );
    let e = refusal_of(&many(16, MAX_ATTACHMENTS + 1));
    assert!(
        e.contains("4097 attachments; a bridge holds at most 4096"),
        "{e}"
    );
    // Exactly at both limits is fine.
    let mut a: Appliance = toml::from_str(&many(MAX_PORTS - 2, MAX_ATTACHMENTS)).unwrap();
    a.normalize();
    crate::spb::validate(&a).unwrap();
}
