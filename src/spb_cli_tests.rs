use super::*;
use crate::config::Spb;

/// The lines an operator types, through a real session, to the exact table the
/// daemon reads. The text is pinned whole: it is the contract with the daemon's
/// `[spb]` parser, which a test in this crate cannot link.
#[test]
fn typed_lines_render_the_daemon_table() {
    let dir = std::env::temp_dir().join(format!("sentinel-spb-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = crate::session::Session::load(&dir.join("appliance.toml")).unwrap();
    for line in [
        "set system hostname bridge",
        "set interface eth0 zone lan",
        "set interface eth1 hw-id 52:54:00:00:01:01",
        "set interface eth1 mtu 1522",
        "set interface eth2 mtu 1522",
        "set protocols spb interface eth1",
        "set protocols spb interface eth2 metric 20",
        "set protocols spb bridge-priority 0x1000",
        "set protocols spb hello-interval 1",
        "set protocols spb bvid 4051 mode spbm",
        "set protocols spb bvid 4052 mode spbm",
        "set protocols spb bvid 4052 ect 2",
        "set protocols spb bvid 100 mode spbv",
        "set protocols spb bvid 100 spvid 101",
        "set protocols spb service 10000 bvid 4051",
        "set protocols spb service 20000 bvid 4052",
        "set protocols spb service 20000 receive false",
        "set protocols spb spbv-mac 01:00:5e:00:00:01 vid 100",
        "set protocols spb spbv-mac 01:00:5e:00:00:01 receive false",
    ] {
        let toks: Vec<&str> = line.split_whitespace().skip(1).collect();
        s.set(&toks).unwrap_or_else(|e| panic!("{line}: {e:#}"));
    }
    let appliance = s.commit().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let out = crate::wren::compile_wren(&appliance).to_toml().unwrap();
    let spb = &out[out.find("[spb]").expect("an [spb] table")..];
    assert_eq!(
        spb,
        r#"[spb]
enabled = true
system-id = "52:54:00:00:01:01"
bridge-priority = 4096
hello-interval = 1

[[spb.interface]]
name = "eth1"

[[spb.interface]]
name = "eth2"
metric = 20

[[spb.bvid]]
vid = 4051
mode = "spbm"

[[spb.bvid]]
vid = 4052
mode = "spbm"
ect = 2

[[spb.bvid]]
vid = 100
mode = "spbv"
spvid = 101

[[spb.service]]
isid = 10000
bvid = 4051

[[spb.service]]
isid = 20000
bvid = 4052
receive = false

[[spb.spbv-mac]]
vid = 100
mac = "01:00:5e:00:00:01"
receive = false
"#
    );
}

#[test]
fn delete_removes_objects_fields_and_the_section() {
    let mut spb = Spb::default();
    for path in [
        "interface eth1 metric 5",
        "bvid 4051 mode spbm",
        "bvid 4051 ect 3",
        "service 10000 bvid 4051",
        "spbv-mac 0100.5e00.0001 vid 100",
        "system-id 0200.5e00.0001",
    ] {
        let toks: Vec<&str> = path.split_whitespace().collect();
        set(&mut spb, &toks).unwrap();
    }
    // The same MAC in another spelling names the same entry.
    set(
        &mut spb,
        &["spbv-mac", "01:00:5e:00:00:01", "transmit", "false"],
    )
    .unwrap();
    assert_eq!(spb.spbv_macs.len(), 1);
    delete(&mut spb, &["bvid", "4051", "ect"]).unwrap();
    assert_eq!(spb.bvids[0].ect, None);
    delete(&mut spb, &["spbv-mac", "01-00-5e-00-00-01"]).unwrap();
    assert!(spb.spbv_macs.is_empty());
    let e = delete(&mut spb, &["service", "7"]).unwrap_err();
    assert!(format!("{e}").contains("no protocols spb service 7"), "{e}");
    let e = set(&mut spb, &["bvid", "4051", "colour", "red"]).unwrap_err();
    assert!(format!("{e}").contains("has no field"), "{e}");
    delete(&mut spb, &[]).unwrap();
    assert!(spb.is_empty());
}

#[test]
fn set_refuses_what_one_value_can_be_refused_for() {
    let mut spb = Spb::default();
    for (path, want) in [
        ("bvid 4051 mode spbx", "spbm or spbv"),
        ("bvid x mode spbm", "not a number"),
        ("bvid 70000 mode spbm", "out of range"),
        ("auth-type md5", "expected one of"),
        ("system-id 02:00", "not a MAC"),
        ("service 1 transmit maybe", "invalid boolean"),
    ] {
        let toks: Vec<&str> = path.split_whitespace().collect();
        let e = set(&mut spb, &toks).unwrap_err();
        assert!(format!("{e:#}").contains(want), "{path}: {e:#}");
    }
}

/// A bridge whose ports carry no setting of their own still comes back from
/// `show configuration commands`: the replayed lines declare the ports before
/// the section names them, and commit.
#[test]
fn a_bridge_with_bare_ports_survives_its_own_commands() {
    let dir = std::env::temp_dir().join(format!("sentinel-spb-flat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = crate::session::Session::load(&dir.join("a.toml")).unwrap();
    for line in [
        "set system hostname bridge",
        "set interface eth0 zone lan",
        "set interface eth2 mtu 1522",
        "set interface eth3",
        "set protocols spb system-id 0200.5e00.0001",
        "set protocols spb interface eth2",
        "set protocols spb bvid 4051 mode spbm",
        "set protocols spb service 10000 bvid 4051",
        "set protocols spb service 10000 attachment eth3",
        "set protocols spb unicast-entries 65536",
        "set protocols spb multicast-entries 32768",
        "set protocols spb learned-macs 4096",
    ] {
        let toks: Vec<&str> = line.split_whitespace().skip(1).collect();
        s.set(&toks).unwrap_or_else(|e| panic!("{line}: {e:#}"));
    }
    let appliance = s.commit().unwrap();
    let spb = appliance.protocols.spb.as_ref().unwrap();
    assert_eq!(
        (spb.unicast_entries, spb.multicast_entries, spb.learned_macs),
        (Some(65536), Some(32768), Some(4096))
    );
    let commands = crate::session::flatten_config(&crate::session::render_appliance(&appliance));
    let mut fresh = crate::session::Session::load(&dir.join("b.toml")).unwrap();
    for cmd in &commands {
        let toks: Vec<&str> = cmd.split_whitespace().skip(1).collect();
        fresh.set(&toks).unwrap_or_else(|e| panic!("{cmd}: {e:#}"));
    }
    let replayed = fresh.commit();
    let _ = std::fs::remove_dir_all(&dir);
    let replayed = replayed.unwrap_or_else(|e| panic!("{e:#}\n{}", commands.join("\n")));
    assert_eq!(
        toml::to_string(&replayed.protocols.spb).unwrap(),
        toml::to_string(&appliance.protocols.spb).unwrap()
    );
}

/// The region options go in as typed, come out of `show configuration
/// commands` and go in again: a name with spaces included, since every bridge
/// of a region must have the same one.
#[test]
fn region_options_survive_their_own_commands() {
    let mut spb = Spb::default();
    for path in [
        "sp-source-id auto",
        "mcid-name IEEE802.1 SPB Default",
        "mcid-revision 3",
        "mcid-check ignore",
        "spvid-pool 101-105, 3600-3999",
        "digest-convention off",
        "bvid 100 spvid auto",
    ] {
        let toks: Vec<&str> = path.split_whitespace().collect();
        set(&mut spb, &toks).unwrap();
    }
    assert_eq!(spb.mcid_name.as_deref(), Some("IEEE802.1 SPB Default"));
    assert_eq!(spb.spvid_pool.as_deref(), Some("101-105,3600-3999"));
    let shown = format!("protocols {{\n{}}}\n", show(&spb));
    let mut replayed = Spb::default();
    for command in crate::session::flatten_config(&shown) {
        let words = crate::repl::split_line(&command).unwrap();
        let toks: Vec<&str> = words.iter().skip(3).map(String::as_str).collect();
        set(&mut replayed, &toks).unwrap_or_else(|e| panic!("{command}: {e:#}"));
    }
    assert_eq!(
        toml::to_string(&replayed).unwrap(),
        toml::to_string(&spb).unwrap()
    );
    // An empty name or pool is a value too, and stays one.
    set(&mut replayed, &["mcid-name", ""]).unwrap();
    set(&mut replayed, &["spvid-pool", ""]).unwrap();
    let shown = format!("protocols {{\n{}}}\n", show(&replayed));
    let commands = crate::session::flatten_config(&shown);
    for field in ["mcid-name", "spvid-pool"] {
        let want = format!("set protocols spb {field} \"\"");
        assert!(commands.contains(&want), "{want} not in {commands:?}");
    }
    // One quoted word is the same name.
    set(&mut replayed, &["mcid-name", "IEEE802.1 SPB Default"]).unwrap();
    assert_eq!(replayed.mcid_name, spb.mcid_name);
    for field in [
        "sp-source-id",
        "mcid-name",
        "mcid-revision",
        "mcid-check",
        "spvid-pool",
        "digest-convention",
    ] {
        delete(&mut spb, &[field]).unwrap();
    }
    delete(&mut spb, &["bvid", "100", "spvid"]).unwrap();
    assert_eq!(toml::to_string(&spb).unwrap().trim(), "[[bvid]]\nvid = 100");
}

#[test]
fn set_refuses_a_region_value_the_daemon_does_not_know() {
    let mut spb = Spb::default();
    for (path, want) in [
        ("mcid-name", "name a value"),
        ("mcid-name an-mcid-name-of-more-than-32-bytes", "at most 32"),
        ("mcid-revision 65536", "out of range"),
        ("mcid-check loose", "strict or ignore"),
        ("digest-convention both", "expected one of"),
        ("spvid-pool 101-x", "not a VID"),
        // Two VIDs without a comma are not one VID of four digits.
        ("spvid-pool 36 37", "not a VID"),
        ("bvid 100 spvid any", "a number or auto"),
        ("sp-source-id any", "a number or auto"),
    ] {
        let toks: Vec<&str> = path.split_whitespace().collect();
        let e = set(&mut spb, &toks).unwrap_err();
        assert!(format!("{e:#}").contains(want), "{path}: {e:#}");
    }
}

/// Every name `set` takes comes back from its own command, whatever
/// punctuation is in it.
#[test]
fn an_accepted_mcid_name_replays_whatever_is_in_it() {
    for c in (' '..='~').chain(['ö', '—', '\u{a0}']) {
        for name in [
            format!("a{c}b"),
            format!("{c}ab"),
            format!("ab{c}"),
            format!("a {c} b"),
        ] {
            if crate::spb_region::check_mcid_name(&name).is_err() {
                continue;
            }
            let spb = Spb {
                mcid_name: Some(name.clone()),
                ..Spb::default()
            };
            let shown = format!("protocols {{\n{}}}\n", show(&spb));
            let commands = crate::session::flatten_config(&shown);
            assert_eq!(commands.len(), 1, "{name:?}: {commands:?}");
            let words =
                crate::repl::split_line(&commands[0]).unwrap_or_else(|e| panic!("{name:?}: {e:?}"));
            let toks: Vec<&str> = words.iter().skip(3).map(String::as_str).collect();
            let mut replayed = Spb::default();
            set(&mut replayed, &toks).unwrap_or_else(|e| panic!("{name:?}: {e:#}"));
            assert_eq!(replayed.mcid_name.as_deref(), Some(name.as_str()));
        }
    }
}
