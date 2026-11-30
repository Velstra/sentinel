//! A rule's `to <zone>` must never compile wider than it says for an accept
//! (audit 2026-11-27, P0-2).
//!
//! The data plane matches one address end per rule, so `to <zone>` can only be
//! compiled as a destination match on that zone's static subnets. Where that was
//! impossible the compiler warned and emitted an accept that reached every zone:
//! the DMZ reached the LAN. These tests pin the contract that replaced it:
//!
//! * an `accept` the compiler would have to WIDEN is refused;
//! * a widened deny, or a narrowed accept, errs on the closed side and stays a
//!   commit warning (a new deny toward a zone is refused by admission anyway);
//! * a saved configuration holding a refused rule still boots exactly as the
//!   previous release enforced it — no connectivity lost, nothing new admitted,
//!   the compiled policy byte-identical — and says so until it is fixed.
//!
//! Every assertion goes through the paths that ship: `Appliance::from_toml`
//! (`config check`, `commit`, the API and config-sync all validate through it),
//! `Appliance::load_lenient` (the boot apply) and `compile`.

use crate::compile::{PortRule, compile};
use crate::config::Appliance;

/// The topology the audit reproduced live: WAN on DHCP, a LAN and a DMZ, the
/// DMZ closed by default and the LAN open.
const TOPOLOGY: &str = r#"
[system]
hostname = "edge"
[firewall]
default_action = "drop"
[zone.lan]
default_action = "accept"
[zone.dmz]
default_action = "drop"
[[interface]]
name = "wan0"
zone = "wan"
address = "dhcp"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.240.10.1/24"
[[interface]]
name = "dmz0"
zone = "dmz"
address = "10.240.20.1/24"
"#;

/// Write `toml` where a saved configuration would be, under a name no other
/// test (or test process) uses.
fn saved(toml: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "sentinel-fail-closed-{}-{}.toml",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, toml).unwrap();
    path
}

fn with_rule(rule: &str) -> String {
    format!("{TOPOLOGY}\n{rule}")
}

fn refused(toml: &str) -> String {
    match Appliance::from_toml(toml) {
        Ok(_) => panic!("accepted a rule the data plane cannot enforce:\n{toml}"),
        Err(e) => format!("{e:#}"),
    }
}

fn zone_rules<'a>(cfg: &'a crate::compile::VelstraConfig, zone: &str) -> Vec<&'a PortRule> {
    cfg.policies
        .iter()
        .find(|p| p.name == zone)
        .map(|p| p.port_rules.iter().collect())
        .unwrap_or_default()
}

/// Whether a compiled accept on `port` in `zone` can let a packet to `dst` in.
/// An entry with neither `dst` nor `dst-local` matches every destination.
fn admits(cfg: &crate::compile::VelstraConfig, zone: &str, port: u16, dst: &str) -> bool {
    let dst: std::net::Ipv4Addr = dst.parse().unwrap();
    zone_rules(cfg, zone)
        .into_iter()
        .filter(|r| r.port == port && r.action == "pass" && !r.dst_local)
        .any(|r| match r.dst.as_deref() {
            None => true,
            Some(cidr) => {
                let (net, bits) = cidr.split_once('/').unwrap_or((cidr, "32"));
                let Ok(net) = net.parse::<std::net::Ipv4Addr>() else {
                    return false;
                };
                let bits: u32 = bits.parse().unwrap();
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                u32::from(dst) & mask == u32::from(net) & mask
            }
        })
}

/// P0-2 (a), the live repro: `from dmz to wan` with WAN on DHCP compiled to
/// "any destination", so the DMZ reached the LAN server on 8080.
#[test]
fn an_accept_toward_a_dhcp_zone_is_refused() {
    let toml = with_rule(
        r#"
[[rule]]
name = "dmz-web-out"
from = "dmz"
to = "wan"
proto = "tcp"
port = 8080
action = "accept"
"#,
    );
    let err = refused(&toml);
    for fact in [
        "dmz-web-out",
        "`to wan`",
        "no statically addressed",
        "EVERY zone",
    ] {
        assert!(err.contains(fact), "missing {fact:?} in: {err}");
    }
    // What to write instead is part of the message.
    assert!(err.contains("destination"), "{err}");
    assert!(err.contains("drop `to`"), "{err}");
}

/// P0-2 (b): `source` plus `to` dropped the zone and admitted the source
/// toward every zone; `config check` exited 0.
#[test]
fn an_accept_binding_both_source_and_a_zone_is_refused() {
    let toml = with_rule(
        r#"
[[rule]]
name = "dmz-to-lan"
from = "dmz"
to = "lan"
source = "10.240.20.0/24"
proto = "tcp"
port = 8080
action = "accept"
"#,
    );
    let err = refused(&toml);
    for fact in ["dmz-to-lan", "`to lan`", "`source`", "EVERY zone"] {
        assert!(err.contains(fact), "missing {fact:?} in: {err}");
    }
}

/// The same with a source group and with a destination that is this box.
#[test]
fn a_source_group_or_a_local_zone_beside_a_source_is_refused_too() {
    let grouped = with_rule(
        r#"
[firewall.group.address]
web = ["10.240.20.5", "10.240.20.6"]
[[rule]]
name = "grouped"
from = "dmz"
to = "lan"
source-group = "web"
proto = "tcp"
port = 8080
action = "accept"
"#,
    );
    assert!(refused(&grouped).contains("`source-group`"));

    let local = with_rule(
        r#"
[zone.firewall]
local = true
[[rule]]
name = "ssh-from-office"
from = "wan"
to = "firewall"
source = "198.51.100.7"
proto = "tcp"
port = 22
action = "accept"
"#,
    );
    let err = refused(&local);
    assert!(err.contains("ssh-from-office"), "{err}");
    assert!(err.contains("this appliance"), "{err}");
}

/// A broad accept (no proto) sets its zone's posture, which reaches every
/// zone; `to` on it never narrowed anything.
#[test]
fn a_broad_accept_naming_a_zone_is_refused() {
    let toml = with_rule(
        r#"
[[rule]]
name = "dmz-out"
from = "dmz"
to = "wan"
action = "accept"
"#,
    );
    let toml = toml.replace("[zone.dmz]\ndefault_action = \"drop\"\n", "");
    let err = refused(&toml);
    assert!(err.contains("dmz-out"), "{err}");
    assert!(err.contains("honour to"), "{err}");
}

/// A mac-group rule is a verdict on the device; a destination on it was ignored.
#[test]
fn a_mac_group_accept_naming_a_destination_is_refused() {
    let toml = with_rule(
        r#"
[firewall.group.mac]
printers = ["02:00:00:00:00:01"]
[[rule]]
name = "printers"
from = "dmz"
to = "lan"
source-mac-group = "printers"
action = "accept"
"#,
    );
    assert!(refused(&toml).contains("printers"));
}

/// P0-2 (c): on a static uplink `to wan` matches only the WAN's own segment,
/// not the Internet behind it. For an accept that is the closed side — it
/// admits less than meant, never more — so it stays valid, says which prefixes
/// it really matches, and compiles to exactly those. For a drop it would be the
/// open side, and admission already refuses every new or changed drop/reject
/// toward a non-local zone at commit (it does on 282f2e3 too).
#[test]
fn a_destination_zone_on_a_static_uplink_fails_closed() {
    let uplink = TOPOLOGY.replace(
        "address = \"dhcp\"",
        "address = \"203.0.113.2/29\"\n[[protocols.static]]\nprefix = \"0.0.0.0/0\"\nvia = \"203.0.113.1\"",
    );
    let accept = format!(
        "{uplink}\n{}",
        r#"
[[rule]]
name = "smtp-out"
from = "lan"
to = "wan"
proto = "tcp"
port = 25
action = "accept"
"#
    );
    let a = Appliance::from_toml(&accept).expect("a narrowed accept stays valid");
    let warns = a.warnings();
    assert!(
        warns
            .iter()
            .any(|w| w.contains("smtp-out") && w.contains("203.0.113.0/29")),
        "{warns:?}"
    );
    let cfg = compile(&a);
    assert!(admits(&cfg, "lan", 25, "203.0.113.5"));
    assert!(!admits(&cfg, "lan", 25, "8.8.8.8"));
    assert!(!admits(&cfg, "lan", 25, "10.240.20.10"));

    let deny = accept.replace(
        "port = 25\naction = \"accept\"",
        "port = 25\naction = \"drop\"",
    );
    let candidate = Appliance::from_toml(&deny).unwrap();
    let err = crate::admission::check(None, &candidate).expect_err("a new deny toward wan");
    assert!(
        format!("{err:#}").contains("destination-zone admission refused"),
        "{err:#}"
    );
}

/// Widening a deny or narrowing an accept errs on the closed side: valid,
/// with a warning that says how far the rule really reaches.
#[test]
fn a_widened_deny_stays_valid_and_warns() {
    let toml = with_rule(
        r#"
[[rule]]
name = "no-telnet"
from = "lan"
to = "wan"
proto = "tcp"
port = 23
action = "reject"
[[rule]]
name = "no-ssh-from-host"
from = "lan"
to = "dmz"
source = "10.240.10.9"
proto = "tcp"
port = 22
action = "drop"
"#,
    );
    let a = Appliance::from_toml(&toml).expect("widened denies are fail-closed");
    let warns = a.warnings();
    assert!(warns.iter().any(|w| w.contains("no-telnet")), "{warns:?}");
    assert!(
        warns.iter().any(|w| w.contains("no-ssh-from-host")),
        "{warns:?}"
    );
}

/// What stays valid: a zone with a static subnet, a local zone without a
/// source, an explicit `destination`.
#[test]
fn enforceable_destination_zones_stay_valid() {
    let toml = with_rule(
        r#"
[zone.firewall]
local = true
[[rule]]
name = "dmz-to-lan-web"
from = "dmz"
to = "lan"
proto = "tcp"
port = 8080
action = "accept"
[[rule]]
name = "ssh"
from = "lan"
to = "firewall"
proto = "tcp"
port = 22
action = "accept"
[[rule]]
name = "dmz-out-web"
from = "dmz"
destination = "0.0.0.0/0"
proto = "tcp"
port = 443
action = "accept"
"#,
    );
    let a = Appliance::from_toml(&toml).expect("enforceable");
    let cfg = compile(&a);
    assert!(admits(&cfg, "dmz", 8080, "10.240.10.100"));
    assert!(!admits(&cfg, "dmz", 8080, "8.8.8.8"));
}

/// A saved configuration with refused rules must still boot, and boot exactly
/// as the previous release enforced it: leaving a rule out would cut
/// connectivity the box had (possibly management), and changing what it
/// compiles to would make an HA upgrade cold. The boot names every such rule,
/// and putting them back as written is what makes the next commit refuse them.
#[test]
fn a_saved_config_with_refused_rules_boots_as_the_previous_release_enforced_it() {
    let toml = with_rule(
        r#"
[zone.firewall]
local = true
[firewall.group.mac]
printers = ["02:00:00:00:00:01"]
[[rule]]
name = "dmz-web-out"
from = "dmz"
to = "wan"
proto = "tcp"
port = 8080
action = "accept"
[[rule]]
name = "dmz-to-lan"
from = "dmz"
to = "lan"
source = "10.240.20.0/24"
proto = "tcp"
port = 8081
action = "accept"
[[rule]]
name = "ssh-from-office"
from = "wan"
to = "firewall"
source = "198.51.100.7"
proto = "tcp"
port = 22
action = "accept"
[[rule]]
name = "printers"
from = "dmz"
to = "lan"
source-mac-group = "printers"
action = "accept"
[[rule]]
name = "dns"
from = "dmz"
to = "lan"
proto = "udp"
port = 53
action = "accept"
[[rule]]
name = "no-telnet"
from = "dmz"
to = "wan"
proto = "tcp"
port = 23
action = "reject"
"#,
    );
    // What the previous release compiled: every one of these was valid then,
    // and its compiler already ignored the `to` it could not enforce.
    let path = saved(&toml);
    let (booted, legacy) = Appliance::load_lenient_noted(&path).expect("the box must come up");
    let names: Vec<&str> = legacy
        .iter()
        .filter_map(|n| n.written.get("name").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(
        names,
        ["dmz-web-out", "dmz-to-lan", "ssh-from-office", "printers"],
        "{legacy:?}"
    );
    assert!(
        legacy.iter().all(|n| n.booted.is_some()),
        "nothing is left out"
    );
    // The booted rules lost only what the compiler never honoured.
    let mut restored = booted.clone();
    let as_booted = compile(&booted).to_toml().unwrap();
    for rule in &mut restored.rules {
        if names.contains(&rule.name.as_str()) {
            assert!(rule.to.is_none(), "{rule:?}");
        }
    }
    crate::boot_fallback::restore_written(&mut restored, &legacy);
    assert_eq!(
        compile(&restored).to_toml().unwrap(),
        as_booted,
        "the booted policy is byte-identical to the one the written rules compile to"
    );
    // Connectivity the box had is kept — the opening included, until fixed.
    let cfg = compile(&booted);
    assert!(admits(&cfg, "dmz", 8080, "8.8.8.8"));
    assert!(admits(&cfg, "dmz", 53, "10.240.10.1"));
    let ssh: Vec<&PortRule> = zone_rules(&cfg, "wan")
        .into_iter()
        .filter(|r| r.port == 22)
        .collect();
    assert_eq!(ssh.len(), 1, "{ssh:?}");
    assert_eq!(ssh[0].src.as_deref(), Some("198.51.100.7"));
    // A legacy deny is untouched.
    assert!(
        booted
            .rules
            .iter()
            .any(|r| r.name == "no-telnet" && r.to.as_deref() == Some("wan"))
    );
    // Put back as written, the candidate is refused again: the next commit
    // forces the fix, and the strict reader refuses the file meanwhile.
    let text = restored.to_toml().unwrap();
    assert!(Appliance::from_toml(&text).is_err());
    assert!(Appliance::load(&path).is_err());
    assert_eq!(
        crate::boot_fallback::still_as_booted(&booted, &legacy).len(),
        4,
        "`save` would keep them as booted"
    );
    assert!(crate::boot_fallback::still_as_booted(&restored, &legacy).is_empty());
}
