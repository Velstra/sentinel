//! VLANs in another zone on a bond that has no native XDP: because of its mode, or
//! because of the card of a member.
//!
//! On such a bond the data plane sees the frames after the kernel has taken the
//! VLAN tags off. The program on the bond judges them first, by the bond's zone,
//! and where it forwards a frame itself (an EVPN port, a port forward or a load
//! balancer) the VLAN's zone is never asked. So a VLAN there may not have a
//! different zone. The kernel's rule for the mode is in `bond_xdp_check`.

use std::{cell::LazyCell, collections::BTreeSet, path::Path};

use serde_json::Value;

use crate::{
    config::{Appliance, Interface},
    native_xdp::{self, INTERFACES},
};

/// Whether the kernel runs no XDP program in the drivers below this bond.
fn has_no_native_xdp(bond: &Interface) -> bool {
    match bond.bond_mode.as_deref().unwrap_or("active-backup") {
        "balance-tlb" | "balance-alb" | "broadcast" => true,
        "802.3ad" | "balance-xor" => bond.bond.hash_policy.as_deref() == Some("vlan+srcmac"),
        _ => false,
    }
}

/// Each VLAN on a bond with a zone, as (bond, its zone, VLAN).
fn vlans(appliance: &Appliance) -> impl Iterator<Item = (&Interface, &str, &Interface)> {
    let enabled = || appliance.interfaces.iter().filter(|i| !i.disabled);
    enabled()
        .filter(|bond| bond.is_bond())
        .filter_map(|bond| Some((bond, bond.zone.as_deref()?)))
        .flat_map(move |(bond, zone)| {
            enabled()
                .filter(|i| i.is_vlan() && i.parent.as_deref() == Some(&bond.name))
                .map(move |vlan| (bond, zone, vlan))
        })
}

fn kind(bond: &Interface) -> String {
    let mode = bond.bond_mode.as_deref().unwrap_or("active-backup");
    match bond.bond.hash_policy.as_deref() {
        Some(policy @ "vlan+srcmac") => format!("{mode} with hash-policy {policy}"),
        _ => mode.to_owned(),
    }
}

/// Why a zone of its own does not hold on a VLAN of a bond, and what helps.
struct Reason {
    why: String,
    remedy: String,
}

fn by_mode(bond: &Interface) -> Option<Reason> {
    has_no_native_xdp(bond).then(|| Reason {
        why: format!("On a bond of mode {}", kind(bond)),
        remedy: "Use another bond mode, or give both the same zone".into(),
    })
}

/// A member that is not there yet is judged when it appears.
fn by_card(interfaces: &Path, bond: &Interface) -> Option<Reason> {
    let mut members = bond.members.iter();
    let card = members.find_map(|member| native_xdp::unfit(interfaces, member))?;
    Some(Reason {
        why: format!(
            "The firewall does not run in the driver of {} ({card}), and then",
            bond.name
        ),
        remedy: "Give both the same zone".into(),
    })
}

/// The agent runs in generic mode on the bond. It keeps to that after the card
/// that was the reason has left, until the box restarts.
fn by_agent(bond: &Interface) -> Reason {
    let name = &bond.name;
    Reason {
        why: format!("The firewall does not run in the driver of {name}, and then"),
        remedy: format!(
            "Give both the same zone. If you took a card out of {name} for this, do it with both \
             in the same zone, save and reboot, and separate the zones then"
        ),
    }
}

fn refused(appliance: &Appliance, reason: impl Fn(&Interface) -> Option<Reason>) -> Vec<String> {
    vlans(appliance)
        .filter_map(|(bond, zone, vlan)| {
            let own = vlan.zone.as_deref().filter(|own| *own != zone)?;
            let Reason { why, remedy } = reason(bond)?;
            Some(format!(
                "interface {}: its zone {own} cannot be enforced on {} (zone {zone}). {why} the \
                 zone of the bond judges the traffic of a VLAN first. {remedy}",
                vlan.name, bond.name
            ))
        })
        .collect()
}

/// What a new configuration is refused for on any box. A saved one boots as it
/// is.
pub(crate) fn refusals(appliance: &Appliance) -> Vec<String> {
    refused(appliance, by_mode)
}

/// What it is refused for on this box. `running` is what the agent runs with, if
/// it can be asked.
pub(crate) fn refusals_here(appliance: &Appliance, running: Option<&Appliance>) -> Vec<String> {
    let ask = || crate::velstra::query("hooks").unwrap_or_default();
    refusals_with(Path::new(INTERFACES), appliance, running, ask)
}

/// `ask` is called only if the answer matters.
fn refusals_with(
    interfaces: &Path,
    appliance: &Appliance,
    running: Option<&Appliance>,
    ask: impl Fn() -> String,
) -> Vec<String> {
    let hooks = LazyCell::new(|| serde_json::from_str(&ask()).unwrap_or(Value::Null));
    let runs_generic = |bond: &Interface| {
        running.is_some_and(|running| is_same_bond(running, bond))
            && hooks[&bond.name]["xdp"] == "generic"
    };
    refused(appliance, |bond| {
        by_mode(bond)
            .or_else(|| by_card(interfaces, bond))
            .or_else(|| runs_generic(bond).then(|| by_agent(bond)))
    })
}

/// Whether `bond` is in `running` with the same members and mode, so that what the
/// agent says about it holds.
fn is_same_bond(running: &Appliance, bond: &Interface) -> bool {
    let mut others = running.interfaces.iter();
    let Some(old) = others.find(|i| i.name == bond.name && !i.disabled) else {
        return false;
    };
    let members = |bond: &Interface| bond.members.iter().cloned().collect::<BTreeSet<_>>();
    kind(old) == kind(bond) && members(old) == members(bond)
}

/// What an apply is refused for that left the agent in generic mode on the links
/// in `generic`.
pub(crate) fn refusals_after_apply(appliance: &Appliance, generic: &[String]) -> Vec<String> {
    refusals_after(Path::new(INTERFACES), appliance, generic)
}

fn refusals_after(interfaces: &Path, appliance: &Appliance, generic: &[String]) -> Vec<String> {
    refused(appliance, |bond| {
        let reason = by_mode(bond).or_else(|| by_card(interfaces, bond));
        generic
            .contains(&bond.name)
            .then(|| reason.unwrap_or_else(|| by_agent(bond)))
    })
}

/// A VLAN without a zone there gets the zone of the bond.
pub(crate) fn warnings(appliance: &Appliance) -> Vec<String> {
    vlans(appliance)
        .filter(|(bond, _, vlan)| has_no_native_xdp(bond) && vlan.zone.is_none())
        .map(|(bond, zone, vlan)| {
            format!(
                "interface {}: it has no zone, but on a bond of mode {} the zone of {} ({zone}) \
                 judges its traffic",
                vlan.name,
                kind(bond),
                bond.name
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn appliance(mode: &str, bond_zone: &str, vlan_zone: &str) -> Appliance {
        Appliance::from_toml(&format!(
            r#"
[system]
hostname = "fw"
[zone.trunk]
[zone.guests]
[[interface]]
name = "eth2"
[[interface]]
name = "bond0"
type = "bond"
member = ["eth2"]
bond-mode = "{mode}"
{bond_zone}
[[interface]]
name = "bond0.20"
{vlan_zone}
"#
        ))
        .unwrap()
    }

    const TRUNK: &str = "zone = \"trunk\"";
    const GUESTS: &str = "zone = \"guests\"";

    #[test]
    fn a_vlan_in_another_zone_is_refused_where_xdp_is_not_native() {
        for mode in ["balance-tlb", "balance-alb", "broadcast"] {
            let candidate = appliance(mode, TRUNK, GUESTS);
            let refused = refusals(&candidate);
            assert_eq!(refused.len(), 1, "{mode}");
            for word in ["bond0.20", "guests", "bond0 ", "trunk", mode, "same zone"] {
                assert!(refused[0].contains(word), "{word}: {}", refused[0]);
            }
            assert!(crate::admission::check(None, &candidate).is_err());
            // Unchanged is no excuse either; only a boot takes it as it is.
            assert!(crate::admission::check(Some(&candidate), &candidate).is_err());
        }
        for mode in ["balance-rr", "active-backup", "802.3ad", "balance-xor"] {
            assert!(
                refusals(&appliance(mode, TRUNK, GUESTS)).is_empty(),
                "{mode}"
            );
        }
    }

    #[test]
    fn the_hash_policy_decides_for_the_two_modes_that_have_one() {
        let mut candidate = appliance("802.3ad", TRUNK, GUESTS);
        candidate.interfaces[1].bond.hash_policy = Some("vlan+srcmac".into());
        assert_eq!(refusals(&candidate).len(), 1);
        candidate.interfaces[1].bond.hash_policy = Some("layer3+4".into());
        assert!(refusals(&candidate).is_empty());
    }

    #[test]
    fn the_same_zone_is_fine_and_no_zone_is_a_warning() {
        assert!(refusals(&appliance("broadcast", TRUNK, TRUNK)).is_empty());
        assert!(refusals(&appliance("broadcast", "", GUESTS)).is_empty());
        let without = appliance("broadcast", TRUNK, "");
        assert!(refusals(&without).is_empty());
        assert_eq!(warnings(&without).len(), 1);
        assert!(warnings(&appliance("broadcast", TRUNK, GUESTS)).is_empty());
    }

    use crate::native_xdp::tests::{Interfaces, MERGEABLE, NOT_MERGEABLE};

    fn silent() -> String {
        panic!("asked the agent")
    }

    fn says(bond: &str) -> impl Fn() -> String {
        let answer = format!("{{\"bond0\":{{\"xdp\":\"{bond}\"}}}}\n");
        move || answer.clone()
    }

    #[test]
    fn a_member_whose_card_keeps_the_firewall_out_of_the_driver_counts() {
        let candidate = appliance("802.3ad", TRUNK, GUESTS);
        for (test, driver, features) in [
            ("virtio", "virtio_net", Some(NOT_MERGEABLE)),
            ("hyper-v", "hv_netvsc", None),
            ("vmware", "vmxnet3", None),
        ] {
            let all = Interfaces::new(&format!("bond-{test}"));
            // A member that is not there is judged when it appears.
            assert!(refusals_with(&all.0, &candidate, None, silent).is_empty());
            all.card("eth2", driver, features);
            let refused = refusals_with(&all.0, &candidate, None, silent);
            assert_eq!(refused.len(), 1, "{test}");
            for word in ["bond0.20", "guests", "bond0 ", "trunk", "eth2", "same zone"] {
                assert!(refused[0].contains(word), "{word}: {}", refused[0]);
            }
            let same = appliance("802.3ad", TRUNK, TRUNK);
            assert!(refusals_with(&all.0, &same, None, silent).is_empty());
        }
        let all = Interfaces::new("bond-good");
        all.card("eth2", "virtio_net", Some(MERGEABLE));
        assert!(refusals_with(&all.0, &candidate, None, silent).is_empty());
    }

    #[test]
    fn a_bond_mode_that_rules_it_out_is_named_once() {
        let all = Interfaces::new("bond-mode");
        all.card("eth2", "vmxnet3", None);
        let candidate = appliance("broadcast", TRUNK, GUESTS);
        let refused = refusals_with(&all.0, &candidate, Some(&candidate), silent);
        assert_eq!(refused, refusals(&candidate));
    }

    #[test]
    fn the_agent_is_believed_about_a_bond_that_stays_as_it_is() {
        let all = Interfaces::new("bond-agent");
        all.card("eth2", "e1000e", None);
        let running = appliance("802.3ad", TRUNK, TRUNK);
        let candidate = appliance("802.3ad", TRUNK, GUESTS);
        let refused = |running: &Appliance, agent: &str| {
            let agent = says(agent);
            refusals_with(&all.0, &candidate, Some(running), agent).len()
        };
        assert_eq!(refused(&running, "generic"), 1);
        assert_eq!(refused(&running, "native"), 0);
        assert_eq!(refused(&running, "none"), 0);
        // Another mode or another member can change the answer.
        assert_eq!(
            refused(&appliance("balance-xor", TRUNK, TRUNK), "generic"),
            0
        );
        let mut other = running.clone();
        other.interfaces[1].members = vec!["eth3".into()];
        assert_eq!(refused(&other, "generic"), 0);
        // No agent, or one that does not know the question.
        for answer in ["", "error: unknown query\n", "[]"] {
            let said = refusals_with(&all.0, &candidate, Some(&running), || answer.into());
            assert!(said.is_empty(), "{answer:?}");
        }
        // Nobody is asked where the answer does not matter.
        assert!(refusals_with(&all.0, &running, Some(&running), silent).is_empty());
    }

    #[test]
    fn after_an_apply_the_agent_decides() {
        let all = Interfaces::new("bond-after");
        all.card("eth2", "e1000e", None);
        let candidate = appliance("802.3ad", TRUNK, GUESTS);
        let generic = ["bond0".to_owned()];
        let refused = refusals_after(&all.0, &candidate, &generic);
        assert_eq!(refused.len(), 1);
        assert!(refused[0].contains("reboot"), "{}", refused[0]);
        assert!(refusals_after(&all.0, &candidate, &["eth9".to_owned()]).is_empty());
        let same = appliance("802.3ad", TRUNK, TRUNK);
        assert!(refusals_after(&all.0, &same, &generic).is_empty());
        // A restored configuration can have a mode that is refused anyway.
        let mode = appliance("broadcast", TRUNK, GUESTS);
        assert_eq!(refusals_after(&all.0, &mode, &generic), refusals(&mode));
    }
}
