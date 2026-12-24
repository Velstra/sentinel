//! VLANs in another zone on a bond that has no native XDP.
//!
//! On such a bond the data plane sees the frames after the kernel has taken the
//! VLAN tags off. The program on the bond judges them first, by the bond's zone,
//! and where it forwards a frame itself (an EVPN port, a port forward or a load
//! balancer) the VLAN's zone is never asked. So a VLAN there may not have a
//! different zone. The kernel's rule is in `bond_xdp_check`.

use crate::config::{Appliance, Interface};

/// Whether the kernel runs no XDP program in the drivers below this bond.
fn has_no_native_xdp(bond: &Interface) -> bool {
    match bond.bond_mode.as_deref().unwrap_or("active-backup") {
        "balance-tlb" | "balance-alb" | "broadcast" => true,
        "802.3ad" | "balance-xor" => bond.bond.hash_policy.as_deref() == Some("vlan+srcmac"),
        _ => false,
    }
}

/// Each VLAN on a bond of that kind with a zone, as (bond, its zone, VLAN).
fn vlans(appliance: &Appliance) -> impl Iterator<Item = (&Interface, &str, &Interface)> {
    let enabled = || appliance.interfaces.iter().filter(|i| !i.disabled);
    enabled()
        .filter(|bond| bond.is_bond() && has_no_native_xdp(bond))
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

/// What a new configuration is refused for. A saved one boots as it is.
pub(crate) fn refusals(appliance: &Appliance) -> Vec<String> {
    vlans(appliance)
        .filter_map(|(bond, zone, vlan)| Some((bond, zone, vlan, vlan.zone.as_deref()?)))
        .filter(|(_, zone, _, own)| zone != own)
        .map(|(bond, zone, vlan, own)| {
            format!(
                "interface {}: its zone {own} cannot be enforced on {} (zone {zone}). On a bond of \
                 mode {} the zone of the bond judges the traffic of a VLAN first. Use another \
                 bond mode, give both the same zone, or take the zone off {}",
                vlan.name,
                bond.name,
                kind(bond),
                bond.name
            )
        })
        .collect()
}

/// A VLAN without a zone there gets the zone of the bond.
pub(crate) fn warnings(appliance: &Appliance) -> Vec<String> {
    vlans(appliance)
        .filter(|(_, _, vlan)| vlan.zone.is_none())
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
}
