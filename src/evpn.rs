//! EVPN: the links tunnel packets may arrive on, and what a commit says about
//! an instance.

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use crate::config::{Appliance, Interface};

/// The interfaces on which the agent unwraps tunnel packets: the underlay
/// interface, every other one in its zone, and the ones that
/// `additional-underlay-interface` names. Empty without EVPN.
///
/// A packet is unwrapped if its source is the address of a peer, and what is in
/// it goes to the segment it names. The port of an instance is therefore never
/// among them, and the agent refuses one.
pub(crate) fn underlays(appliance: &Appliance) -> Vec<String> {
    let evpn = &appliance.evpn;
    let Some(leaves_by) = &evpn.underlay_interface else {
        return Vec::new();
    };
    let zone = zone_of(appliance, leaves_by);
    let in_zone = |i: &&Interface| zone.is_some() && i.zone.as_deref() == zone;
    let listed = |i: &&Interface| {
        evpn.additional_underlay_interfaces.contains(&i.name)
            || in_zone(i) && instance_with(appliance, &i.name).is_none()
    };
    let others = appliance.interfaces.iter().filter(|i| !i.disabled);
    let names: BTreeSet<&String> = others.filter(listed).map(|i| &i.name).collect();
    names
        .into_iter()
        .chain([leaves_by])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .cloned()
        .collect()
}

fn zone_of<'a>(appliance: &'a Appliance, name: &str) -> Option<&'a str> {
    let interface = appliance.interfaces.iter().find(|i| i.name == name)?;
    interface.zone.as_deref()
}

/// The instance that `interface` is a port of.
fn instance_with<'a>(appliance: &'a Appliance, interface: &str) -> Option<&'a str> {
    let mut instances = appliance.evpn.instances.iter();
    let instance = instances.find(|e| e.interfaces.iter().any(|i| i == interface))?;
    Some(&instance.name)
}

pub(crate) fn check_additional_underlays(appliance: &Appliance) -> Result<()> {
    const SETTING: &str = "evpn additional-underlay-interface";
    for name in &appliance.evpn.additional_underlay_interfaces {
        if !appliance.interfaces.iter().any(|i| &i.name == name) {
            bail!("{SETTING} {name:?}: not a declared interface");
        }
        if let Some(instance) = instance_with(appliance, name) {
            bail!(
                "{SETTING} {name:?}: it is a port of evpn instance {instance:?} — a port cannot \
                 be both inside and outside the tunnel"
            );
        }
        if zone_of(appliance, name).is_none() {
            bail!(
                "{SETTING} {name:?}: it has no zone, so the firewall does not run on it and no \
                 tunnel packet would be taken there. Set one with `set interface {name} zone <zone>`"
            );
        }
    }
    Ok(())
}

/// What `interface` does that suggests machines of other people on its network.
fn serves_clients(appliance: &Appliance, interface: &Interface) -> Option<&'static str> {
    let services = &appliance.services;
    let access_point = |w: &crate::config::Wireless| w.mode == "access-point";
    if interface.zone.is_some() && services.portal.zone == interface.zone {
        Some("the captive portal")
    } else if interface.dhcp_server.is_some() {
        Some("a DHCP server")
    } else if interface.router_advert.is_some() {
        Some("IPv6 router advertisements")
    } else if services.dhcp_relay.interface.contains(&interface.name) {
        Some("a DHCP relay")
    } else if services.pppoe_server.interface.as_ref() == Some(&interface.name) {
        Some("the PPPoE server")
    } else if interface.wireless.as_ref().is_some_and(access_point) {
        Some("a wireless network")
    } else {
        None
    }
}

/// What a commit says about the links that take tunnel packets: all of them if
/// there are several, an `underlay-interface` that takes none, and each one that
/// has clients.
pub(crate) fn underlay_warnings(appliance: &Appliance) -> Vec<String> {
    let underlays = underlays(appliance);
    let several = (underlays.len() > 1).then(|| {
        format!(
            "evpn: the box takes tunnel packets on {}: the `underlay-interface`, the other \
             interfaces of its zone, and each `additional-underlay-interface`. Whoever can send \
             from a peer's address on one of these networks can put frames into any segment. \
             Give an interface that leads to other machines than your own a zone of its own",
            underlays.join(", ")
        )
    });
    let leaves_by = appliance.evpn.underlay_interface.as_ref();
    let unfiltered = leaves_by.filter(|name| zone_of(appliance, name).is_none());
    let unfiltered = unfiltered.map(|name| {
        format!(
            "evpn: the `underlay-interface` {name:?} has no zone, so the firewall does not run \
             on it and no tunnel packet is taken there. Set one with `set interface {name} zone \
             <zone>`"
        )
    });
    let links = appliance.interfaces.iter();
    let links = links.filter(|i| underlays.contains(&i.name));
    let with_clients = links.filter_map(|i| {
        let role = serves_clients(appliance, i)?;
        let why = if appliance
            .evpn
            .additional_underlay_interfaces
            .contains(&i.name)
        {
            "`additional-underlay-interface` names it"
        } else if appliance.evpn.underlay_interface.as_ref() == Some(&i.name) {
            "it is the `underlay-interface`"
        } else {
            "it is in the zone of the `underlay-interface`"
        };
        Some(format!(
            "evpn: interface {:?} has {role}, and the box takes tunnel packets there, because \
                 {why}. Whoever can send from a peer's address on that network can put frames \
                 into any segment. Keep clients and guests on an interface that is no underlay",
            i.name
        ))
    });
    several
        .into_iter()
        .chain(unfiltered)
        .chain(with_clients)
        .collect()
}

/// One warning for the whole configuration, however many instances it has.
pub(crate) fn warnings(appliance: &Appliance) -> Option<String> {
    let evpn = &appliance.evpn;
    if evpn.instances.is_empty() && evpn.ip_vrfs.is_empty() {
        return None;
    }
    Some(
        "evpn: no traffic passes between the boxes of an instance or ip-vrf yet. This box \
         exchanges the EVPN routes with its BGP neighbours, but its firewall, which has to send \
         and receive the tunnel traffic, does not get them. To connect the networks of two \
         sites, use a routed VPN, for example WireGuard"
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOX: &str = "[system]\nhostname = \"leaf1\"\n\
         [[interface]]\nname = \"eth0\"\nzone = \"underlay\"\naddress = \"10.0.0.1/24\"\n\
         [protocols]\nrouter-id = \"10.0.0.1\"\n\
         [protocols.bgp]\nlocal-as = 65001\n\
         [[protocols.bgp.neighbor]]\naddress = \"10.0.0.2\"\nremote-as = 65001\nevpn = true\n\
         [[protocols.vrf]]\nname = \"blue\"\ntable = 100\n\
         [evpn]\nvtep-ip = \"10.0.0.1\"\nunderlay-interface = \"eth0\"\n";
    const RED: &str = "[[evpn.instance]]\nname = \"red\"\nevi = 1\nvni = 10001\n";
    const GREEN: &str = "[[evpn.instance]]\nname = \"green\"\nevi = 2\nvni = 10002\n";
    const BLUE: &str = "[[evpn.ip-vrf]]\nname = \"blue\"\nl3-vni = 10999\n";

    /// What a commit of `BOX` with `more` says about EVPN.
    fn said(more: &str) -> Vec<String> {
        let a = Appliance::from_toml(&format!("{BOX}{more}")).unwrap();
        let all = a.warnings().into_iter();
        all.filter(|w| w.starts_with("evpn:")).collect()
    }

    #[test]
    fn an_instance_or_an_ip_vrf_is_said_to_carry_no_traffic() {
        for more in [RED, BLUE] {
            let said = said(more);
            let [warning] = said.as_slice() else {
                panic!("{more}: {said:?}");
            };
            assert!(warning.contains("no traffic"), "{warning}");
        }
    }

    #[test]
    fn several_instances_draw_one_warning() {
        assert_eq!(said(&format!("{RED}{GREEN}{BLUE}")).len(), 1);
    }

    #[test]
    fn a_tunnel_end_without_an_instance_draws_none() {
        assert_eq!(said(""), [""; 0]);
    }

    const UPLINKS: &str = "[[interface]]\nname = \"eth1\"\nzone = \"underlay\"\n\
         address = \"10.0.1.1/24\"\n\
         [[interface]]\nname = \"eth2\"\nzone = \"wan\"\naddress = \"10.0.2.1/24\"\n\
         [[interface]]\nname = \"eth3\"\naddress = \"10.0.3.1/24\"\n";

    /// `BOX` with more uplinks, `further` ones named, and `more`.
    fn uplinks(further: &str, more: &str) -> Result<Appliance> {
        let further = format!("additional-underlay-interface = [{further}]\n");
        Appliance::from_toml(&format!("{BOX}{further}{UPLINKS}{more}"))
    }

    #[test]
    fn the_underlay_is_its_interface_and_the_rest_of_its_zone() {
        assert_eq!(underlays(&uplinks("", "").unwrap()), ["eth0", "eth1"]);
    }

    #[test]
    fn a_named_uplink_of_another_zone_is_an_underlay_too() {
        let a = uplinks("\"eth2\"", "").unwrap();
        assert_eq!(underlays(&a), ["eth0", "eth1", "eth2"]);
        let twice = uplinks("\"eth1\", \"eth0\"", "").unwrap();
        assert_eq!(underlays(&twice), ["eth0", "eth1"]);
    }

    #[test]
    fn the_agent_gets_the_list_before_its_first_table_and_only_with_evpn() {
        let toml = |a: &Appliance| crate::compile::compile(a).to_toml().unwrap();
        let out = toml(&uplinks("\"eth2\"", "").unwrap());
        let parsed: toml::Table = out.parse().unwrap();
        let listed = parsed["underlay_ifaces"].as_array().unwrap();
        let listed: Vec<_> = listed.iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(listed, ["eth0", "eth1", "eth2"], "{out}");

        let plain = "[system]\nhostname = \"fw\"\n[[interface]]\nname = \"eth0\"\nzone = \"lan\"\n";
        let out = toml(&Appliance::from_toml(plain).unwrap());
        assert!(!out.contains("underlay_ifaces"), "{out}");
    }

    #[test]
    fn a_port_of_an_instance_is_no_underlay() {
        let red = |port: &str| format!("{RED}interface = [\"{port}\"]\n");
        // In the zone of the underlay: left out, as the agent would refuse it.
        assert_eq!(underlays(&uplinks("", &red("eth1")).unwrap()), ["eth0"]);
        let said = uplinks("\"eth2\"", &red("eth2")).unwrap_err().to_string();
        assert!(said.contains("eth2") && said.contains("red"), "{said}");
    }

    #[test]
    fn a_disabled_uplink_is_left_out() {
        let mut a = uplinks("\"eth2\"", "").unwrap();
        for i in &mut a.interfaces {
            i.disabled = i.name != "eth0";
        }
        assert_eq!(underlays(&a), ["eth0"]);
    }

    #[test]
    fn an_uplink_without_a_firewall_or_a_declaration_is_refused() {
        let no_zone = uplinks("\"eth3\"", "").unwrap_err().to_string();
        assert!(no_zone.contains("no zone"), "{no_zone}");
        let unknown = uplinks("\"eth9\"", "").unwrap_err().to_string();
        assert!(unknown.contains("not a declared"), "{unknown}");
    }

    #[test]
    fn an_underlay_without_a_zone_brings_no_other_interface_along() {
        let mut a = uplinks("", "").unwrap();
        for i in &mut a.interfaces {
            i.zone = None;
        }
        assert_eq!(underlays(&a), ["eth0"]);
    }

    #[test]
    fn a_commit_names_every_link_that_takes_tunnel_packets() {
        let one = Appliance::from_toml(BOX).unwrap();
        assert_eq!(underlay_warnings(&one), [""; 0]);

        let said = underlay_warnings(&uplinks("\"eth2\"", "").unwrap());
        let [all] = said.as_slice() else {
            panic!("{said:?}");
        };
        assert!(all.contains("on eth0, eth1, eth2:"), "{all}");
        assert!(all.contains("peer's address"), "{all}");
    }

    #[test]
    fn an_underlay_interface_without_a_zone_is_said_to_take_nothing() {
        let mut a = Appliance::from_toml(BOX).unwrap();
        a.interfaces[0].zone = None;
        let said = underlay_warnings(&a);
        let [only] = said.as_slice() else {
            panic!("{said:?}");
        };
        assert!(only.contains("\"eth0\" has no zone"), "{only}");
    }

    #[test]
    fn an_underlay_with_clients_is_named_at_commit() {
        let portal = "[services.portal]\nzone = \"underlay\"\n";
        let said = underlay_warnings(&uplinks("", portal).unwrap());
        let [_, first, second] = said.as_slice() else {
            panic!("{said:?}");
        };
        assert!(first.contains("\"eth0\"") && first.contains("captive portal"));
        assert!(second.contains("\"eth1\"") && second.contains("in the zone"));

        let mut dhcp = uplinks("\"eth2\"", "").unwrap();
        for i in &mut dhcp.interfaces {
            i.dhcp_server = (i.name == "eth2").then(Default::default);
        }
        let said = underlay_warnings(&dhcp);
        let [_, only] = said.as_slice() else {
            panic!("{said:?}");
        };
        assert!(only.contains("DHCP server") && only.contains("`additional-underlay-interface`"));

        // Clients on a link that takes no tunnel packets are nobody's concern.
        let mut elsewhere = uplinks("", "").unwrap();
        for i in &mut elsewhere.interfaces {
            i.dhcp_server = (i.name == "eth2").then(Default::default);
        }
        assert_eq!(underlay_warnings(&elsewhere).len(), 1);
    }
}
