//! Links that only carry others: a trunk port below its VLANs, a bridge, the
//! port below a PPPoE line.
//!
//! Without a zone the data plane is not on such a link, and nothing filters what
//! arrives there for the box itself. The links on top have their own zones and
//! need no IP on the one below. So a carrier without a zone that has no use for
//! IPv6 gets none: the kernel then drops the packets that carry no tag, and the
//! VLANs keep their own IPv6. IPv4 needs no such setting, a link without an
//! address fails the kernel's reverse path check.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};

use crate::config::{Appliance, Interface};
use crate::system;

/// Read by udev's rule as well, which applies it to a link that comes back.
const DROPIN: &str = "/run/sysctl.d/71-sentinel-carriers.conf";
const KNOB: &str = "disable_ipv6";

fn carries(appliance: &Appliance, link: &Interface) -> bool {
    let on_it = |i: &Interface| {
        !i.disabled
            && i.parent.as_deref() == Some(&link.name)
            && (i.is_vlan() || i.is_pppoe() || i.is_macvlan() || i.is_macsec())
    };
    // A bridge or bond gets what arrives on its members.
    let is_member = |i: &Interface| i.members.contains(&link.name);
    (link.is_bridge() || appliance.interfaces.iter().any(on_it))
        && !appliance.interfaces.iter().any(is_member)
}

/// Whether `link` has addresses, gives them out, or has settings for them.
fn has_addresses(appliance: &Appliance, link: &Interface) -> bool {
    link.address.is_some()
        || link.address6.is_some()
        || !link.bind_addresses.is_empty()
        || link.pd_from.is_some()
        || link.dhcp_server.is_some()
        || link.router_advert.is_some()
        // The kernel asks for IPv6 listeners as well, from the link-local address.
        || link.bridge.igmp_querier
        || link.ipv6.dad_transmits.is_some()
        || link.ipv6.accept_dad.is_some()
        || appliance
            .interfaces
            .iter()
            .any(|i| i.pd_from.as_deref() == Some(&link.name))
}

/// Whether a part of the configuration that works with addresses names `link`:
/// a routing protocol, a route, a service. Those that work on frames do not count.
fn is_named(appliance: &Appliance, link: &str) -> bool {
    let mut services = appliance.services.clone();
    services.lldp = Default::default();
    services.ids = Default::default();
    services.pppoe_server = Default::default();
    let mut evpn = appliance.evpn.clone();
    evpn.instances.clear();
    [
        toml::Value::try_from(&appliance.protocols),
        toml::Value::try_from(&appliance.policy),
        toml::Value::try_from(&appliance.nat),
        toml::Value::try_from(&appliance.multiwan),
        toml::Value::try_from(&appliance.vpn),
        toml::Value::try_from(&appliance.system),
        toml::Value::try_from(&services),
        toml::Value::try_from(&evpn),
    ]
    .iter()
    // What cannot be read may name it.
    .any(|part| part.as_ref().map_or(true, |part| names(part, link)))
}

fn names(value: &toml::Value, link: &str) -> bool {
    match value {
        toml::Value::String(text) => text == link,
        toml::Value::Array(items) => items.iter().any(|item| names(item, link)),
        toml::Value::Table(table) => table
            .iter()
            .any(|(key, value)| key == link || names(value, link)),
        _ => false,
    }
}

/// The carriers without a zone, and whether each needs IPv6 for itself.
fn unzoned(appliance: &Appliance) -> impl Iterator<Item = (&Interface, bool)> {
    appliance
        .interfaces
        .iter()
        .filter(|i| !i.disabled && i.zone.is_none() && carries(appliance, i))
        .map(|i| {
            let used = has_addresses(appliance, i) || is_named(appliance, &i.name);
            (i, used)
        })
}

fn key(link: &str) -> String {
    system::sysctl_iface_key("net.ipv6.conf", link, KNOB)
}

/// The links that get no IPv6. `system sysctl` can keep it on.
pub(crate) fn without_ipv6(appliance: &Appliance) -> BTreeSet<String> {
    unzoned(appliance)
        .filter(|(link, used)| {
            let set = appliance.system.sysctl.get(&key(&link.name));
            !used && set.is_none_or(|value| value.trim() == "1")
        })
        .map(|(link, _)| link.name.clone())
        .collect()
}

/// One line for each carrier that stays open for packets without a tag. A link
/// with an address has a warning of its own already.
pub(crate) fn warnings(appliance: &Appliance) -> Vec<String> {
    let off = without_ipv6(appliance);
    unzoned(appliance)
        .map(|(link, _)| link)
        .filter(|link| !off.contains(&link.name))
        .filter(|link| link.address.is_none() && link.address6.is_none())
        .map(|link| {
            let how = if link.is_bridge() {
                "Give it a zone. The zone of a bridge judges the traffic of its VLANs as well, so \
                 it needs the rules of their zones too"
            } else {
                "Give it a zone of its own; its VLANs keep theirs"
            };
            format!(
                "interface {}: it has no zone and IPv6 is on, so IPv6 packets that arrive on it \
                 without a VLAN tag are not filtered. {how}",
                link.name
            )
        })
        .collect()
}

fn dropin(links: &BTreeSet<String>) -> String {
    let lines = links.iter().map(|link| format!("{} = 1\n", key(link)));
    std::iter::once("# Written by sentinel: links that only carry others.\n".to_owned())
        .chain(lines)
        .collect()
}

/// The links that have their IPv6 back: in the file before, and not wanted now.
fn released(before: &str, links: &BTreeSet<String>) -> Vec<String> {
    before
        .lines()
        .filter_map(|line| line.split_once(" = 1")?.0.strip_prefix("net.ipv6.conf."))
        .filter_map(|rest| rest.strip_suffix(&format!(".{KNOB}")))
        .map(|link| link.replace('/', "."))
        .filter(|link| !links.contains(link))
        .collect()
}

/// Switch IPv6 off on the carriers that do not need it, and on again where the
/// last configuration had it off. Called before networkd brings the links up, and
/// once more when all of them exist.
pub(crate) fn apply(appliance: &Appliance) -> Result<()> {
    let links = without_ipv6(appliance);
    let path = Path::new(DROPIN);
    let before = system::read_owned_file(path)?.unwrap_or_default();
    system::ensure_dir(Path::new("/run/sysctl.d"))?;
    system::install_file(path, &dropin(&links))?;
    let set = |link: &str, value: &str| -> Result<()> {
        let knob = Path::new("/proc/sys/net/ipv6/conf").join(link).join(KNOB);
        // The link comes later, or the kernel runs without IPv6.
        let Ok(now) = std::fs::read_to_string(&knob) else {
            return Ok(());
        };
        if now.trim() == value {
            return Ok(());
        }
        system::sysctl_write(&key(link), value)
            .with_context(|| format!("interface {link}: setting {KNOB} to {value}"))
    };
    for link in released(&before, &links) {
        set(&link, "0")?;
    }
    links.iter().try_for_each(|link| set(link, "1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VLAN: &str = "[[interface]]\nname = \"eth1.20\"\nzone = \"guests\"\n";

    fn appliance(text: &str) -> Appliance {
        Appliance::from_toml(&format!(
            "[system]\nhostname = \"fw\"\n[zone.trunk]\n[zone.guests]\n{text}"
        ))
        .unwrap()
    }

    fn off(text: &str) -> Vec<String> {
        without_ipv6(&appliance(text)).into_iter().collect()
    }

    #[test]
    fn a_link_that_only_carries_others_gets_no_ipv6() {
        let port = "[[interface]]\nname = \"eth1\"\n";
        assert_eq!(off(&format!("{port}{VLAN}")), ["eth1"]);
        assert!(warnings(&appliance(&format!("{port}{VLAN}"))).is_empty());
        let bridge = "[[interface]]\nname = \"br0\"\ntype = \"bridge\"\nmember = [\"eth1\"]\n";
        assert_eq!(off(&format!("{port}{bridge}")), ["br0"]);
        let line = "[[interface]]\nname = \"ppp0\"\ntype = \"pppoe\"\nparent = \"eth1\"\n\
                    zone = \"trunk\"\n[interface.pppoe]\nusername = \"u\"\npassword = \"p\"\n";
        assert_eq!(off(&format!("{port}{line}")), ["eth1"]);
        // A VLAN that carries VLANs.
        let stacked = "[[interface]]\nname = \"eth1.20\"\n[[interface]]\nname = \"eth1.20.5\"\n\
                       parent = \"eth1.20\"\nvlan = 5\nzone = \"guests\"\n";
        assert_eq!(off(&format!("{port}{stacked}")), ["eth1", "eth1.20"]);
        // Nothing on it, or nothing that is on.
        assert!(off(port).is_empty());
        assert!(off(&format!("{port}{VLAN}disabled = true\n")).is_empty());
    }

    #[test]
    fn a_zone_or_a_use_of_its_own_keeps_ipv6() {
        for own in [
            "zone = \"trunk\"",
            "address = \"192.0.2.1/24\"",
            "address6 = \"auto\"",
            "address6 = \"2001:db8::1/64\"",
        ] {
            let port = format!("[[interface]]\nname = \"eth1\"\n{own}\n");
            assert!(off(&format!("{port}{VLAN}")).is_empty(), "{own}");
        }
        let port = "[[interface]]\nname = \"eth1\"\n";
        let babel = "[protocols.babel]\ninterfaces = [\"eth1\"]\n";
        let used = appliance(&format!("{babel}{port}{VLAN}"));
        assert!(without_ipv6(&used).is_empty());
        let said = warnings(&used);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("eth1") && said[0].contains("not filtered"));
        // LLDP reads frames.
        let lldp = "[services.lldp]\nenable = true\ninterface = [\"eth1\"]\n";
        assert_eq!(off(&format!("{lldp}{port}{VLAN}")), ["eth1"]);
    }

    #[test]
    fn the_operators_own_setting_is_kept() {
        for (value, warned) in [("0", 1), ("1", 0)] {
            let set = format!(
                "[system.sysctl]\n\"net.ipv6.conf.eth1.disable_ipv6\" = \"{value}\"\n\
                 [[interface]]\nname = \"eth1\"\n{VLAN}"
            );
            assert_eq!(off(&set).is_empty(), warned == 1, "{value}");
            assert_eq!(warnings(&appliance(&set)).len(), warned, "{value}");
        }
    }

    #[test]
    fn settings_for_ipv6_on_the_link_mean_that_it_is_wanted() {
        for (setting, wanted) in [
            ("dad-transmits = 0", true),
            ("accept-dad = 2", true),
            ("no-link-local = true", false),
            ("disable-forwarding = true", false),
        ] {
            let text =
                format!("[[interface]]\nname = \"eth1\"\n[interface.ipv6]\n{setting}\n{VLAN}");
            assert_eq!(off(&text).is_empty(), wanted, "{setting}");
            assert_eq!(warnings(&appliance(&text)).len(), usize::from(wanted));
        }
    }

    #[test]
    fn a_bridge_that_queries_for_listeners_keeps_ipv6() {
        let text = "[[interface]]\nname = \"br0\"\ntype = \"bridge\"\n\
                    [interface.bridge]\nigmp-snooping = true\nigmp-querier = true\n";
        assert!(off(text).is_empty());
        assert_eq!(warnings(&appliance(text)).len(), 1);
    }

    #[test]
    fn both_settings_made_by_hand_come_to_the_same() {
        let text = format!(
            "[system.sysctl]\n\"net.ipv6.conf.eth1.disable_ipv6\" = \"1\"\n\
             [[interface]]\nname = \"eth1\"\n[interface.ipv6]\nno-link-local = true\n{VLAN}"
        );
        assert_eq!(off(&text), ["eth1"]);
        assert!(warnings(&appliance(&text)).is_empty());
    }

    #[test]
    fn what_arrives_on_a_member_belongs_to_the_bridge_or_bond() {
        let port = "[[interface]]\nname = \"eth1\"\n";
        for kind in ["bridge", "bond"] {
            let upper = format!(
                "[[interface]]\nname = \"up0\"\ntype = \"{kind}\"\nmember = [\"eth1\"]\n\
                 zone = \"trunk\"\n"
            );
            let text = format!("{port}{upper}{VLAN}");
            assert!(off(&text).is_empty(), "{kind}");
            assert!(warnings(&appliance(&text)).is_empty(), "{kind}");
        }
    }

    #[test]
    fn a_link_that_is_no_longer_named_gets_its_ipv6_back() {
        let both = BTreeSet::from(["eth1".to_owned(), "eth2.20".to_owned()]);
        let file = dropin(&both);
        assert!(
            file.contains("net.ipv6.conf.eth2/20.disable_ipv6 = 1\n"),
            "{file}"
        );
        assert!(released(&file, &both).is_empty());
        assert_eq!(
            released(&file, &BTreeSet::from(["eth1".to_owned()])),
            ["eth2.20"]
        );
        assert!(released("", &both).is_empty());
    }
}
