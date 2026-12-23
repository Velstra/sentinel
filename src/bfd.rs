//! What BFD needs from the firewall: a rule that lets the neighbour's packets in.
//!
//! Each end of a session sends from a port of its own to the other end's
//! control port. The neighbour's packets are a flow of their own and not the
//! answer to ours, so connection tracking does not admit them, and a zone that
//! drops by default needs a rule, as it does for every other service. BGP comes
//! up without one when this end opens the connection, which makes a BFD session
//! that never does easy to miss.
//!
//! Only what is certain is said. A neighbour outside the subnets this file
//! knows (a DHCP link, a tunnel) draws no warning.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::compile::{Policy, PortRule, Schedules, VelstraConfig, cidr_contains, network_of};
use crate::config::Appliance;

/// A port the neighbour has to reach.
#[derive(Clone, Copy)]
struct Service {
    name: &'static str,
    proto: &'static str,
    port: u16,
}

/// BFD with a neighbour on the same link (RFC 5881 §4).
const BFD: Service = Service {
    name: "bfd",
    proto: "udp",
    port: 3784,
};
const BGP: Service = Service {
    name: "bgp",
    proto: "tcp",
    port: 179,
};

/// A neighbour, or the neighbours on a link.
struct Neighbour<'a> {
    /// How a message names it.
    who: String,
    peer: Option<IpAddr>,
    /// The links its packets can arrive on, each with its subnet if that is known.
    links: Vec<(&'a str, Option<&'a str>)>,
}

fn bgp_neighbours<'a>(
    a: &'a Appliance,
    wanted: impl Fn(&crate::config::BgpNeighbor) -> bool + 'a,
) -> impl Iterator<Item = Neighbour<'a>> + 'a {
    let all = a.protocols.bgp.iter().flat_map(|b| &b.neighbors);
    all.filter(move |n| !n.shutdown && wanted(n))
        .filter_map(|n| {
            let peer: IpAddr = n.address.parse().ok()?;
            Some(Neighbour {
                who: format!("bgp neighbor {peer}"),
                peer: Some(peer),
                links: links_towards(a, peer),
            })
        })
}

/// The links an IGP looks for neighbours on, for those that run BFD.
fn igp_neighbours(a: &Appliance) -> Vec<Neighbour<'_>> {
    let p = &a.protocols;
    let mut out = Vec::new();
    let mut on_links = |protocol: &str, links: Vec<&'_ String>| {
        let unique: BTreeSet<_> = links.into_iter().collect();
        for link in unique {
            let Some(i) = a.interfaces.iter().find(|i| i.name == *link && !i.disabled) else {
                continue;
            };
            out.push(Neighbour {
                who: format!("{protocol} on {link}"),
                peer: None,
                links: vec![(&i.name, None)],
            });
        }
    };
    if let Some(o) = p.ospf.as_ref().filter(|o| o.bfd) {
        let detailed = o.interface.iter().map(|i| &i.name);
        let all = o.interfaces.iter().chain(detailed);
        on_links(
            "ospf",
            all.filter(|i| !o.passive_interfaces.contains(i)).collect(),
        );
    }
    if let Some(o) = p.ospf3.as_ref().filter(|o| o.bfd) {
        let detailed = o.interface.iter().map(|i| &i.name);
        on_links("ospf3", o.interfaces.iter().chain(detailed).collect());
    }
    for (protocol, igp) in [("rip", &p.rip), ("babel", &p.babel)] {
        if let Some(i) = igp.as_ref().filter(|i| i.bfd) {
            on_links(protocol, i.interfaces.iter().collect());
        }
    }
    if let Some(i) = p.isis.as_ref().filter(|i| i.bfd) {
        on_links("isis", i.interfaces.iter().collect());
    }
    out
}

/// The links whose subnet holds `peer`. None if no link is known to, or if IPsec
/// carries the traffic: what it decrypts has passed the filter already, as ESP.
fn links_towards(a: &Appliance, peer: IpAddr) -> Vec<(&str, Option<&str>)> {
    let tunnels = a.vpn.ipsec.iter().filter(|c| c.vti.is_none());
    let mut remotes = tunnels.filter_map(|c| c.remote_subnet.as_deref());
    let in_tunnel = remotes.any(|subnet| cidr_contains(subnet, peer).is_some());
    if in_tunnel {
        return Vec::new();
    }
    let up = a.interfaces.iter().filter(|i| !i.disabled);
    up.flat_map(|i| {
        [&i.address, &i.address6]
            .into_iter()
            .flatten()
            .filter(|subnet| cidr_contains(subnet, peer).is_some())
            .map(|subnet| (i.name.as_str(), Some(subnet.as_str())))
    })
    .collect()
}

/// Whether `rule` lets packets of `peer` to `service` in on `link`. A rule for a
/// hardware address or a destination may do so and counts.
fn admits(rule: &PortRule, link: &str, peer: Option<IpAddr>, service: Service) -> bool {
    if rule.action != "pass" || rule.direction.as_deref() == Some("out") {
        return false;
    }
    if rule.src_mac.is_some() {
        return true;
    }
    let family = peer.map(|p| if p.is_ipv4() { "ipv4" } else { "ipv6" });
    rule.proto == service.proto
        && (rule.port == service.port || rule.port == 0)
        && rule.in_interface.as_deref().is_none_or(|i| i == link)
        && (rule.family.is_none() || family.is_none() || rule.family.as_deref() == family)
        && match (rule.src.as_deref(), peer) {
            (Some(src), Some(peer)) => cidr_contains(src, peer).is_some(),
            _ => true,
        }
}

/// The policy that filters what arrives on `link`; `None` if nothing does.
fn policy_of<'c>(cfg: &'c VelstraConfig, link: &str) -> Option<&'c Policy> {
    let id = cfg.interfaces.iter().find(|i| i.name == link)?.policy;
    cfg.policies.iter().find(|p| p.id == id)
}

/// The zone that keeps `n` from reaching `service`, if every link does.
fn closed_by<'c>(cfg: &'c VelstraConfig, n: &Neighbour, service: Service) -> Option<&'c str> {
    let mut zone = None;
    for (link, _) in &n.links {
        let policy = policy_of(cfg, link)?;
        let mut rules = policy.port_rules.iter();
        if policy.default_action == "pass" || rules.any(|r| admits(r, link, n.peer, service)) {
            return None;
        }
        zone = Some(policy.name.as_str());
    }
    zone
}

/// The addresses a rule has to name: the neighbour's own, or the subnet if it
/// holds several. Empty if one of them is not known.
fn sources(neighbours: &[Neighbour]) -> Vec<String> {
    let mut by_subnet: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for n in neighbours {
        let subnet = n.links.first().and_then(|(_, s)| network_of((*s)?));
        let (Some(peer), Some(subnet)) = (n.peer, subnet) else {
            return Vec::new();
        };
        by_subnet.entry(subnet).or_default().insert(peer);
    }
    let host = |p: &IpAddr| format!("{p}/{}", if p.is_ipv4() { 32 } else { 128 });
    by_subnet
        .into_iter()
        .map(|(subnet, peers)| match peers.first() {
            Some(only) if peers.len() == 1 => host(only),
            _ => subnet,
        })
        .collect()
}

/// The lines that let `neighbours` reach `service` in `zone`.
fn lines(a: &Appliance, zone: &str, service: Service, neighbours: &[Neighbour]) -> String {
    let taken = |name: &String| a.rules.iter().any(|r| r.name == *name);
    let base = format!("{}-{zone}", service.name);
    let numbered = (2..).map(|n| format!("{base}-{n}"));
    let mut names = std::iter::once(base.clone())
        .chain(numbered)
        .filter(|name| !taken(name));
    let sources = match sources(neighbours) {
        none if none.is_empty() => vec![None],
        some => some.into_iter().map(Some).collect(),
    };
    let mut out = String::new();
    for source in sources {
        let name = names.next().unwrap_or_default();
        let mut line = |rest: String| out += &format!("\n  set firewall rule {name} {rest}");
        line(format!("from {zone}"));
        line(format!("proto {}", service.proto));
        line(format!("port {}", service.port));
        if let Some(source) = source {
            line(format!("source {source}"));
        }
        line("action accept".to_string());
    }
    out
}

/// `neighbours` that cannot reach `service`, by the zone that drops them.
fn closed<'a>(
    cfg: &VelstraConfig,
    neighbours: impl IntoIterator<Item = Neighbour<'a>>,
    service: Service,
) -> BTreeMap<String, Vec<Neighbour<'a>>> {
    let mut out: BTreeMap<String, Vec<Neighbour>> = BTreeMap::new();
    for n in neighbours {
        if let Some(zone) = closed_by(cfg, &n, service) {
            out.entry(zone.to_string()).or_default().push(n);
        }
    }
    out
}

fn names(neighbours: &[Neighbour]) -> String {
    let all: Vec<&str> = neighbours.iter().map(|n| n.who.as_str()).collect();
    all.join(", ")
}

/// Says which sessions cannot come up because a zone drops what the neighbour
/// sends, and what to set. Nothing is opened for them: that is the operator's
/// decision, as it is for every other service on this box.
pub(crate) fn warnings(a: &Appliance) -> Vec<String> {
    let bfd: Vec<Neighbour> = bgp_neighbours(a, |n| n.bfd)
        .chain(igp_neighbours(a))
        .collect();
    let passive: Vec<Neighbour> = bgp_neighbours(a, |n| n.passive).collect();
    if bfd.is_empty() && passive.is_empty() {
        return Vec::new();
    }
    // Every scheduled rule counts, or the warning would come and go with the hour.
    let cfg = crate::compile::compile_with(a, Schedules::All);
    let mut out = Vec::new();
    for (zone, who) in closed(&cfg, bfd, BFD) {
        out.push(format!(
            "protocols bfd: zone {zone:?} drops BFD (udp/3784) from {}. The session stays down, \
             and a failure is noticed only by the timers of the routing protocol. To let it in:{}",
            names(&who),
            lines(a, &zone, BFD, &who)
        ));
    }
    for (zone, who) in closed(&cfg, passive, BGP) {
        out.push(format!(
            "protocols bgp: zone {zone:?} drops the connection (tcp/179) from {}, and with \
             `passive true` this end opens none. BGP does not come up. To let it in:{}",
            names(&who),
            lines(a, &zone, BGP, &who)
        ));
    }
    out
}

#[cfg(test)]
#[path = "bfd_tests.rs"]
mod tests;
