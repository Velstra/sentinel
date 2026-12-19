//! What an SPB port exposes of the bridge itself: nothing.
//!
//! An SPB port, backbone or customer, carries bridged frames. It has no zone,
//! so the firewall data plane never attaches its filter to it, and the agent's
//! SPB classifier hands every frame it does not bridge (an untagged frame on a
//! backbone port, a customer VLAN no attachment claims) to the host stack.
//! Linux is a weak host: a packet for *any* local address — the management
//! address included — is delivered whichever link it arrived on. So without
//! more, a customer could reach the console, the API and `sshd` through the
//! port they were handed, with no firewall in between.
//!
//! Three layers close it, each enough on its own for what it covers:
//!
//! - Commit refuses every layer-3 setting on an SPB port (an address, DHCP, a
//!   router advertisement, a stacked VLAN or tunnel), so the bridge has
//!   nothing of its own on the link.
//! - The link is rendered without IPv6 (`disable_ipv6`, no link-local
//!   address, no RA), with L3 forwarding off, strict reverse-path filtering
//!   and `arp_ignore = 8`, so it answers no ARP for any local address.
//! - An nftables table drops IPv4, IPv6 and ARP that arrive on, or would
//!   leave by, an SPB port, at the host's input, forward and output hooks.
//!   This is the one that holds for every case the kernel knobs leave open: a
//!   broadcast from source 0.0.0.0 skips reverse-path validation, and a UDP
//!   service bound to the wildcard address would take it.
//!
//! The table sits at the IP and ARP hooks, after the point where packet
//! sockets have seen the frame, so the routing daemon's IS-IS sockets (an
//! AF_PACKET tap for 802.2 LLC) still receive every Hello and LSP, and the
//! agent's TC programs have already taken the frames they bridge. It exists
//! only while SPB is configured: the box keeps exactly one firewall, the one
//! the operator configures, and this table filters nothing that firewall does.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, bail, ensure};

use crate::config::{Appliance, Spb};
use crate::system;

/// The nftables table, in both families it is created in (`inet`, `arp`).
const TABLE: &str = "sentinel_spb_isolation";

/// The ruleset as last applied. Its presence is what says the table may exist
/// and has to be removed when SPB goes.
const RULES: &str = "/run/sentinel/spb-isolation.nft";

/// Ahead of anything else on the hooks: nothing should see these packets.
const PRIORITY: i32 = -300;

/// Every SPB port: the backbone ports and every port an attachment names.
pub(crate) fn ports(a: &Appliance) -> BTreeSet<String> {
    a.protocols.spb.as_ref().map(spb_ports).unwrap_or_default()
}

fn spb_ports(spb: &Spb) -> BTreeSet<String> {
    let backbone = spb.interfaces.iter().map(|p| p.name.clone());
    let customers = spb
        .services
        .iter()
        .flat_map(|s| &s.attachments)
        .chain(spb.bvids.iter().flat_map(|b| &b.attachments))
        .map(|att| att.interface.clone());
    backbone.chain(customers).collect()
}

/// Refuse an SPB port the bridge would have a presence of its own on: a zone
/// (a firewall port), an address or anything else that puts layer 3 on it, or
/// a link stacked on it.
pub(crate) fn check_port(a: &Appliance, name: &str) -> Result<()> {
    let only = "an SPB port carries bridged frames only, and the bridge has no presence of its \
                own on it";
    let Some(link) = a.interfaces.iter().find(|i| i.name == name) else {
        return Ok(());
    };
    if let Some(zone) = &link.zone {
        bail!("protocols spb: {name} is in zone {zone}; {only} — `delete interface {name} zone`");
    }
    // A plain NIC: the data plane hooks the port itself, and a bridge, bond,
    // VLAN or tunnel device would carry frames the host stack built or will
    // read before the SPB programs see them.
    if let Some(parent) = &link.parent {
        bail!("protocols spb: {name} rides on {parent}; an SPB port is a physical port");
    }
    if let Some(kind) = link.if_type {
        bail!(
            "protocols spb: {name} is a {} device; an SPB port is a physical port",
            format!("{kind:?}").to_lowercase()
        );
    }
    let layer3 = [
        ("address", link.address.is_some()),
        ("address6", link.address6.is_some()),
        ("pd-from", link.pd_from.is_some()),
        ("bind-address", !link.bind_addresses.is_empty()),
        ("dhcp-server", link.dhcp_server.is_some()),
        ("router-advert", link.router_advert.is_some()),
        ("pppoe", link.pppoe.is_some()),
    ];
    if let Some((field, _)) = layer3.iter().find(|(_, set)| *set) {
        bail!(
            "protocols spb: {name} has `{field}`; {only}, so it takes no address and serves \
             nothing — `delete interface {name} {field}`"
        );
    }
    if let Some(child) = a
        .interfaces
        .iter()
        .find(|i| i.parent.as_deref() == Some(name))
    {
        bail!(
            "protocols spb: {} is stacked on {name}; {only} — move {} to another port",
            child.name,
            child.name
        );
    }
    if let Some(master) = a
        .interfaces
        .iter()
        .find(|i| i.members.iter().any(|m| m == name))
    {
        bail!(
            "protocols spb: {name} is a member of {}; {only} — remove it from {}",
            master.name,
            master.name
        );
    }
    Ok(())
}

/// What an SPB port's `.network` unit adds: no IPv6 on the link, no DHCP, and
/// no L3 forwarding, whatever the interface's own blocks say.
pub(crate) const NETWORK: &str = "\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nDHCP=no\n\
                                  IPv4Forwarding=no\nIPv6Forwarding=no\n";

/// The kernel parameters an SPB port gets, as `(directory, knob, value)`:
/// no IPv6, no forwarding, strict reverse-path filtering (with no address and
/// no route on the link, every IPv4 source fails it), and no ARP answer for
/// any local address.
pub(crate) const SYSCTLS: &[(&str, &str, &str)] = &[
    ("net.ipv6.conf", "disable_ipv6", "1"),
    ("net.ipv6.conf", "forwarding", "0"),
    ("net.ipv4.conf", "forwarding", "0"),
    ("net.ipv4.conf", "rp_filter", "1"),
    ("net.ipv4.conf", "arp_ignore", "8"),
    ("net.ipv4.conf", "arp_announce", "2"),
    ("net.ipv4.conf", "accept_local", "0"),
];

/// The ruleset that installs the table for `ports` (replacing it if present),
/// or removes it when `ports` is empty. One `nft --file` transaction either
/// way: creating an empty table first makes the delete valid whether or not
/// the table exists.
fn render(ports: &BTreeSet<String>) -> String {
    let mut text = String::new();
    for family in ["inet", "arp"] {
        text.push_str(&format!(
            "table {family} {TABLE} {{}}\ndelete table {family} {TABLE}\n"
        ));
    }
    if ports.is_empty() {
        return text;
    }
    let set = ports
        .iter()
        .map(|p| format!("\"{p}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let chain = |name: &str, hook: &str, dir: &str| {
        format!(
            " chain {name} {{\n  type filter hook {hook} priority {PRIORITY}; policy accept;\n  \
             {dir} {{ {set} }} counter drop\n }}\n"
        )
    };
    text.push_str(&format!(
        "table inet {TABLE} {{\n comment \"Sentinel: SPB ports carry bridged frames only\"\n"
    ));
    text.push_str(&chain("input", "input", "iifname"));
    text.push_str(&chain("forward_in", "forward", "iifname"));
    text.push_str(&chain("forward_out", "forward", "oifname"));
    text.push_str(&chain("output", "output", "oifname"));
    text.push_str("}\n");
    text.push_str(&format!(
        "table arp {TABLE} {{\n comment \"Sentinel: SPB ports carry bridged frames only\"\n"
    ));
    text.push_str(&chain("input", "input", "iifname"));
    text.push_str(&chain("output", "output", "oifname"));
    text.push_str("}\n");
    text
}

/// Names go into the ruleset quoted; a port name is a kernel interface name,
/// and nothing else is let into the file.
fn check_names(ports: &BTreeSet<String>) -> Result<()> {
    for p in ports {
        ensure!(
            !p.is_empty()
                && p.len() < 16
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
            "protocols spb: {p:?} is not an interface name"
        );
    }
    Ok(())
}

/// Put the table in place for the configured SPB ports, or take it away when
/// there are none. Runs before the links are configured, so a new SPB port is
/// closed before it comes up; a failure fails the apply rather than leaving
/// a port open.
pub(crate) fn apply(a: &Appliance) -> Result<()> {
    let ports = ports(a);
    let installed = Path::new(RULES).exists();
    if ports.is_empty() && !installed {
        return Ok(());
    }
    check_names(&ports)?;
    let rules = render(&ports);
    system::install_config_file(Path::new(RULES), &rules)?;
    let output = system::escalated_output("nft", &["--file", RULES])?;
    ensure!(
        output.status.success(),
        "closing the SPB ports to the host failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    if ports.is_empty() {
        system::remove_file(Path::new(RULES))?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "spb_isolation_tests.rs"]
mod tests;
