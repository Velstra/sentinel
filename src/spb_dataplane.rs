//! Shortest Path Bridging on the data plane: where customers meet the bridge,
//! and the agent's `[spb]` table.
//!
//! The routing daemon computes the forwarding database from `protocols spb`
//! and streams it (`monitor spb`); the agent programs its bridging classifier
//! from that stream. What the daemon cannot know is which customer port joins
//! which service. That is an attachment:
//!
//! ```text
//! set protocols spb service 10000 attachment eth3            # the whole port
//! set protocols spb service 20000 attachment eth3 vid 300    # one VLAN on it
//! set protocols spb bvid 100 attachment eth4                 # an SPBV edge
//! ```
//!
//! renders, next to the daemon's `[spb]`, the agent's:
//!
//! ```toml
//! [spb]
//! nni = ["eth1", "eth2"]
//! wren_socket = "/run/wren/wren.sock"
//! [[spb.service]]
//! isid = 10000
//! bvid = 4051
//! interface = "eth3"
//! ```
//!
//! The agent refuses a table it does not know, so an image whose data plane
//! predates SPB renders none and refuses attachments at commit; the bridge's
//! control plane still runs there.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use serde::Serialize;

use crate::config::{Appliance, Spb, SpbAttachment};

/// What the image's wrapper says the data plane it ships supports, as
/// space-separated words. Set from the pinned agent's source; unset off the
/// appliance, where nothing is known and nothing is refused.
const DATAPLANE_FEATURES: &str = "SENTINEL_VELSTRA_FEATURES";

/// How many attachments one I-SID or Base VID may have on one bridge: the
/// width of the data plane's per-service egress set.
const MAX_LOCAL: usize = 8;

/// How many SPB ports, backbone and customer, and how many attachments the
/// data plane's port and attachment maps hold.
const MAX_PORTS: usize = 512;
const MAX_ATTACHMENTS: usize = 4096;

/// The ranges the data plane's table sizes may be set in: large enough for
/// any SPB region, small enough that a typo cannot ask the kernel for
/// gigabytes (the learned MAC table is preallocated).
const MAX_FDB_ENTRIES: u32 = 1 << 20;
const MAX_LEARNED_MACS: u32 = 1 << 18;

/// The highest VID a customer VLAN can carry.
const MAX_VID: u16 = 4094;

/// What an SPBM backbone frame adds to the customer frame: the B-MAC pair,
/// the B-TAG and the I-TAG (IEEE 802.1ah).
const SPBM_OVERHEAD: u32 = 22;

/// What an SPBV backbone frame adds: the SPVID tag.
const SPBV_OVERHEAD: u32 = 4;

/// The MTU a port has when the configuration names none.
const DEFAULT_MTU: u32 = 1500;

/// The agent's `[spb]` table.
#[derive(Debug, Serialize)]
pub(crate) struct SpbOut {
    nni: Vec<String>,
    wren_socket: &'static str,
    #[serde(rename = "service", skip_serializing_if = "Vec::is_empty")]
    services: Vec<ServiceOut>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    spbv: Vec<SpbvEdgeOut>,
    // Only when set, so a section without them suits every agent with SPB.
    #[serde(skip_serializing_if = "Option::is_none")]
    unicast_entries: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    multicast_entries: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    learned_macs: Option<u32>,
}

#[derive(Debug, Serialize)]
struct ServiceOut {
    isid: u32,
    bvid: u16,
    interface: String,
    vid: u16,
}

#[derive(Debug, Serialize)]
struct SpbvEdgeOut {
    base_vid: u16,
    interface: String,
    vid: u16,
}

/// Whether the data plane forwards SPB, from the wrapper's feature list.
/// `None` (no wrapper) is taken as yes, as everything else off the appliance.
fn supported(features: Option<&str>) -> bool {
    features.is_none_or(|list| list.split_whitespace().any(|w| w == "spb"))
}

fn dataplane_supported() -> bool {
    supported(
        crate::spb::features(
            option_env!("SENTINEL_BUILD_VELSTRA_FEATURES"),
            DATAPLANE_FEATURES,
        )
        .as_deref(),
    )
}

/// Every attachment of the section, with what it attaches to.
fn attachments(spb: &Spb) -> impl Iterator<Item = (String, &SpbAttachment)> {
    let services = spb.services.iter().flat_map(|s| {
        s.attachments
            .iter()
            .map(move |a| (format!("service {}", s.isid), a))
    });
    let edges = spb.bvids.iter().flat_map(|b| {
        b.attachments
            .iter()
            .map(move |a| (format!("bvid {}", b.vid), a))
    });
    services.chain(edges)
}

/// Refuse what the agent would refuse, at commit, under the CLI's names.
/// Called by [`crate::spb::validate`] once the section itself is sound.
pub(crate) fn validate(a: &Appliance, spb: &Spb) -> Result<()> {
    check_ports(a, spb.interfaces.iter().map(|p| p.name.as_str()))?;
    check_firewall_port(a)?;
    let sizes = check_table_sizes(spb)?;
    let any = attachments(spb).next().map(|_| "attachment").or(sizes);
    if let Some(what) = any
        && !dataplane_supported()
    {
        bail!(
            "protocols spb {what}: the data plane in this image does not forward shortest path \
             bridging yet; an image with a newer agent is needed (the bridge's control plane runs \
             without attachments)"
        );
    }
    let nni: BTreeSet<&str> = spb.interfaces.iter().map(|p| p.name.as_str()).collect();
    let mut taken: BTreeMap<(&str, u16), String> = BTreeMap::new();
    for (owner, att) in attachments(spb) {
        let name = att.interface.as_str();
        let what = format!("protocols spb {owner} attachment {name}");
        if !a.interfaces.iter().any(|i| i.name == name) {
            bail!("{what}: not a declared interface — add `interface {name}` first");
        }
        if nni.contains(name) {
            bail!(
                "{what}: {name} is a network-to-network port (`protocols spb interface`); a \
                 customer port is a different port"
            );
        }
        let vid = att.vid.unwrap_or(0);
        if vid > MAX_VID {
            bail!("{what} vid {vid}: not a usable VID (1–{MAX_VID}, or none for the whole port)");
        }
        if let Some(first) = taken.insert((name, vid), owner.clone()) {
            let on = match vid {
                0 => "without a VLAN".to_string(),
                v => format!("on VLAN {v}"),
            };
            bail!("{what}: {name} {on} already joins {first}; a frame can enter one service");
        }
    }
    check_ports(a, taken.keys().map(|(name, _)| *name))?;
    if taken.len() > MAX_ATTACHMENTS {
        bail!(
            "protocols spb: {} attachments; a bridge holds at most {MAX_ATTACHMENTS}",
            taken.len()
        );
    }
    let ports: BTreeSet<&str> = nni
        .iter()
        .copied()
        .chain(taken.keys().map(|(name, _)| *name))
        .collect();
    if ports.len() > MAX_PORTS {
        bail!(
            "protocols spb: {} ports, backbone and customer; a bridge holds at most {MAX_PORTS}",
            ports.len()
        );
    }
    if dataplane_supported() {
        check_backbone_mtu(a, spb)?;
    }
    for s in &spb.services {
        if s.attachments.len() > MAX_LOCAL {
            bail!(
                "protocols spb service {}: at most {MAX_LOCAL} attachments on one bridge",
                s.isid
            );
        }
    }
    for b in &spb.bvids {
        if b.attachments.is_empty() {
            continue;
        }
        if b.mode.as_deref() != Some("spbv") {
            bail!(
                "protocols spb bvid {} attachment: only an spbv Base VID has edge ports; an SPBM \
                 customer joins a `protocols spb service`",
                b.vid
            );
        }
        if b.attachments.len() > MAX_LOCAL {
            bail!(
                "protocols spb bvid {}: at most {MAX_LOCAL} attachments on one bridge",
                b.vid
            );
        }
    }
    Ok(())
}

/// The data plane's table sizes in range; the first one set, if any, named
/// for the refusal on an image whose agent has no SPB.
fn check_table_sizes(spb: &Spb) -> Result<Option<&'static str>> {
    let sizes = [
        ("unicast-entries", spb.unicast_entries, MAX_FDB_ENTRIES),
        ("multicast-entries", spb.multicast_entries, MAX_FDB_ENTRIES),
        ("learned-macs", spb.learned_macs, MAX_LEARNED_MACS),
    ];
    let mut first = None;
    for (key, value, max) in sizes {
        let Some(value) = value else { continue };
        if !(1..=max).contains(&value) {
            bail!("protocols spb {key} {value} is out of range (1–{max})");
        }
        first = first.or(Some(key));
    }
    Ok(first)
}

/// A backbone port carries the customer frame plus the backbone header, so
/// its MTU must exceed the largest customer port's (1500 unless one says
/// otherwise; a transit bridge sees no customer port and assumes 1500) by the
/// header. Without it the data plane drops every full-size frame.
fn check_backbone_mtu(a: &Appliance, spb: &Spb) -> Result<()> {
    let mode = |m: &str| spb.bvids.iter().any(|b| b.mode.as_deref() == Some(m));
    let overhead = match (mode("spbm"), mode("spbv")) {
        (true, _) => SPBM_OVERHEAD,
        (false, true) => SPBV_OVERHEAD,
        (false, false) => return Ok(()),
    };
    let mtu_of = |name: &str| {
        a.interfaces
            .iter()
            .find(|i| i.name == name)
            .and_then(|i| i.mtu)
            .map_or(DEFAULT_MTU, u32::from)
    };
    let customer = attachments(spb)
        .map(|(_, att)| mtu_of(&att.interface))
        .fold(DEFAULT_MTU, u32::max);
    let need = customer + overhead;
    for port in &spb.interfaces {
        let have = mtu_of(&port.name);
        if have < need {
            bail!(
                "protocols spb interface {name}: MTU {have} leaves no room for the {overhead}-byte \
                 backbone header around {customer}-byte customer frames — `set interface {name} \
                 mtu {need}`",
                name = port.name
            );
        }
    }
    Ok(())
}

/// Each SPB port, by [`crate::spb_isolation::check_port`]: no zone, no
/// layer-3 setting, nothing stacked on it.
fn check_ports<'a>(a: &Appliance, ports: impl Iterator<Item = &'a str>) -> Result<()> {
    ports
        .into_iter()
        .try_for_each(|name| crate::spb_isolation::check_port(a, name))
}

/// The agent runs only with a zoned link to attach its firewall to. Without
/// one it falls back to the image's build-time choice, which may well be an
/// SPB port — and an SPB port is the one link the agent refuses to filter.
fn check_firewall_port(a: &Appliance) -> Result<()> {
    if a.interfaces.iter().any(|i| i.zone.is_some() && !i.disabled) {
        return Ok(());
    }
    bail!(
        "protocols spb: no enabled interface has a zone, and the data plane runs only with one \
         to attach its firewall to — give the management port a zone: `set interface <name> \
         zone <zone>`"
    )
}

/// Every port the data plane forwards SPB on — backbone and customer — or none
/// where it does not. Each receives frames addressed to other stations
/// (customer MACs, the far bridges' B-MACs), so it must not filter on its own.
pub(crate) fn forwarding_ports(a: &Appliance) -> std::collections::BTreeSet<String> {
    let Some(out) = compile(a) else {
        return Default::default();
    };
    let customers = out.services.into_iter().map(|s| s.interface);
    let edges = out.spbv.into_iter().map(|e| e.interface);
    out.nni.into_iter().chain(customers).chain(edges).collect()
}

/// The agent's `[spb]`, or `None` without `protocols spb` or on an image whose
/// data plane does not forward SPB. Infallible: [`validate`] has refused what
/// this would otherwise have to.
pub(crate) fn compile(a: &Appliance) -> Option<SpbOut> {
    let spb = a.protocols.spb.as_ref()?;
    if !dataplane_supported() {
        return None;
    }
    let services = spb
        .services
        .iter()
        .flat_map(|s| {
            s.attachments.iter().map(move |att| ServiceOut {
                isid: s.isid,
                bvid: s.bvid.unwrap_or_default(),
                interface: att.interface.clone(),
                vid: att.vid.unwrap_or(0),
            })
        })
        .collect();
    let spbv = spb
        .bvids
        .iter()
        .flat_map(|b| {
            b.attachments.iter().map(move |att| SpbvEdgeOut {
                base_vid: b.vid,
                interface: att.interface.clone(),
                vid: att.vid.unwrap_or(0),
            })
        })
        .collect();
    Some(SpbOut {
        nni: spb.interfaces.iter().map(|p| p.name.clone()).collect(),
        wren_socket: crate::net::WREN_SOCKET,
        services,
        spbv,
        unicast_entries: spb.unicast_entries,
        multicast_entries: spb.multicast_entries,
        learned_macs: spb.learned_macs,
    })
}

#[cfg(test)]
#[path = "spb_dataplane_tests.rs"]
mod tests;
