//! Whether a port rule's `to <zone>` can be compiled without admitting more
//! than it says (audit 2026-11-27, P0-2).
//!
//! The data plane matches one address end per rule, and it has no notion of
//! the zone a packet will leave through. So `to <zone>` is compiled as a
//! destination match on the zone's *static* subnets (or, for a local zone, on
//! this box's own addresses). Two situations make the compiled rule **wider**
//! than written: the rule also binds its source, so the destination end is
//! taken and `to` is dropped; or the zone has no static subnet at all, so the
//! destination becomes "any". An `accept` then admits toward every zone — the
//! DMZ reaching the LAN — and is refused here. A widened `drop`/`reject` denies
//! more than written, the closed side.
//!
//! The opposite error, a `to` that compiles **narrower** than meant (a zone's
//! segment only, not the networks routed behind it, and on a static uplink not
//! the Internet), is closed for an accept, which merely admits less; it is the
//! subject of [`super::destination_zone_warnings`]. For a deny it is open, and
//! `admission` already refuses every new or changed drop/reject toward a
//! non-local zone at commit for exactly that reason.
//!
//! Everything here reads the same model the compiler does
//! ([`super::zone_destination_prefixes`], [`super::is_local_zone`]), so the
//! verdict is about the rule that is actually installed.

use crate::config::{Action, Appliance, Rule};

/// How far a compiled `to <zone>` reaches compared with what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reach {
    /// No `to`, a rule that is not a port rule, or a zone matched by its
    /// subnets (or, for a local zone, by this box's addresses).
    AsWritten,
    /// The rule binds its source (`source` / `source-group`, named here), so
    /// `to` is not compiled at all and the rule applies toward every zone.
    SourceBound(&'static str),
    /// The zone has no statically addressed interface, so the destination is
    /// "any" and the rule applies toward every zone.
    NoStaticSubnet,
}

/// The verdict for `rule`'s `to`.
pub(crate) fn reach(appliance: &Appliance, rule: &Rule) -> Reach {
    let Some(zone) = rule.to.as_deref() else {
        return Reach::AsWritten;
    };
    if !rule.is_port_rule() {
        return Reach::AsWritten;
    }
    if rule.source_group.is_some() {
        return Reach::SourceBound("source-group");
    }
    if rule.source.is_some() {
        return Reach::SourceBound("source");
    }
    if super::is_local_zone(appliance, zone) {
        return Reach::AsWritten;
    }
    if super::zone_destination_prefixes(appliance, zone).is_empty() {
        return Reach::NoStaticSubnet;
    }
    Reach::AsWritten
}

/// The refusal for an enabled accept whose `to` would compile wider than
/// written, or `None`. One sentence for the operator, saying what to write
/// instead.
pub(crate) fn refusal(appliance: &Appliance, rule: &Rule) -> Option<String> {
    if rule.disabled {
        return None;
    }
    let to = rule.to.as_deref()?;
    let name = &rule.name;
    let from = &rule.from;
    match (rule.action, reach(appliance, rule)) {
        (Action::Accept, Reach::SourceBound(field)) if super::is_local_zone(appliance, to) => {
            Some(format!(
                "rule {name:?}: `to {to}` cannot be enforced together with `{field}` — a rule \
                 matches one address end, so this accept would admit that source toward EVERY \
                 zone, not only this appliance. Drop `{field}` to admit all of zone {from:?} to \
                 this appliance, or drop `to` to admit that source everywhere on purpose"
            ))
        }
        (Action::Accept, Reach::SourceBound(field)) => Some(format!(
            "rule {name:?}: `to {to}` cannot be enforced together with `{field}` — a rule \
             matches one address end, so this accept would admit that source toward EVERY \
             zone, not only {to:?}. Drop `{field}` to admit all of zone {from:?} toward {to:?}'s \
             subnets, or drop `to` to admit that source toward every zone on purpose"
        )),
        (Action::Accept, Reach::NoStaticSubnet) => Some(format!(
            "rule {name:?}: `to {to}` cannot be enforced — zone {to:?} has no statically \
             addressed interface (DHCP, PPPoE or none), so there is no subnet to match and this \
             accept would admit zone {from:?} toward EVERY zone. Name the networks with \
             `destination` or `destination-group`, or drop `to` to admit toward every zone and \
             add a drop rule for the same port whose `destination` is each subnet that must stay \
             closed (the more specific destination wins)"
        )),
        _ => None,
    }
}
