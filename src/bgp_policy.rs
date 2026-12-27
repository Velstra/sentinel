//! What an eBGP neighbour without a route policy does not exchange (RFC 8212).
//!
//! With `ebgp-require-policy` the routing daemon takes no route of any address
//! family from an external neighbour without an import policy, and sends none
//! without an export policy. Few expect that of the families that a route-map
//! does not match, so `commit` names them.

use crate::config::{Appliance, Bgp, BgpNeighbor};

/// One warning per external neighbour that carries further address families and
/// lacks a policy in a direction.
pub(crate) fn warnings(appliance: &Appliance) -> Vec<String> {
    let Some(bgp) = &appliance.protocols.bgp else {
        return Vec::new();
    };
    if !bgp.ebgp_require_policy {
        return Vec::new();
    }
    bgp.neighbors
        .iter()
        .filter(|n| !n.shutdown && is_external(bgp, n))
        .filter_map(warning)
        .collect()
}

/// Whether the routing daemon treats `n` as eBGP: another AS than the one of the
/// session, and no member of the same confederation (RFC 5065).
fn is_external(bgp: &Bgp, n: &BgpNeighbor) -> bool {
    n.remote_as != n.local_as.unwrap_or(bgp.local_as)
        && !bgp.confederation_members.contains(&n.remote_as)
}

fn warning(n: &BgpNeighbor) -> Option<String> {
    let families: Vec<&str> = [
        (n.evpn, "EVPN"),
        (n.flowspec, "FlowSpec"),
        (n.srpolicy, "SR Policy"),
        (n.link_state, "BGP-LS"),
    ]
    .into_iter()
    .filter_map(|(carried, name)| carried.then_some(name))
    .collect();
    let what = match families.as_slice() {
        [] => return None,
        [one] => (*one).to_owned(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    };
    let (effect, missing): (_, &[&str]) = match (&n.import, &n.export) {
        (Some(_), Some(_)) => return None,
        (None, Some(_)) => ("takes no", &["import"]),
        (Some(_), None) => ("sends no", &["export"]),
        (None, None) => ("neither takes nor sends", &["import", "export"]),
    };
    let path = format!("protocols bgp neighbor {}", n.address);
    let commands = missing
        .iter()
        .map(|direction| format!("`set {path} {direction} <route-map>`"));
    Some(format!(
        "{path}: with ebgp-require-policy, this box {effect} {what} routes on this session, \
         because it has no {} policy: {}. A route-map matches unicast routes only: one with \
         `default deny` and no rule keeps those out and lets the other families pass",
        missing.join(" or "),
        commands.collect::<Vec<_>>().join(" and "),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVPN: &str = "evpn = true\n";

    /// What commit says about one neighbour of AS 65001.
    fn said(bgp: &str, remote_as: u32, neighbor: &str) -> Vec<String> {
        let text = format!(
            "[system]\nhostname = \"r1\"\n\
             [[policy.route-map]]\nname = \"none\"\ndefault = \"reject\"\n\
             [protocols]\nrouter-id = \"10.0.0.1\"\n\
             [protocols.bgp]\nlocal-as = 65001\n{bgp}\
             [[protocols.bgp.neighbor]]\naddress = \"192.0.2.2\"\nremote-as = {remote_as}\n{neighbor}"
        );
        let a = Appliance::from_toml(&text).unwrap();
        a.validate().unwrap();
        let ours = warnings(&a);
        let all = a.warnings();
        assert!(
            ours.iter().all(|w| all.contains(w)),
            "commit does not say it"
        );
        ours
    }

    const REQUIRED: &str = "ebgp-require-policy = true\n";
    const BOTH: &str = "import = \"none\"\nexport = \"none\"\n";

    #[test]
    fn a_neighbour_without_a_policy_is_named_with_what_it_does_not_exchange() {
        for (setting, family) in [
            ("evpn", "EVPN"),
            ("flowspec", "FlowSpec"),
            ("srpolicy", "SR Policy"),
            ("link-state", "BGP-LS"),
        ] {
            let said = said(REQUIRED, 65002, &format!("{setting} = true\n"));
            let [warning] = said.as_slice() else {
                panic!("{setting}: {said:?}");
            };
            assert!(warning.contains("192.0.2.2"), "{warning}");
            assert!(warning.contains(family), "{warning}");
        }
        let all = "evpn = true\nflowspec = true\nsrpolicy = true\nlink-state = true\n";
        let warning = &said(REQUIRED, 65002, all)[0];
        assert!(
            warning.contains("EVPN, FlowSpec, SR Policy and BGP-LS"),
            "{warning}"
        );
    }

    #[test]
    fn the_direction_that_lacks_a_policy_is_named() {
        for (policy, taken, sent) in [
            ("", false, false),
            ("import = \"none\"\n", true, false),
            ("export = \"none\"\n", false, true),
        ] {
            let warning = &said(REQUIRED, 65002, &format!("{EVPN}{policy}"))[0];
            assert_eq!(
                warning.contains("neighbor 192.0.2.2 import"),
                !taken,
                "{warning}"
            );
            assert_eq!(
                warning.contains("neighbor 192.0.2.2 export"),
                !sent,
                "{warning}"
            );
        }
    }

    #[test]
    fn nothing_is_said_where_the_routes_pass() {
        let confederation =
            format!("{REQUIRED}confederation-id = 65000\nconfederation-members = [65002]\n");
        for (bgp, remote_as, neighbor) in [
            // Not required, a policy in both directions, and no further family.
            ("", 65002, EVPN.to_owned()),
            (REQUIRED, 65002, format!("{EVPN}{BOTH}")),
            (REQUIRED, 65002, String::new()),
            // Not external: the same AS, also by `local-as`, and the same confederation.
            (REQUIRED, 65001, EVPN.to_owned()),
            (REQUIRED, 65002, format!("{EVPN}local-as = 65002\n")),
            (confederation.as_str(), 65002, EVPN.to_owned()),
            // It exchanges nothing at all.
            (REQUIRED, 65002, format!("{EVPN}shutdown = true\n")),
        ] {
            let said = said(bgp, remote_as, &neighbor);
            assert!(said.is_empty(), "{bgp} {remote_as} {neighbor}: {said:?}");
        }
    }

    #[test]
    fn an_own_as_that_makes_a_neighbour_external_counts() {
        assert_eq!(
            said(REQUIRED, 65001, &format!("{EVPN}local-as = 65009\n")).len(),
            1
        );
    }
}
