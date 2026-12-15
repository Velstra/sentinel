//! User groups: a firewall rule that names people instead of addresses
//! (roadmap: identity-based policy).
//!
//! A rule saying `10.9.0.0/24` says where somebody was, not who they are. When
//! addresses come from a pool, the two drift apart the moment anybody
//! reconnects — and the rule then describes whoever holds that address now.
//!
//! Like [`crate::domain`] and [`crate::feed`], the result is folded into the
//! ordinary address groups before the compiler runs, so a rule references a user
//! group through the same `source-group` / `destination-group` field and neither
//! the compiler nor the data plane needs a second concept.
//!
//! **Where identity comes from, and where it does not.** The only place this
//! appliance learns that an address belongs to a *person* is the road-warrior
//! VPN: a client authenticates with a username and is handed an address. The
//! captive portal admits by MAC and never learns a name; a host on the LAN has
//! no identity here at all. So a user group is a group of **VPN users**, and
//! saying that plainly is better than a feature that silently covers a third of
//! what its name suggests.
//!
//! **There is no cache, and that is the opposite of the feed groups on
//! purpose.** A feed's job is to block, so a stale copy is safer than an empty
//! one. A user group's job is usually to *allow*, so a stale copy would keep
//! somebody's access alive after they disconnected and their address went to
//! the next person in the pool. When the VPN cannot be asked, the group is empty
//! and says so.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};

use crate::config::Appliance;

pub mod sessions;

/// Who is connected: user name → the single-host prefixes their sessions hold.
pub type Connected = BTreeMap<String, BTreeSet<String>>;

/// Who is connected, and on which address.
///
/// Parses `occtl --json show users`. The JSON is read with the appliance's own
/// serde rather than by hand because the fields that matter — `Username` and
/// `IPv4`/`IPv6` — sit among two dozen others that change between releases.
///
/// A VPN that cannot be asked reads as nobody connected. Callers deciding
/// policy use [`query_connected`], which keeps the two apart.
pub fn connected() -> Connected {
    query_connected().unwrap_or_default()
}

/// [`connected`], with "the VPN could not be asked" kept apart from "nobody
/// is connected": the first is an error here.
pub fn query_connected() -> Result<Connected> {
    let text = crate::system::occtl_json(&["show", "users"])?;
    parse_users(&text)
}

/// Read `occtl --json show users` output.
fn parse_users(text: &str) -> Result<Connected> {
    let value: serde_json::Value =
        serde_json::from_str(text).context("occtl answered with something other than JSON")?;
    let rows = value
        .as_array()
        .context("occtl's user list is not a list")?;
    let mut out = Connected::new();
    for row in rows {
        let Some(user) = row.get("Username").and_then(|v| v.as_str()) else {
            continue;
        };
        // A session that has not authenticated yet has no name, and nothing
        // can be granted to nobody.
        if user.is_empty() {
            continue;
        }
        for key in ["IPv4", "IPv6"] {
            // occtl prints an empty string for the family a session does not
            // have, and the appliance's validators would refuse it.
            if let Some(prefix) = row.get(key).and_then(|v| v.as_str()).and_then(host_prefix) {
                out.entry(user.to_string()).or_default().insert(prefix);
            }
        }
    }
    Ok(out)
}

/// One address as a single-host prefix, which is what an address group holds,
/// or `None` for anything that is not an address.
///
/// The address is written the one canonical way, because the session table
/// ([`sessions`]) compares what ocserv's scripts report with what occtl
/// lists, and `fd00::0:7` and `fd00::7` must be the same holder.
pub(crate) fn host_prefix(addr: &str) -> Option<String> {
    if addr.contains('/') {
        return crate::config::validate_cidr_or_ip(addr)
            .is_ok()
            .then(|| addr.to_string());
    }
    match addr.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v4) => Some(format!("{v4}/32")),
        std::net::IpAddr::V6(v6) => Some(format!("{v6}/128")),
    }
}

/// Resolve every user group and return a copy of `appliance` with the results
/// merged into its address groups.
///
/// Never fails: a VPN that cannot be asked leaves its groups empty, with a
/// warning. An empty group matches nothing, which for an allow rule means the
/// access is not granted — the safe direction when identity is unknown.
pub fn with_resolved(appliance: &Appliance) -> Appliance {
    if appliance.firewall.group.user.is_empty() {
        return appliance.clone();
    }
    let live = query_connected().unwrap_or_else(|e| {
        eprintln!(
            "warning: the VPN could not be asked who is connected ({e:#}); \
             user groups match nobody until it answers"
        );
        Connected::new()
    });
    resolve(appliance, &live)
}

/// [`with_resolved`] against a given set of sessions: what an event or a
/// reconciliation decided ([`sessions`]) rather than a fresh occtl answer.
pub fn resolve(appliance: &Appliance, live: &Connected) -> Appliance {
    let mut out = appliance.clone();
    for (name, users) in &appliance.firewall.group.user {
        let mut addrs: BTreeSet<String> = BTreeSet::new();
        let mut absent = Vec::new();
        for user in users {
            match live.get(user) {
                Some(found) => addrs.extend(found.iter().cloned()),
                None => absent.push(user.as_str()),
            }
        }
        if !absent.is_empty() {
            // Not a warning about a mistake: somebody being disconnected is the
            // ordinary case. It is said because a rule that suddenly matches
            // nothing otherwise looks like a firewall fault.
            eprintln!(
                "note: user group {name:?}: not connected right now — {}",
                absent.join(", ")
            );
        }
        if addrs.is_empty() {
            continue;
        }
        out.firewall
            .group
            .address
            .entry(name.clone())
            .or_default()
            .extend(addrs);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session has one family or both, and occtl prints an empty string for
    /// the one it does not have. Letting that through would put `""` into an
    /// address group, where it becomes a rule that matches nothing and cannot be
    /// explained by looking at the configuration.
    #[test]
    fn an_address_becomes_a_single_host_prefix() {
        assert_eq!(host_prefix("10.9.0.7").as_deref(), Some("10.9.0.7/32"));
        assert_eq!(host_prefix("fd00::7").as_deref(), Some("fd00::7/128"));
        // One spelling per address, whoever reported it.
        assert_eq!(host_prefix("fd00:0::0:7").as_deref(), Some("fd00::7/128"));
        // Already a prefix: left alone.
        assert_eq!(host_prefix("10.9.0.0/24").as_deref(), Some("10.9.0.0/24"));
        // Not an address at all: nothing, rather than a group entry nobody
        // can explain.
        assert_eq!(host_prefix(""), None);
        assert_eq!(host_prefix("vpn0"), None);
    }

    /// A user group whose members are all disconnected contributes nothing — and
    /// nothing is the right answer. Carrying yesterday's addresses would keep
    /// access alive for whoever holds them now.
    #[test]
    fn a_group_of_nobody_contributes_nothing() {
        let appliance = Appliance::from_toml(
            "[system]\nhostname = \"fw\"\n\
             [firewall.group.user]\nadmins = [\"alice\"]\n",
        )
        .expect("parses");
        // No VPN is running in a unit test, so `connected()` is empty.
        let out = with_resolved(&appliance);
        assert!(
            !out.firewall.group.address.contains_key("admins"),
            "a group of disconnected users must not appear as an address group"
        );
    }

    /// A configuration with no user group is returned untouched — the resolver
    /// must not cost anything on a box that does not use it.
    #[test]
    fn a_box_without_user_groups_is_left_alone() {
        let appliance = Appliance::from_toml("[system]\nhostname = \"fw\"\n").expect("parses");
        let out = with_resolved(&appliance);
        assert!(out.firewall.group.address.is_empty());
    }

    fn admins_appliance() -> Appliance {
        Appliance::from_toml(
            "[system]\nhostname = \"fw\"\n\
             [firewall.group.user]\nadmins = [\"alice\"]\n",
        )
        .expect("parses")
    }

    fn sessions(pairs: &[(&str, &str)]) -> Connected {
        let mut out = Connected::new();
        for (user, addr) in pairs {
            out.entry((*user).to_string())
                .or_default()
                .insert(host_prefix(addr).expect("an address"));
        }
        out
    }

    /// A member's session becomes the group's address, and only a member's.
    #[test]
    fn a_connected_member_is_resolved_into_the_group() {
        let out = resolve(
            &admins_appliance(),
            &sessions(&[("alice", "10.99.0.2"), ("bob", "10.99.0.3")]),
        );
        let group = out.firewall.group.address.get("admins").expect("resolved");
        assert_eq!(group.iter().collect::<Vec<_>>(), ["10.99.0.2/32"]);
    }

    /// The address Alice held now belongs to Bob, who is in no group: the rule
    /// written for Alice must not follow her old address to him.
    #[test]
    fn a_reused_address_is_not_granted_to_its_new_holder() {
        let out = resolve(&admins_appliance(), &sessions(&[("bob", "10.99.0.2")]));
        assert!(
            !out.firewall.group.address.contains_key("admins"),
            "Bob inherited Alice's grant: {:?}",
            out.firewall.group.address
        );
    }

    /// occtl's own output, trimmed: sessions without a name or address
    /// contribute nothing, and both families of one session are kept.
    #[test]
    fn occtl_users_are_parsed_into_host_prefixes() {
        let text = r#"[
            {"ID": 1, "Username": "alice", "IPv4": "10.99.0.2", "IPv6": "fd00::2", "State": "connected"},
            {"ID": 2, "Username": "bob", "IPv4": "10.99.0.3", "IPv6": "", "State": "connected"},
            {"ID": 3, "Username": "", "IPv4": "", "IPv6": "", "State": "pre-auth"}
        ]"#;
        let live = parse_users(text).expect("parses");
        assert_eq!(
            live,
            sessions(&[
                ("alice", "10.99.0.2"),
                ("alice", "fd00::2"),
                ("bob", "10.99.0.3")
            ])
        );
    }

    /// An answer that is not occtl's is an error, not an empty list: the
    /// caller must be able to tell "nobody" from "could not ask".
    #[test]
    fn an_unreadable_occtl_answer_is_an_error() {
        assert!(parse_users("occtl: could not connect").is_err());
        assert!(parse_users("{\"error\": 1}").is_err());
        assert_eq!(
            parse_users("[]").expect("an empty list is an answer"),
            Connected::new()
        );
    }
}
