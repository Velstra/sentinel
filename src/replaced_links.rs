//! Links that a commit makes anew under the feet of the routing daemon.
//!
//! networkd changes neither the id of a VLAN nor the options of a bond, bridge or tunnel,
//! so such a link is deleted and created again under its name (see `network_reconcile`).
//! The routing daemon looks for the interfaces of a protocol when it starts. Its
//! configuration does not change here, so it has to be told: OSPF and others stay on the
//! link that is gone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// The index of every link. It differs between two links that had the same name.
pub(crate) type Links = BTreeMap<String, u32>;

pub(crate) fn links() -> Result<Links> {
    links_in(Path::new("/sys/class/net")).context("listing the network interfaces")
}

fn links_in(dir: &Path) -> std::io::Result<Links> {
    let mut links = Links::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        // Not every entry is a link, and one may go while we read.
        if let Ok(index) = std::fs::read_to_string(entry.path().join("ifindex"))
            && let Ok(index) = index.trim().parse()
        {
            links.insert(entry.file_name().to_string_lossy().into_owned(), index);
        }
    }
    Ok(links)
}

/// The links that a protocol of the routing `config` names and that are not those of
/// `before`: made anew, or new.
pub(crate) fn of_routing(config: &[u8], before: &Links, now: &Links) -> Vec<String> {
    let config: toml::Table = toml::from_str(&String::from_utf8_lossy(config)).unwrap_or_default();
    let mut named = BTreeSet::new();
    // The daemon follows the kernel for static routes itself.
    let protocols = config.iter().filter(|(section, _)| *section != "static");
    protocols.for_each(|(_, section)| collect_names(section, &mut named));
    let replaced = |name: &&str| now.contains_key(*name) && before.get(*name) != now.get(*name);
    let named = named.into_iter().filter(replaced);
    named.map(str::to_string).collect()
}

/// Every text in `value`. One that is no name of a link does no harm.
fn collect_names<'a>(value: &'a toml::Value, names: &mut BTreeSet<&'a str>) {
    match value {
        toml::Value::String(text) => {
            // A link-local neighbour names its link after the address: `fe80::1%wan0`.
            names.insert(text.rsplit_once('%').map_or(text, |(_, link)| link));
        }
        toml::Value::Array(values) => values.iter().for_each(|v| collect_names(v, names)),
        toml::Value::Table(table) => table.values().for_each(|v| collect_names(v, names)),
        _ => {}
    }
}

/// How long a commit waits for the addresses of a new link.
const SET_UP_TIMEOUT: Duration = Duration::from_secs(10);

/// Wait until networkd has set up the links `names`. A zoned link stays down until the
/// data plane has hooked it and gets its addresses only then, and OSPF leaves out for good
/// an interface that has none when the daemon starts.
pub(crate) fn wait_until_set_up(names: &[String]) {
    let deadline = Instant::now() + SET_UP_TIMEOUT;
    for name in names {
        while !is_set_up(&networkd_status(name)) {
            if Instant::now() >= deadline {
                let line = format!(
                    "{name} has no carrier or no address yet: a routing protocol may leave it \
                     out until routing is restarted"
                );
                eprintln!("{} {line}", crate::ui::yellow("warning:"));
                crate::journal::note(crate::journal::Severity::Error, "sentinel-commit", &line);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// What networkd says about a link, as JSON; nothing if it does not answer.
fn networkd_status(name: &str) -> Vec<u8> {
    std::process::Command::new(crate::system::bin("networkctl"))
        .args(["--json=short", "status", name])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map(|output| output.stdout)
        .unwrap_or_default()
}

/// Whether networkd is through with a link. One that it does not manage never gets further.
fn is_set_up(status: &[u8]) -> bool {
    let status: serde_json::Value = serde_json::from_slice(status).unwrap_or_default();
    matches!(
        status["AdministrativeState"].as_str(),
        Some("configured" | "unmanaged")
    )
}

/// Say why routing starts anew: every adjacency and session is gone for a moment.
pub(crate) fn announce(names: &[String]) {
    let line = format!(
        "routing is restarted because a link was made anew ({}): neighbours and sessions \
         come back in a moment",
        names.join(", ")
    );
    eprintln!("{} {line}", crate::ui::yellow("note:"));
    crate::journal::note(crate::journal::Severity::Info, "sentinel-commit", &line);
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &[u8] = br#"
        router-id = "192.0.2.2"
        [[static]]
        prefix = "10.1.0.0/16"
        dev = "wan0"
        [ospf]
        enabled = true
        [[ospf.interface]]
        name = "tenant0"
        [rip]
        interfaces = ["lan0"]
        [[bgp.neighbor]]
        address = "fe80::1%tun0"
    "#;

    fn links(links: &[(&str, u32)]) -> Links {
        let owned = links.iter().map(|(name, index)| (name.to_string(), *index));
        owned.collect()
    }

    #[test]
    fn a_link_that_a_protocol_uses_is_found_by_its_new_index() {
        let before = links(&[("tenant0", 4), ("lan0", 5), ("tun0", 6), ("wan0", 7)]);
        assert!(of_routing(CONFIG, &before, &before).is_empty());
        for (name, is_found) in [
            ("tenant0", true),
            ("lan0", true),
            ("tun0", true),
            // Only a static route uses it.
            ("wan0", false),
            // Nothing does.
            ("guest0", false),
        ] {
            let mut now = before.clone();
            now.insert(name.into(), 9);
            let expected: Vec<&str> = is_found.then_some(name).into_iter().collect();
            assert_eq!(of_routing(CONFIG, &before, &now), expected);
        }
    }

    #[test]
    fn a_link_that_is_gone_is_nothing_to_restart_for_but_one_that_came_is() {
        let (without, with) = (links(&[("lan0", 5)]), links(&[("lan0", 5), ("tenant0", 4)]));
        assert!(of_routing(CONFIG, &with, &without).is_empty());
        assert_eq!(of_routing(CONFIG, &without, &with), ["tenant0"]);
    }

    #[test]
    fn a_link_is_set_up_when_networkd_is_through_with_it() {
        for (state, expected) in [
            ("pending", false),
            ("configuring", false),
            ("configured", true),
            ("unmanaged", true),
        ] {
            let status = format!(r#"{{"Index":4,"AdministrativeState":"{state}"}}"#);
            assert_eq!(is_set_up(status.as_bytes()), expected, "{state}");
        }
        assert!(!is_set_up(b""), "no answer is no yes");
    }

    #[test]
    fn only_entries_with_an_index_are_links() {
        let dir = std::env::temp_dir().join(format!("sentinel-links-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("lan0")).unwrap();
        std::fs::write(dir.join("lan0/ifindex"), "5\n").unwrap();
        std::fs::write(dir.join("bonding_masters"), "bond0\n").unwrap();
        let found = links_in(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found.unwrap(), links(&[("lan0", 5)]));
        assert!(
            links_in(&dir).is_err(),
            "an unreadable list is not an empty one"
        );
    }
}
