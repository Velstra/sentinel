//! What a write of the firewall's runtime file filled its groups with.
//!
//! DNS, feed and VPN user groups are names in the saved configuration and
//! addresses in the file the agent reads. The boot verdict compares the two, and
//! it must not look the names up itself: an answer that changed since would make
//! a healthy box fail. So the runtime file says, in a comment the agent skips,
//! which addresses it was rendered with. A rollback that puts an older file back
//! puts back its groups with it.

use std::collections::BTreeMap;

use anyhow::{Context, Result};

use crate::config::Appliance;

const MARK: &str = "# filled groups: ";

/// The addresses of each group that is filled at run time; `None` for one that
/// got none and is as the configuration has it.
type Filled = BTreeMap<String, Option<Vec<String>>>;

/// Render the runtime file for `resolved`, whose groups are filled already.
pub(crate) fn render(resolved: &Appliance) -> Result<String> {
    let rendered = crate::compile::compile(resolved)
        .to_toml()
        .context("compiling firewall config")?;
    let group = &resolved.firewall.group;
    let names = group.domain.keys().chain(group.feed.keys());
    let filled: Filled = names
        .chain(group.user.keys())
        .map(|name| (name.clone(), group.address.get(name).cloned()))
        .collect();
    if filled.is_empty() {
        return Ok(rendered);
    }
    let filled = serde_json::to_string(&filled)?;
    Ok(format!("{MARK}{filled}\n{rendered}"))
}

/// Render `saved` with the groups that `runtime` was rendered with.
pub(crate) fn render_like(saved: &Appliance, runtime: &str) -> Result<String> {
    let filled: Filled = match runtime.lines().find_map(|l| l.strip_prefix(MARK)) {
        Some(json) => serde_json::from_str(json).context("reading the groups of the runtime")?,
        None => Filled::new(),
    };
    let mut resolved = saved.clone();
    let group = &mut resolved.firewall.group;
    for (name, addresses) in filled {
        let known = group.domain.contains_key(&name)
            || group.feed.contains_key(&name)
            || group.user.contains_key(&name);
        if let (true, Some(addresses)) = (known, addresses) {
            group.address.insert(name, addresses);
        }
    }
    render(&resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAVED: &str = r#"
[system]
hostname = "edge"
[[interface]]
name = "eth1"
zone = "lan"
address = "192.0.2.1/24"
[firewall.group.domain]
trackers = ["tracker.example.com"]
[firewall.group.feed]
bad = ["https://feeds.example.com/bad.txt"]
[firewall.group.user]
staff = ["alice"]
[[rule]]
name = "no-trackers"
from = "lan"
action = "drop"
proto = "tcp"
port = 443
destination_group = "trackers"
[[rule]]
name = "no-bad"
from = "lan"
action = "drop"
proto = "tcp"
port = 25
source_group = "bad"
[[rule]]
name = "staff-ssh"
from = "lan"
action = "accept"
proto = "tcp"
port = 22
source_group = "staff"
"#;

    fn filled(groups: &[(&str, &str)]) -> Appliance {
        let mut a = Appliance::from_toml(SAVED).expect("valid");
        for (name, address) in groups {
            let address = vec![address.to_string()];
            a.firewall.group.address.insert(name.to_string(), address);
        }
        a
    }

    #[test]
    fn the_saved_file_renders_like_the_runtime_whatever_the_groups_held() {
        let saved = Appliance::from_toml(SAVED).unwrap();
        let every = [
            ("trackers", "198.51.100.7/32"),
            ("bad", "203.0.113.0/24"),
            ("staff", "10.9.0.2/32"),
        ];
        let plain = crate::compile::compile(&saved).to_toml().unwrap();
        for groups in [&every[..], &every[..1], &every[1..2], &every[2..], &[]] {
            let runtime = render(&filled(groups)).unwrap();
            assert_eq!(render_like(&saved, &runtime).unwrap(), runtime);
            for (_, address) in groups {
                assert!(!plain.contains(address) && runtime.contains(address));
            }
            // The agent reads the file as if the comment were not there.
            let rules = crate::compile::compile(&filled(groups)).to_toml().unwrap();
            let read = |text: &str| toml::from_str::<toml::Value>(text).unwrap();
            assert_eq!(read(&runtime), read(&rules));
        }
    }

    #[test]
    fn rules_that_differ_still_differ() {
        let runtime = render(&filled(&[("trackers", "198.51.100.7/32")])).unwrap();
        let edited = SAVED.replacen("port = 443", "port = 8443", 1);
        let saved = Appliance::from_toml(&edited).unwrap();
        assert_ne!(render_like(&saved, &runtime).unwrap(), runtime);
        // An address in the rules that the group was not filled with.
        let saved = Appliance::from_toml(SAVED).unwrap();
        let (comment, rules) = runtime.split_once('\n').unwrap();
        let other = rules.replace("198.51.100.7/32", "198.51.100.8/32");
        assert_ne!(other, rules);
        let tampered = format!("{comment}\n{other}");
        assert_ne!(render_like(&saved, &tampered).unwrap(), tampered);
    }

    #[test]
    fn a_box_without_such_groups_gets_the_same_file_as_before() {
        let text =
            "[system]\nhostname = \"edge\"\n[firewall.group.address]\na = [\"10.0.0.0/8\"]\n";
        let a = Appliance::from_toml(text).unwrap();
        let plain = crate::compile::compile(&a).to_toml().unwrap();
        assert_eq!(render(&a).unwrap(), plain);
        assert_eq!(render_like(&a, &plain).unwrap(), plain);
    }
}
