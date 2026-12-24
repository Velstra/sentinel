//! Keeping the VLAN tag in the frame where the data plane has to see it.
//!
//! A network card can take the 802.1Q tag off a frame and hand it over beside
//! the frame (`rxvlan`). An XDP program sees the frame only. On a parent with a
//! zone it then takes the traffic of a VLAN for the parent's own, and judges it
//! by the parent's zone before the VLAN's zone gets to it. So Sentinel switches
//! `rxvlan` off on such a card, unless the configuration switches it on.

use anyhow::{Context, Result};

use crate::config::Appliance;

/// A card whose VLAN traffic passes the data plane on a parent with a zone.
#[derive(Debug, PartialEq, Eq)]
struct Trunk<'a> {
    card: &'a str,
    /// The interface with the zone: the card, or the bond it belongs to.
    parent: &'a str,
    zone: &'a str,
    vlans: Vec<&'a str>,
    /// The configuration has `offload rxvlan true` on the card.
    wanted_on: bool,
}

impl Trunk<'_> {
    fn consequence(&self) -> String {
        format!(
            "the card takes the VLAN tags off (rxvlan), so the zone of {} ({}) judges the \
             traffic of {} before their own zone does",
            self.parent,
            self.zone,
            self.vlans.join(", ")
        )
    }
}

fn trunks(appliance: &Appliance) -> Vec<Trunk<'_>> {
    let enabled = || appliance.interfaces.iter().filter(|i| !i.disabled);
    let mut trunks = Vec::new();
    for parent in enabled() {
        let Some(zone) = parent.zone.as_deref() else {
            continue;
        };
        let vlans: Vec<&str> = enabled()
            .filter(|i| i.is_vlan() && i.parent.as_deref() == Some(&parent.name))
            .map(|i| i.name.as_str())
            .collect();
        if vlans.is_empty() {
            continue;
        }
        let cards: Vec<&str> = if parent.is_bond() {
            parent.members.iter().map(String::as_str).collect()
        } else if parent.if_type.is_none() && parent.parent.is_none() {
            vec![&parent.name]
        } else {
            continue;
        };
        trunks.extend(cards.into_iter().map(|card| {
            Trunk {
                card,
                parent: &parent.name,
                zone,
                vlans: vlans.clone(),
                wanted_on: appliance
                    .interfaces
                    .iter()
                    .any(|i| i.name == card && i.offload.get("rxvlan") == Some(&true)),
            }
        }));
    }
    trunks
}

/// What a commit says when the configuration itself keeps `rxvlan` on.
pub(crate) fn warnings(appliance: &Appliance) -> Vec<String> {
    trunks(appliance)
        .iter()
        .filter(|trunk| trunk.wanted_on)
        .map(|trunk| {
            format!(
                "interface {}: with `offload rxvlan true` {}. Remove the setting to have the tags \
                 kept",
                trunk.card,
                trunk.consequence()
            )
        })
        .collect()
}

/// Switch `rxvlan` off on the cards that need it and have it on. Called before
/// the data plane gets a new configuration, and before it starts at boot.
///
/// Nothing is reported here: a card may appear only later. [`report`] looks at
/// what came of it.
pub(crate) fn keep(appliance: &Appliance) {
    if let Err(error) = write_rules(appliance) {
        eprintln!("warning: a card that is plugged in again may take VLAN tags off: {error:#}");
    }
    for trunk in trunks(appliance).iter().filter(|t| !t.wanted_on) {
        if present(trunk.card) && matches!(strips(trunk.card), Ok(true)) {
            // The result is not trusted either way, `report` reads it back.
            let _ = crate::system::ethtool_offload(trunk.card, "rxvlan", false);
        }
    }
}

/// Switch off what appeared since [`keep`], and warn about each card that still
/// takes the tags off.
pub(crate) fn report(appliance: &Appliance) {
    keep(appliance);
    for trunk in trunks(appliance).iter().filter(|t| !t.wanted_on) {
        if !present(trunk.card) {
            continue;
        }
        match strips(trunk.card) {
            Ok(false) => {}
            Ok(true) => eprintln!(
                "warning: {}: `rxvlan` cannot be switched off: {}. Give them the same zone, or \
                 use another card for them",
                trunk.card,
                trunk.consequence()
            ),
            Err(error) => eprintln!(
                "warning: {}: cannot tell whether the card takes the VLAN tags off ({error:#}). \
                 If it does, the zone of {} judges the traffic of {}",
                trunk.card,
                trunk.parent,
                trunk.vlans.join(", ")
            ),
        }
    }
}

/// What udev does when a card comes back, with its default settings: after a new
/// plug or a new start of its driver.
const RULES: &str = "/run/udev/rules.d/90-sentinel-vlan-tags.rules";

/// `NAME` is the name udev gives a card, and unset where the kernel's stays.
fn rules(appliance: &Appliance, ethtool: &str) -> String {
    let mut rules = String::from("# Written by sentinel: cards that keep the VLAN tags.\n");
    for trunk in trunks(appliance).iter().filter(|t| !t.wanted_on) {
        for name in ["NAME", "KERNEL"] {
            rules.push_str(&format!(
                "ACTION==\"add\", SUBSYSTEM==\"net\", {name}==\"{card}\", \
                 RUN+=\"{ethtool} -K {card} rxvlan off\"\n",
                card = trunk.card
            ));
        }
    }
    rules
}

fn write_rules(appliance: &Appliance) -> Result<()> {
    let path = std::path::Path::new(RULES);
    crate::system::ensure_dir(path.parent().context("no directory")?)?;
    crate::system::install_file(path, &rules(appliance, &crate::system::bin("ethtool")))
}

fn present(card: &str) -> bool {
    std::path::Path::new("/sys/class/net").join(card).exists()
}

/// Whether `card` takes VLAN tags off the frames it receives.
fn strips(card: &str) -> Result<bool> {
    let output = std::process::Command::new(crate::system::bin("ethtool"))
        .args(["-k", card])
        .output()
        .context("running ethtool")?;
    anyhow::ensure!(output.status.success(), "ethtool -k: {}", output.status);
    parse(&String::from_utf8_lossy(&output.stdout)).context("ethtool does not list the setting")
}

/// The state of `rxvlan` in the output of `ethtool -k`. A change that was asked
/// for and not made reads `off [requested on]`: the first word is what holds.
fn parse(features: &str) -> Option<bool> {
    let state = features
        .lines()
        .find_map(|line| line.trim().strip_prefix("rx-vlan-offload:"))?;
    match state.split_whitespace().next()? {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn appliance(interfaces: &str) -> Appliance {
        Appliance::from_toml(&format!(
            "[system]\nhostname = \"fw\"\n[zone.trunk]\n[zone.guests]\n{interfaces}"
        ))
        .unwrap()
    }

    const VLAN: &str = "[[interface]]\nname = \"eth1.20\"\nzone = \"guests\"\n";

    #[test]
    fn a_zoned_card_with_vlans_keeps_the_tags() {
        let zoned = appliance(&format!(
            "[[interface]]\nname = \"eth1\"\nzone = \"trunk\"\n{VLAN}"
        ));
        let found = trunks(&zoned);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].card, found[0].parent), ("eth1", "eth1"));
        assert_eq!(found[0].vlans, ["eth1.20"]);
        assert!(!found[0].wanted_on);
        assert!(warnings(&zoned).is_empty());

        // Nothing judges the parent's traffic, or there is no VLAN on it.
        assert!(
            trunks(&appliance(&format!(
                "[[interface]]\nname = \"eth1\"\n{VLAN}"
            )))
            .is_empty()
        );
        let alone = "[[interface]]\nname = \"eth1\"\nzone = \"trunk\"\n";
        assert!(trunks(&appliance(alone)).is_empty());
        let disabled = format!("{alone}{VLAN}disabled = true\n");
        assert!(trunks(&appliance(&disabled)).is_empty());
    }

    #[test]
    fn a_bond_with_a_zone_and_vlans_means_its_members() {
        let bond = appliance(
            r#"
[[interface]]
name = "eth2"
[[interface]]
name = "eth3"
[interface.offload]
rxvlan = true
[[interface]]
name = "bond0"
type = "bond"
member = ["eth2", "eth3"]
zone = "trunk"
[[interface]]
name = "bond0.20"
zone = "guests"
"#,
        );
        let cards: Vec<_> = trunks(&bond)
            .iter()
            .map(|t| (t.card, t.wanted_on))
            .collect();
        assert_eq!(cards, [("eth2", false), ("eth3", true)]);
        let said = warnings(&bond);
        assert_eq!(said.len(), 1);
        for word in ["eth3", "bond0", "trunk", "bond0.20"] {
            assert!(said[0].contains(word), "{word}: {}", said[0]);
        }
    }

    #[test]
    fn a_card_that_comes_back_keeps_the_tags() {
        let port = "[[interface]]\nname = \"eth1\"\nzone = \"trunk\"\n";
        let lines = |text: &str| rules(&appliance(text), "/bin/ethtool").lines().count() - 1;
        let found = rules(&appliance(&format!("{port}{VLAN}")), "/bin/ethtool");
        assert!(
            found.contains(
                "ACTION==\"add\", SUBSYSTEM==\"net\", KERNEL==\"eth1\", \
                 RUN+=\"/bin/ethtool -K eth1 rxvlan off\"\n"
            ),
            "{found}"
        );
        assert_eq!(lines(&format!("{port}{VLAN}")), 2);
        assert_eq!(lines(port), 0);
        let wanted = format!("{port}[interface.offload]\nrxvlan = true\n{VLAN}");
        assert_eq!(lines(&wanted), 0);
    }

    #[test]
    fn the_state_is_read_from_what_holds_not_from_what_was_asked() {
        let line = |state: &str| {
            parse(&format!(
                "Features for eth1:\nrx-checksumming: on\nrx-vlan-offload: {state}\n"
            ))
        };
        assert_eq!(line("on"), Some(true));
        assert_eq!(line("on [fixed]"), Some(true));
        assert_eq!(line("on [requested off]"), Some(true));
        assert_eq!(line("off [fixed]"), Some(false));
        assert_eq!(parse("Features for eth1:\nrx-checksumming: on\n"), None);
    }
}
