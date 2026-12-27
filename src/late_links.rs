//! Interfaces that become usable only after the routing daemon has started.
//!
//! OSPF, RIP, Babel and IS-IS look for their interfaces when the daemon starts. One that
//! has no carrier or no address then is left out for good, and one that does not exist
//! ends the whole protocol: a switch that boots slower than this box, or a PPPoE line,
//! costs all neighbours behind it. A line that dials in anew is a new device under the
//! old name, and the protocol stays on the one that is gone. So every start of the daemon
//! writes down what its interfaces lack and which devices they are ([`remember`]), and
//! [`watch`] restarts it when they are usable.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::network_reconcile::{KernelLink, inventory};
use crate::replaced_links::{Links, links};

const UNIT: &str = crate::repl::DEFAULT_WREN_UNIT;
const CONFIG: &str = "/run/sentinel/wren.toml";
/// In the runtime directory of the daemon: it goes when the daemon stops.
const START: &str = "/run/wren/late-links.json";
/// Why the daemon was restarted last, for `show system`.
const REASON: &str = "/run/sentinel/routing-restart";

const INTERVAL: Duration = Duration::from_secs(2);
/// No further link has come up for this long: the ports of one switch cost one restart.
const QUIET: Duration = Duration::from_secs(6);
/// But the first one does not wait longer than this for the others.
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// How long a link that was the reason of a restart waits until it can be one again. All
/// neighbours and sessions are gone for up to a minute then, also those of other links: a
/// line that dials in again and again may cost them a tenth of the time at most.
const PAUSE: Duration = Duration::from_secs(600);

/// What a protocol needs on an interface: a carrier, and for most an address as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Need {
    Carrier,
    Ipv4,
    LinkLocal,
}

type Needs = BTreeSet<(String, Need)>;

/// One start of the daemon.
#[derive(Default, Serialize, Deserialize)]
struct Start {
    id: String,
    missing: Needs,
    links: Links,
}

/// What the protocols that do not recover by themselves need, by the daemon's `config`.
fn needs(config: &str) -> Needs {
    let config: toml::Table = toml::from_str(config).unwrap_or_default();
    let mut needs = Needs::new();
    for (protocol, need) in [
        ("ospf", Need::Ipv4),
        ("ospf3", Need::LinkLocal),
        ("rip", Need::Ipv4),
        ("ripng", Need::LinkLocal),
        ("babel", Need::LinkLocal),
        // It runs on the link layer.
        ("isis", Need::Carrier),
    ] {
        let list = |key: &str| {
            let section = config.get(protocol)?;
            section.get(key)?.as_array().cloned()
        };
        let named = list("interfaces").into_iter().flatten();
        let tables = list("interface").into_iter().flatten();
        let named = named.chain(tables.filter_map(|table| table.get("name").cloned()));
        for name in named.filter_map(|name| name.as_str().map(str::to_string)) {
            needs.insert((name, need));
        }
    }
    needs
}

/// The addresses that move between the members of an HA pair. They say nothing about the
/// interface: a takeover must not restart routing, which would hand the box back.
fn virtual_addresses(config: &str) -> BTreeSet<IpAddr> {
    let config: toml::Table = toml::from_str(config).unwrap_or_default();
    let routers = config.get("vrrp").and_then(|v| v.as_array());
    let addresses = routers.into_iter().flatten();
    let addresses = addresses.filter_map(|router| router.get("virtual-address")?.as_array());
    let addresses = addresses.flatten().filter_map(|address| address.as_str());
    let addresses = addresses.map(|address| address.split('/').next().unwrap_or(address));
    addresses
        .filter_map(|address| address.parse().ok())
        .collect()
}

/// Those of `needs` that are met: the link is there and has a carrier and the address.
fn met(needs: &Needs, links: &BTreeMap<String, KernelLink>, shared: &BTreeSet<IpAddr>) -> Needs {
    let is_met = |(name, need): &&(String, Need)| {
        links.get(name).is_some_and(|link| {
            let mut addresses = link.usable_addresses();
            link.has_carrier()
                && match need {
                    Need::Carrier => true,
                    Need::Ipv4 => addresses.any(|held| held.is_ipv4() && !shared.contains(&held)),
                    Need::LinkLocal => addresses.any(
                        |held| matches!(held, IpAddr::V6(held) if held.is_unicast_link_local()),
                    ),
                }
        })
    };
    needs.iter().filter(is_met).cloned().collect()
}

/// Right before the daemon starts: write down what its interfaces lack.
pub(crate) fn remember() -> Result<()> {
    let config = std::fs::read_to_string(CONFIG).context("reading the routing configuration")?;
    let needs = needs(&config);
    let links = links()?;
    let met = met(&needs, &inventory()?, &virtual_addresses(&config));
    let start = Start {
        id: std::env::var("INVOCATION_ID").unwrap_or_default(),
        missing: needs.difference(&met).cloned().collect(),
        links,
    };
    std::fs::write(START, serde_json::to_vec(&start)?).with_context(|| format!("writing {START}"))
}

impl Start {
    /// Those of `needs` that the daemon did not find, or found on a device that is gone.
    fn unmet(&self, needs: Needs, now: &Links) -> Needs {
        let is_new = |name: &str| now.contains_key(name) && self.links.get(name) != now.get(name);
        let is_unmet = |need: &(String, Need)| self.missing.contains(need) || is_new(&need.0);
        needs.into_iter().filter(is_unmet).collect()
    }
}

/// The last start, if the daemon runs.
fn last_start() -> Result<Option<Start>> {
    let bytes = match std::fs::read(START) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        bytes => bytes.with_context(|| format!("reading {START}"))?,
    };
    let start = serde_json::from_slice(&bytes).with_context(|| format!("reading {START}"))?;
    Ok(Some(start))
}

/// Decides when a restart is due.
#[derive(Default)]
struct Watch {
    /// The start that the rest is about.
    start: String,
    /// What restarts were made for since somebody else started the daemon.
    done: Needs,
    last_restart: Option<Instant>,
    /// What has come since the start, with the time of the first and of the last.
    waiting: Option<(Needs, Instant, Instant)>,
}

impl Watch {
    /// `ready` is what `start` did not find and is there `now`. Returns what to restart for.
    fn observe(&mut self, start: &str, ready: &Needs, now: Instant) -> Option<Needs> {
        if self.start != start {
            *self = Self::default();
            self.start = start.to_string();
        }
        if ready.is_empty() {
            self.waiting = None;
            return None;
        }
        let (first, last) = match &self.waiting {
            Some((known, first, last)) if known == ready => (*first, *last),
            Some((_, first, _)) => (*first, now),
            None => (now, now),
        };
        self.waiting = Some((ready.clone(), first, last));
        let has_settled = now - last >= QUIET || now - first >= LONGEST_WAIT;
        let is_repeated = ready.is_subset(&self.done);
        let has_paused = self.last_restart.is_none_or(|at| now - at >= PAUSE);
        (has_settled && (has_paused || !is_repeated)).then(|| ready.clone())
    }

    /// The daemon was restarted for `ready`, and `start` is what came of it.
    fn restarted(&mut self, ready: Needs, start: String, now: Instant) {
        self.done.extend(ready);
        self.last_restart = Some(now);
        self.waiting = None;
        self.start = start;
    }
}

/// `sentinel routing-watch`, run by systemd.
pub(crate) fn watch() -> Result<()> {
    let mut watch = Watch::default();
    let mut last_error = None;
    loop {
        std::thread::sleep(INTERVAL);
        let error = round(&mut watch).err().map(|error| format!("{error:#}"));
        if let Some(error) = error_to_log(&mut last_error, error) {
            eprintln!("routing watch: no late link can be noticed: {error}");
        }
    }
}

/// The `error` of a round, unless the round before had the same one.
fn error_to_log(last: &mut Option<String>, error: Option<String>) -> Option<String> {
    let is_new = *last != error;
    *last = error.clone();
    error.filter(|_| is_new)
}

fn round(watch: &mut Watch) -> Result<()> {
    let Some((start, ready)) = ready_now()? else {
        return Ok(());
    };
    if watch.observe(&start, &ready, Instant::now()).is_none() {
        return Ok(());
    }
    // Not while a commit is applied, and not while one may still be reverted: the revert
    // needs the lock and a daemon that answers. Everything is asked again afterwards.
    let _lock = crate::system::apply_lock()?;
    if crate::confirm::automatic_reapply_pending()? {
        return Ok(());
    }
    let Some((start, ready)) = ready_now()? else {
        return Ok(());
    };
    let Some(ready) = watch.observe(&start, &ready, Instant::now()) else {
        return Ok(());
    };
    let names: BTreeSet<&str> = ready.iter().map(|(name, _)| name.as_str()).collect();
    let names = names.into_iter().collect::<Vec<_>>().join(", ");
    let reason = format!("restarted because an interface became usable after its start: {names}");
    eprintln!("routing is {reason}. Neighbours and sessions come back in a moment");
    let result = crate::system::service_restart(UNIT);
    // Also after a failure, which systemd deals with: this must not try for ever.
    let start = last_start().ok().flatten();
    let start = start.map(|start| start.id).unwrap_or_default();
    watch.restarted(ready, start, Instant::now());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let time = crate::archive::fmt_utc(now.as_secs() as i64);
    std::fs::write(REASON, format!("{reason} ({time})\n")).context("noting the restart")?;
    result
}

/// The last start of the daemon, and what it did not find that is there now.
fn ready_now() -> Result<Option<(String, Needs)>> {
    let Some(start) = last_start()? else {
        return Ok(None);
    };
    let config = std::fs::read_to_string(CONFIG).context("reading the routing configuration")?;
    let unmet = start.unmet(needs(&config), &links()?);
    if unmet.is_empty() {
        return Ok(Some((start.id, unmet)));
    }
    let ready = met(&unmet, &inventory()?, &virtual_addresses(&config));
    Ok(Some((start.id, ready)))
}

/// The line of `show system` about the last restart, if there was one since the boot.
pub(crate) fn show_line() -> Option<String> {
    let reason = std::fs::read_to_string(Path::new(REASON)).ok()?;
    Some(format!("            {}", reason.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Need::{Carrier, Ipv4};

    const CONFIG: &str = r#"
        [ospf]
        enabled = true
        interfaces = ["lan0"]
        [[ospf.interface]]
        name = "wan0"
        area = "0.0.0.0"
        [isis]
        interfaces = ["core0"]
        [bgp]
        [[bgp.neighbor]]
        address = "fe80::1%bgp0"
        [[vrrp]]
        interface = "ha0"
        virtual-address = ["192.0.2.100/24"]
        [[static]]
        prefix = "10.0.0.0/8"
        dev = "static0"
    "#;

    fn need(name: &str, need: Need) -> (String, Need) {
        (name.to_string(), need)
    }

    #[test]
    fn only_protocols_that_do_not_recover_need_an_interface() {
        let expected = [
            need("core0", Carrier),
            need("lan0", Ipv4),
            need("wan0", Ipv4),
        ];
        assert_eq!(needs(CONFIG), Needs::from(expected));
        assert!(needs("").is_empty());
    }

    /// Whether `protocol` can use lan0 with these flags and addresses.
    fn can_use(protocol: &str, flags: &str, addresses: &str) -> bool {
        let needs = needs(&format!("[{protocol}]\ninterfaces = [\"lan0\"]"));
        assert_eq!(needs.len(), 1, "{protocol}");
        let text = format!(
            r#"[{{"ifname":"lan0","ifindex":3,"mtu":1500,"flags":[{flags}],"addr_info":[{addresses}]}}]"#
        );
        let links = crate::network_reconcile::parse_inventory(text.as_bytes()).unwrap();
        met(&needs, &links, &virtual_addresses(CONFIG)) == needs
    }

    const UP: &str = r#""UP","LOWER_UP""#;
    const V4: &str = r#"{"local":"192.0.2.1","prefixlen":24}"#;
    const LINK_LOCAL: &str = r#"{"local":"fe80::1","prefixlen":64}"#;

    fn needs_ipv4(protocol: &str) {
        assert!(can_use(protocol, UP, V4));
        assert!(!can_use(protocol, UP, LINK_LOCAL));
        assert!(!can_use(protocol, UP, ""));
        let shared = r#"{"local":"192.0.2.100","prefixlen":24}"#;
        assert!(!can_use(protocol, UP, shared), "moves between HA members");
        assert!(!can_use(protocol, r#""UP""#, V4), "no carrier");
        assert!(!can_use(protocol, r#""LOWER_UP""#, V4), "down");
    }

    fn needs_link_local(protocol: &str) {
        assert!(can_use(protocol, UP, LINK_LOCAL));
        assert!(!can_use(protocol, UP, V4));
        let global = r#"{"local":"2001:db8::1","prefixlen":64}"#;
        assert!(!can_use(protocol, UP, global));
        let tentative = r#"{"local":"fe80::1","prefixlen":64,"tentative":true}"#;
        assert!(!can_use(protocol, UP, tentative));
        let duplicate = r#"{"local":"fe80::1","prefixlen":64,"dadfailed":true}"#;
        assert!(!can_use(protocol, UP, duplicate));
        assert!(!can_use(protocol, r#""UP""#, LINK_LOCAL), "no carrier");
    }

    #[test]
    fn ospf_needs_an_ipv4_address() {
        needs_ipv4("ospf");
    }

    #[test]
    fn rip_needs_an_ipv4_address() {
        needs_ipv4("rip");
    }

    #[test]
    fn ospf3_needs_a_link_local_address() {
        needs_link_local("ospf3");
    }

    #[test]
    fn ripng_needs_a_link_local_address() {
        needs_link_local("ripng");
    }

    #[test]
    fn babel_needs_a_link_local_address() {
        needs_link_local("babel");
    }

    #[test]
    fn isis_needs_a_carrier_only() {
        assert!(can_use("isis", UP, ""));
        assert!(!can_use("isis", r#""UP""#, V4), "no carrier");
        assert!(!can_use("isis", r#""LOWER_UP""#, V4), "down");
    }

    #[test]
    fn an_absent_link_meets_no_need() {
        let nothing = met(&needs(CONFIG), &BTreeMap::new(), &BTreeSet::new());
        assert!(nothing.is_empty());
    }

    #[test]
    fn an_error_that_stays_is_logged_once() {
        let mut last = None;
        let error = || Some("reading failed".to_string());
        assert_eq!(error_to_log(&mut last, error()), error());
        assert_eq!(error_to_log(&mut last, error()), None);
        assert_eq!(error_to_log(&mut last, None), None);
        assert_eq!(error_to_log(&mut last, error()), error());
    }

    #[test]
    fn links_that_come_up_together_cost_one_restart() {
        let mut watch = Watch::default();
        let begin = Instant::now();
        let at = |seconds| begin + Duration::from_secs(seconds);
        let one = Needs::from([need("lan0", Ipv4)]);
        let two = Needs::from([need("lan0", Ipv4), need("wan0", Ipv4)]);
        assert_eq!(watch.observe("a", &Needs::new(), at(0)), None);
        assert_eq!(watch.observe("a", &one, at(2)), None);
        assert_eq!(watch.observe("a", &two, at(6)), None);
        assert_eq!(watch.observe("a", &two, at(10)), None);
        assert_eq!(watch.observe("a", &two, at(12)), Some(two.clone()));
        // The new start finds both.
        watch.restarted(two, "b".into(), at(12));
        assert_eq!(watch.observe("b", &Needs::new(), at(14)), None);
    }

    #[test]
    fn the_first_link_does_not_wait_for_ever() {
        let mut watch = Watch::default();
        let begin = Instant::now();
        let due = (0..20).find(|round| {
            // Every four seconds another one.
            let ready = (0..=round / 2).map(|n| need(&format!("lan{n}"), Ipv4));
            let now = begin + Duration::from_secs(round * 2);
            watch.observe("a", &ready.collect(), now).is_some()
        });
        assert_eq!(due, Some(LONGEST_WAIT.as_secs() / 2));
    }

    #[test]
    fn a_link_made_anew_is_looked_for_again() {
        let links = |links: &[(&str, u32)]| -> Links {
            let owned = links.iter().map(|(name, index)| (name.to_string(), *index));
            owned.collect()
        };
        let start = Start {
            missing: Needs::from([need("lan0", Ipv4)]),
            links: links(&[("lan0", 2), ("ppp0", 3), ("wan0", 4)]),
            ..Start::default()
        };
        let needs = || Needs::from(["lan0", "ppp0", "wan0"].map(|name| need(name, Ipv4)));
        let same = start.unmet(needs(), &start.links);
        assert_eq!(same, Needs::from([need("lan0", Ipv4)]));
        let gone = start.unmet(needs(), &links(&[("lan0", 2), ("wan0", 4)]));
        assert_eq!(gone, Needs::from([need("lan0", Ipv4)]));
        let anew = start.unmet(needs(), &links(&[("lan0", 2), ("ppp0", 9), ("wan0", 4)]));
        assert_eq!(anew, Needs::from([need("lan0", Ipv4), need("ppp0", Ipv4)]));
    }

    #[test]
    fn a_link_that_flaps_restarts_seldom() {
        let mut watch = Watch::default();
        let begin = Instant::now();
        let ready = Needs::from([need("lan0", Ipv4)]);
        // Before the restart: it has to stay up first.
        for round in 0..20 {
            let seen = if round % 2 == 0 {
                ready.clone()
            } else {
                Needs::new()
            };
            let now = begin + Duration::from_secs(round * 4);
            assert_eq!(watch.observe("a", &seen, now), None);
        }
        // After it, when the line is a new one all the time: once in ten minutes.
        let restart = begin + Duration::from_secs(100);
        watch.restarted(ready.clone(), "b".into(), restart);
        for second in (0..PAUSE.as_secs()).step_by(2) {
            let now = restart + Duration::from_secs(second);
            assert_eq!(watch.observe("b", &ready, now), None, "after {second} s");
        }
        let due = watch.observe("b", &ready, restart + PAUSE);
        assert_eq!(due, Some(ready.clone()));
        // Another link does not wait for that.
        let both = Needs::from([need("lan0", Ipv4), need("wan0", Ipv4)]);
        let now = restart + Duration::from_secs(20);
        assert_eq!(watch.observe("b", &both, now), None);
        assert_eq!(watch.observe("b", &both, now + QUIET), Some(both));
        // Somebody else starts the daemon: nothing has been a reason yet.
        let now = begin + Duration::from_secs(300);
        assert_eq!(watch.observe("c", &ready, now), None);
        assert_eq!(watch.observe("c", &ready, now + QUIET), Some(ready));
    }
}
