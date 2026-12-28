//! The links of the people who log in to this box: the clients of
//! `vpn openconnect` and the subscribers of `services pppoe-server`.
//!
//! Every session is a link of its own that appears with the login. The agent
//! filters the links it knows by name, and a name may be listed before its link
//! exists. The number of sessions has a limit, so the compiler lists a name for
//! each of them ([`Server::links`]). The server gives a session one of these
//! names and lets it start only once the firewall is active on it
//! ([`crate::hook_wait::await_session`]). A link that is not listed is never
//! filtered, so a session beyond the list is refused.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Result, bail, ensure};

use crate::config::{Action, Appliance};

/// Whether the default action of the firewall holds for sessions whose server
/// has no zone. `false`: nothing filters them, and only a zone does. This is the
/// only place that decides it. On a box where no interface has a zone the
/// firewall does not run, and then nothing filters them either way.
const FILTERED_WITHOUT_ZONE: bool = true;

/// `max-clients` of ocserv.
pub(crate) const OPENCONNECT_CLIENTS: u16 = 128;
/// `device` of ocserv. It asks the kernel for `vpn0%d`, which gives the lowest
/// number that is free: `vpn00`, `vpn01`, ...
pub(crate) const OPENCONNECT_DEVICE: &str = "vpn0";

/// `max-sessions` of the PPPoE server where none is set, and the highest one.
/// The agent has room for 1024 links altogether.
pub(crate) const DEFAULT_SUBSCRIBERS: u16 = 64;
pub(crate) const MAX_SUBSCRIBERS: u16 = 512;
/// The image's `/etc/sentinel/pppoe-session` names the link of session `<n>`
/// `sub<n>`.
const SUBSCRIBER_DEVICE: &str = "sub";

/// A server whose sessions are links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Server<'a> {
    /// Its place in the configuration.
    pub(crate) setting: &'static str,
    people: &'static str,
    pub(crate) zone: Option<&'a str>,
    device: &'static str,
    sessions: u16,
    /// The address of this box on every link of a session, the same on each.
    address: Option<Ipv4Addr>,
    /// The addresses of the sessions, as prefixes.
    pub(crate) networks: Vec<String>,
}

impl Server<'_> {
    fn name(&self, session: u16) -> String {
        format!("{}{session}", self.device)
    }

    /// The names the sessions can get. One that the configuration gives to an
    /// interface is not among them: ocserv goes on to the next while the
    /// interface exists, [`refuse_taken`] refuses the session while it does not,
    /// and [`refuse_unusable`] asks for another name at the next change.
    pub(crate) fn links<'s>(&'s self, appliance: &'s Appliance) -> impl Iterator<Item = String> {
        (0..=u16::MAX)
            .map(|n| self.name(n))
            .filter(|name| !appliance.interfaces.iter().any(|i| i.name == *name))
            .take(self.sessions.into())
    }
}

/// The servers that run.
fn running(appliance: &Appliance) -> Vec<Server<'_>> {
    let openconnect = appliance.vpn.openconnect.as_ref();
    let openconnect = openconnect.filter(|oc| !oc.disabled).map(|oc| Server {
        setting: "vpn openconnect",
        people: "clients",
        zone: oc.zone.as_deref(),
        device: OPENCONNECT_DEVICE,
        sessions: OPENCONNECT_CLIENTS,
        address: openconnect_address(&oc.pool),
        networks: crate::compile::network_of(&oc.pool).into_iter().collect(),
    });
    let bng = &appliance.services.pppoe_server;
    let pppoe = bng.runnable().then(|| Server {
        setting: "services pppoe-server",
        people: "subscribers",
        zone: bng.zone.as_deref(),
        device: SUBSCRIBER_DEVICE,
        sessions: bng.sessions(),
        address: bng.local_address.as_deref().and_then(|ip| ip.parse().ok()),
        networks: subscriber_networks(bng),
    });
    openconnect.into_iter().chain(pppoe).collect()
}

/// Whether the firewall runs: it needs an interface with a zone.
fn firewall_runs(appliance: &Appliance) -> bool {
    appliance.interfaces.iter().any(|i| i.zone.is_some())
}

/// The servers whose sessions the firewall filters.
pub(crate) fn filtered(appliance: &Appliance) -> Vec<Server<'_>> {
    filtered_with(appliance, FILTERED_WITHOUT_ZONE)
}

fn filtered_with(appliance: &Appliance, without_zone: bool) -> Vec<Server<'_>> {
    let mut servers = running(appliance);
    let default_holds = without_zone && firewall_runs(appliance);
    servers.retain(|server| server.zone.is_some() || default_holds);
    servers
}

/// The addresses this box has on the links of sessions.
///
/// They count as addresses of the box also while nobody is logged in: a login
/// that brought one would change every rule `to` a local zone, and for that the
/// agent holds all traffic for a moment. The links have no other address, as
/// neither server gives them a link-local one (`noipv6` for pppd,
/// `nix/pkgs/ocserv-no-link-local.patch`).
pub(crate) fn server_addresses(appliance: &Appliance) -> Vec<IpAddr> {
    let mut servers = running(appliance);
    servers.retain(|_| firewall_runs(appliance));
    let usable = |ip: &Ipv4Addr| !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast());
    servers
        .iter()
        .filter_map(|server| server.address)
        .filter(usable)
        .map(IpAddr::V4)
        .collect()
}

/// The address ocserv takes for itself: the network of the pool with the last
/// bit set, or without it in a /31, where the client gets the other one.
fn openconnect_address(pool: &str) -> Option<Ipv4Addr> {
    let network = crate::compile::network_of(pool)?;
    let (first, bits) = network.split_once('/')?;
    let first: Ipv4Addr = first.parse().ok()?;
    let last_bit = u32::from(bits != "31");
    Some(Ipv4Addr::from(u32::from(first) | last_bit))
}

/// Whether the firewall filters the sessions of the server at `setting`.
pub(crate) fn is_filtered(appliance: &Appliance, setting: &str) -> bool {
    filtered(appliance).iter().any(|s| s.setting == setting)
}

/// The zones of sessions, those of a server that is switched off included, as
/// for an interface.
pub(crate) fn zones(appliance: &Appliance) -> impl Iterator<Item = &str> {
    let openconnect = appliance.vpn.openconnect.as_ref();
    openconnect
        .and_then(|oc| oc.zone.as_deref())
        .into_iter()
        .chain(appliance.services.pppoe_server.zone.as_deref())
}

/// Whose sessions are in `zone`, for `show firewall zones`.
pub(crate) fn members(appliance: &Appliance, zone: &str) -> Vec<String> {
    let mut servers = running(appliance);
    servers.retain(|server| server.zone == Some(zone));
    let who = |server: &Server| format!("{} of {}", server.people, server.setting);
    servers.iter().map(who).collect()
}

/// The networks of the sessions in `zone`, for rules `to` it.
pub(crate) fn networks(appliance: &Appliance, zone: &str) -> Vec<String> {
    let servers = running(appliance).into_iter();
    servers
        .filter(|server| server.zone == Some(zone))
        .flat_map(|server| server.networks)
        .collect()
}

fn subscriber_networks(bng: &crate::config::PppoeServer) -> Vec<String> {
    let first = bng.pool_start.as_deref().and_then(|ip| ip.parse().ok());
    let pool = first.map(|first| cover(first, u32::from(bng.sessions())));
    let fixed = bng.users.iter().filter_map(|user| user.address.as_deref());
    pool.into_iter()
        .flatten()
        .chain(fixed.map(|address| format!("{address}/32")))
        .collect()
}

/// The fewest prefixes that hold exactly `count` addresses from `first` on.
fn cover(first: Ipv4Addr, count: u32) -> Vec<String> {
    let mut at = u64::from(u32::from(first));
    let end = (at + u64::from(count)).min(1 << 32);
    let mut prefixes = Vec::new();
    while at < end {
        // The largest block that begins here and does not reach past the end.
        let aligned = if at == 0 { 32 } else { at.trailing_zeros() };
        let bits = aligned.min((end - at).ilog2());
        let network = Ipv4Addr::from(u32::try_from(at).expect("below the end of IPv4"));
        prefixes.push(format!("{network}/{}", 32 - bits));
        at += 1 << bits;
    }
    prefixes
}

/// Refuse a session on `link` if the configuration gives that name to an
/// interface. That interface is absent then, or the session had not got its name;
/// the firewall would filter the session as if it were the interface.
pub(crate) fn refuse_taken(appliance: &Appliance, link: &str) -> Result<()> {
    ensure!(
        !appliance.interfaces.iter().any(|i| i.name == link),
        "{link}: session refused, the configuration has an interface of that name. Give the \
         interface another name"
    );
    Ok(())
}

/// Refuse an interface with a name that belongs to a session, and a zone for
/// sessions on a box whose firewall does not run: every login would fail. Only
/// for a change and `config check`: a saved configuration may hold such a name
/// and has to boot.
pub(crate) fn refuse_unusable(appliance: &Appliance) -> Result<()> {
    for server in running(appliance) {
        if server.zone.is_some() && !firewall_runs(appliance) {
            bail!(
                "{}: no interface has a zone, so the firewall does not run and nobody could log \
                 in. Give the interface the {} come in through a zone",
                server.setting,
                server.people
            );
        }
        let mut names = (0..server.sessions).map(|n| server.name(n));
        if let Some(name) = names.find(|name| appliance.interfaces.iter().any(|i| i.name == *name))
        {
            bail!(
                "interface {name:?}: `{}` names the links of its sessions {} to {}; give the \
                 interface another name",
                server.setting,
                server.name(0),
                server.name(server.sessions - 1)
            );
        }
    }
    Ok(())
}

/// What a commit says about the people who log in, where that is not what the
/// configuration seems to say or cuts them off.
pub(crate) fn warnings(appliance: &Appliance) -> Vec<String> {
    warnings_with(appliance, FILTERED_WITHOUT_ZONE)
}

fn warnings_with(appliance: &Appliance, without_zone: bool) -> Vec<String> {
    let default_holds = without_zone && firewall_runs(appliance);
    running(appliance)
        .iter()
        .filter_map(|server| {
            let Server {
                setting, people, ..
            } = server;
            let Some(zone) = server.zone else {
                return Some(if !default_holds {
                    format!(
                        "{setting}: it has no zone, so nothing filters what the {people} send. \
                         Set one with `set {setting} zone <zone>`"
                    )
                } else if appliance.firewall.default_action == Action::Accept {
                    format!(
                        "{setting}: it has no zone, so the default action of the firewall holds \
                         for the {people}. It is `accept`: they reach every zone and the \
                         appliance itself. Set a zone with `set {setting} zone <zone>`"
                    )
                } else {
                    format!(
                        "{setting}: it has no zone, so the default action of the firewall holds \
                         for the {people}. It is `{}`: they can log in, but reach nothing. Set a \
                         zone with `set {setting} zone <zone>` and accept what they need with \
                         rules `from` it",
                        crate::config::action_word(appliance.firewall.default_action)
                    )
                });
            };
            let admits = |rule: &crate::config::Rule| {
                !rule.disabled && rule.from == zone && rule.action == Action::Accept
            };
            let open = crate::compile::zone_default_action(appliance, zone) == "pass";
            (!open && !appliance.rules.iter().any(admits)).then(|| {
                format!(
                    "{setting}: the zone {zone:?} refuses by default and no rule accepts anything \
                     from it. The {people} can log in, but reach nothing. Accept what they need \
                     with rules `from {zone}`"
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
