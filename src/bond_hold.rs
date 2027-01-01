//! A bond with a zone lets nothing in until the firewall holds it, and a disabled
//! one lets nothing in at all.
//!
//! networkd leaves a zoned link down until the agent has hooked it
//! ([`crate::net::held_until_attached`]), and a disabled one for good. A bond is
//! closed by an nftables table on top of that ([`crate::bond_table`]). The table
//! names the bond, the links on top of it and its members, and a name needs no
//! device to exist, so it covers a card that is plugged in later and a bond that is
//! made anew.
//!
//! A commit closes a bond that is disabled or deleted before the agent hears of it
//! ([`before_firewall`]), and the others before it changes a link
//! ([`before_links`]). It takes out of the table what is not to be closed when the
//! old devices are gone ([`links_released`]). The boot closes before networkd
//! starts. `sentinel-bond-release.service` opens a bond once it is up, carries the
//! hooks its policy needs and the agent has its configuration in force
//! ([`release`]). Until then the bond counts as held wherever a held link is shown.
//!
//! Without a bond that is disabled or in a zone there is no table. An SPB port is
//! never the member of a bond, so [`crate::spb_isolation`] has nothing to do with
//! this.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    bond_table::{Entries, Entry, State, Store, dropped, either},
    config::{Appliance, Interface},
    held_links::{HELD_ALERT_AFTER, link_down, link_index},
    net::Verify,
    system,
};

const RELEASE_UNIT: &str = "sentinel-bond-release.service";

const PAUSE: Duration = Duration::from_millis(100);
/// The pause for a bond that has waited longer than a normal start takes.
const LONG_PAUSE: Duration = Duration::from_secs(1);

/// A bond that belongs into the table.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Bond {
    disabled: bool,
    cards: BTreeSet<String>,
    /// The links on top of it, at any depth.
    above: BTreeSet<String>,
}

pub(crate) type Bonds = BTreeMap<String, Bond>;

/// The bonds that wait for the firewall and those that are disabled.
pub(crate) fn wanted(appliance: &Appliance) -> Bonds {
    let bonds = appliance.interfaces.iter().filter(|i| i.is_bond());
    bonds
        .filter(|i| i.disabled || crate::net::held_until_attached(i))
        .map(|i| {
            let bond = Bond {
                disabled: i.disabled,
                cards: i.members.iter().cloned().collect(),
                above: above(appliance, &i.name),
            };
            (i.name.clone(), bond)
        })
        .collect()
}

fn above(appliance: &Appliance, link: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut below = vec![link];
    while let Some(link) = below.pop() {
        let on_it = |i: &&Interface| i.parent.as_deref() == Some(link);
        let on_it = appliance.interfaces.iter().filter(on_it);
        below.extend(
            on_it
                .filter(|i| found.insert(i.name.clone()))
                .map(|i| i.name.as_str()),
        );
    }
    found
}

/// The configuration as the links are to be set up: the members of a disabled bond
/// are off and in no bond. A bond that is down hands on what a member receives.
pub(crate) fn without_idle_cards(appliance: &Appliance) -> Cow<'_, Appliance> {
    let is_idle = |i: &Interface| i.is_bond() && i.disabled && !i.members.is_empty();
    let idle: BTreeSet<String> = appliance
        .interfaces
        .iter()
        .filter(|i| is_idle(i))
        .map(|i| i.name.clone())
        .collect();
    match idle.is_empty() {
        true => Cow::Borrowed(appliance),
        false => Cow::Owned(without_members(appliance.clone(), &idle)),
    }
}

/// The members of disabled bonds.
pub(crate) fn idle_cards(appliance: &Appliance) -> BTreeSet<&str> {
    let bonds = appliance.interfaces.iter().filter(|i| i.is_bond());
    let idle = bonds.filter(|i| i.disabled);
    idle.flat_map(|i| &i.members).map(String::as_str).collect()
}

/// The members are off, so that neither networkd nor the HA guard of the agent
/// raises them as links of their own.
pub(crate) fn without_members(mut appliance: Appliance, bonds: &BTreeSet<String>) -> Appliance {
    let left_out: BTreeSet<String> = appliance
        .interfaces
        .iter_mut()
        .filter(|i| bonds.contains(&i.name))
        .flat_map(|bond| {
            bond.bond.primary = None;
            std::mem::take(&mut bond.members)
        })
        .collect();
    let members = appliance.interfaces.iter_mut();
    members
        .filter(|i| left_out.contains(&i.name))
        .for_each(|member| member.disabled = true);
    appliance
}

/// What a commit asks for, as root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Step {
    /// The agent is about to let go of the bonds in `names`.
    Leave,
    /// It has the configuration with `names` again.
    Return,
    /// The links are about to change.
    Close,
    /// What was to go is gone.
    Settle,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Request {
    step: Step,
    bonds: Bonds,
    /// To close: the devices that are deleted, perhaps to be made again.
    names: BTreeSet<String>,
    /// Whether an earlier configuration is put back.
    restore: bool,
}

/// Bonds that had to be closed for the new configuration, and are not.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NotClosed {
    pub(crate) bonds: BTreeSet<String>,
    why: String,
}

impl std::fmt::Display for NotClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bonds: Vec<&str> = self.bonds.iter().map(String::as_str).collect();
        let (bonds, why) = (bonds.join(", "), &self.why);
        write!(
            f,
            "closing the bond {bonds} until the firewall holds it failed: {why}"
        )
    }
}

impl std::error::Error for NotClosed {}

/// What the kernel says about a bond.
struct Kernel {
    index: fn(&str) -> Option<u32>,
    members: fn(&str) -> BTreeSet<String>,
    filtered: fn(&str) -> bool,
}

const KERNEL: Kernel = Kernel {
    index: link_index,
    members: members_now,
    filtered: carries_filtered_traffic,
};

fn members_now(bond: &str) -> BTreeSet<String> {
    let members = std::fs::read_to_string(format!("/sys/class/net/{bond}/bonding/slaves"));
    let members = members.unwrap_or_default();
    members.split_whitespace().map(str::to_owned).collect()
}

/// Whether the bond is up with the firewall's program on it. The hooks stay when
/// the agent stops or is at work, so this does not ask the agent.
fn carries_filtered_traffic(bond: &str) -> bool {
    let hooks = link_index(bond).map(crate::attached_hooks::attached_hooks);
    !link_down(bond) && hooks.is_some_and(|hooks| hooks.is_ok_and(|hooks| hooks.ingress))
}

fn next_turn(now: &Entries) -> u64 {
    let turns = now.values().map(|entry| entry.turn);
    turns.max().unwrap_or(0) + 1
}

fn with_state(now: &Entries, names: &BTreeSet<String>, state: State) -> Entries {
    let turn = next_turn(now);
    let mut next = now.clone();
    for (_, entry) in next.iter_mut().filter(|(bond, _)| names.contains(*bond)) {
        (entry.state, entry.turn) = (state, turn);
    }
    next
}

/// Before the links change: nothing is taken out. A bond in `anew` is about to be
/// made anew. One that carries traffic through the firewall is left alone, and one
/// that is closed stays so until the release unit opens it.
fn closing(bonds: &Bonds, anew: &BTreeSet<String>, now: &Entries, kernel: &Kernel) -> Entries {
    let turn = next_turn(now);
    let mut next = now.clone();
    for (name, bond) in bonds {
        let old = now.get(name);
        let is_closed = old.is_some_and(|old| old.state != State::Open);
        let state = if bond.disabled {
            State::Off
        } else if anew.contains(name) {
            State::Waits {
                replaced: (kernel.index)(name),
            }
        } else if !is_closed && (kernel.filtered)(name) {
            State::Open
        } else {
            State::Waits { replaced: None }
        };
        // Those it has now are let go before the next one takes its own.
        let cards = old.into_iter().flat_map(|old| old.cards.iter().cloned());
        let above = old.into_iter().flat_map(|old| old.above.iter().cloned());
        let entry = Entry {
            state,
            turn,
            cards: (bond.cards.iter().cloned())
                .chain(cards)
                .chain((kernel.members)(name))
                .collect(),
            above: bond.above.iter().cloned().chain(above).collect(),
        };
        next.insert(name.clone(), entry);
    }
    next
}

/// The old devices are gone, and what has left a bond is down: only what the new
/// configuration has remains.
fn settled(bonds: &Bonds, now: &Entries) -> Entries {
    let entry = |(name, bond): (&String, &Bond)| {
        let old = now.get(name)?;
        let entry = Entry {
            state: old.state,
            turn: old.turn,
            cards: bond.cards.clone(),
            above: bond.above.clone(),
        };
        Some((name.clone(), entry))
    };
    bonds.iter().filter_map(entry).collect()
}

/// The bonds with members of which the table that is in force lacks a name that
/// the next one has. A disabled bond needs none: it has no members then.
fn unprotected(bonds: &Bonds, in_force: &BTreeSet<&str>, next: &Entries) -> Entries {
    let lacks = |bond: &str, entry: &Entry| {
        let alone = Entries::from([(bond.to_owned(), entry.clone())]);
        let has_members = bonds.get(bond).is_some_and(|bond| !bond.cards.is_empty());
        has_members && entry.state != State::Off && !dropped(&alone).is_subset(in_force)
    };
    let lacking = next.iter().filter(|(bond, entry)| lacks(bond, entry));
    lacking
        .map(|(bond, entry)| (bond.clone(), entry.clone()))
        .collect()
}

/// Root's part of a commit.
fn run(store: &Store, request: &Request, kernel: &Kernel) -> Result<NotClosed> {
    let Request {
        step,
        bonds,
        names,
        restore,
    } = request;
    let mut open = Entries::new();
    let mut is_same = false;
    let mut is_tolerable = false;
    let changed = store.change(
        |now| match step {
            Step::Leave => with_state(now, names, State::Off),
            Step::Return => with_state(now, names, State::Waits { replaced: None }),
            Step::Close => closing(bonds, names, now, kernel),
            Step::Settle => settled(bonds, now),
        },
        |now, next, in_force| {
            let in_force = in_force.iter().map(String::as_str).collect();
            is_same = in_force == dropped(next);
            open = unprotected(bonds, &in_force, next);
            is_tolerable = *restore || is_same || (*step == Step::Close && open.is_empty());
            let mut told = either(now, next);
            told.retain(|bond, _| now.contains_key(bond));
            is_tolerable.then_some(told)
        },
    );
    let Err(error) = changed else {
        if *step == Step::Close {
            store.set_failed(&BTreeSet::new(), "")?;
        }
        return Ok(NotClosed::default());
    };
    if *restore {
        // A bond that is in use keeps the firewall's filter.
        open.retain(|_, entry| entry.state != State::Open);
    }
    let not_closed = NotClosed {
        bonds: open.into_keys().collect(),
        why: format!("{error:#}"),
    };
    // Nothing that has to be closed is open, and what the table still drops is
    // opened by the release unit when it can.
    if not_closed.bonds.is_empty() && is_tolerable {
        eprintln!("warning: the table that closes bonds was not renewed: {error:#}");
        return Ok(not_closed);
    }
    match step {
        Step::Close => Ok(not_closed),
        Step::Leave => Err(error).context("closing a bond that goes"),
        Step::Return | Step::Settle => Err(error).context("opening a bond"),
    }
}

/// `sentinel hold-bonds`: a [`Request`] of a commit. Root only.
pub fn hold(request: &str) -> Result<()> {
    ensure!(system::is_root(), "hold-bonds requires root");
    let request = serde_json::from_str(request).context("the request")?;
    let store = Store::system();
    let answer = run(&store, &request, &KERNEL);
    wake_release(&store);
    let answer = answer?;
    println!("{}", serde_json::to_string(&answer)?);
    Ok(())
}

fn ask(request: &Request) -> Result<NotClosed> {
    if system::is_root() {
        let store = Store::system();
        let answer = run(&store, request, &KERNEL);
        wake_release(&store);
        return answer;
    }
    let request = serde_json::to_string(request)?;
    let output = system::escalated_output("sentinel-self", &["hold-bonds", "--", &request])?;
    let said = String::from_utf8_lossy(&output.stderr);
    ensure!(output.status.success(), "{}", said.trim());
    eprint!("{said}");
    serde_json::from_slice(&output.stdout).context("the answer about the bonds")
}

/// Before the agent hears of `appliance`. One that starts lets go of a bond that is
/// disabled or deleted while that is still up. Returns the bonds this has closed.
pub(crate) fn before_firewall(appliance: &Appliance, verify: Verify) -> Result<BTreeSet<String>> {
    let names = leaving(appliance, &Store::system().entries()?);
    if !names.is_empty() {
        ask(&Request {
            step: Step::Leave,
            bonds: Bonds::new(),
            names: names.clone(),
            restore: verify == Verify::Restore,
        })?;
    }
    Ok(names)
}

fn leaving(appliance: &Appliance, now: &Entries) -> BTreeSet<String> {
    let stays = |bond: &str| {
        let mut links = appliance.interfaces.iter();
        links.any(|i| i.is_bond() && i.name == bond && !i.disabled)
    };
    let in_use = now.iter().filter(|(_, entry)| entry.state != State::Off);
    let leaving = in_use.filter(|(bond, _)| !stays(bond));
    leaving.map(|(bond, _)| bond.clone()).collect()
}

/// The agent runs with the configuration from before [`before_firewall`] again,
/// which had closed `names`. They open when it holds them.
pub(crate) fn firewall_restored(names: BTreeSet<String>) -> Result<()> {
    ask(&Request {
        step: Step::Return,
        bonds: Bonds::new(),
        names,
        restore: true,
    })
    .map(drop)
}

/// Before a commit changes any link. `anew` are the devices it deletes, perhaps to
/// make them again. Nothing has been changed when this fails; with [`NotClosed`],
/// the configuration can be applied without the members of those bonds.
pub(crate) fn before_links(
    appliance: &Appliance,
    anew: &BTreeSet<String>,
    verify: Verify,
) -> Result<()> {
    let bonds = wanted(appliance);
    let store = Store::system();
    if bonds.is_empty() && store.entries()?.is_empty() && store.failed().is_none() {
        return Ok(());
    }
    let not_closed = ask(&Request {
        step: Step::Close,
        bonds,
        names: anew.clone(),
        restore: verify == Verify::Restore,
    })?;
    if not_closed.bonds.is_empty() {
        return Ok(());
    }
    Err(not_closed.into())
}

/// The devices to delete are deleted, and the links that leave a bond are down.
pub(crate) fn links_released(appliance: &Appliance, verify: Verify) -> Result<()> {
    if Store::system().entries()?.is_empty() {
        return Ok(());
    }
    ask(&Request {
        step: Step::Settle,
        bonds: wanted(appliance),
        names: BTreeSet::new(),
        restore: verify == Verify::Restore,
    })
    .map(drop)
}

/// The agent has left the zoned bonds in `names`.
pub(crate) fn hold_too(appliance: &Appliance, names: &BTreeSet<String>) -> Result<()> {
    let mut bonds = wanted(appliance);
    bonds.retain(|bond, _| names.contains(bond));
    if bonds.is_empty() {
        return Ok(());
    }
    let store = Store::system();
    store.change(|now| left(&bonds, now), |_, _, _| None)?;
    wake_release(&store);
    Ok(())
}

fn left(bonds: &Bonds, now: &Entries) -> Entries {
    let turn = next_turn(now);
    let mut next = now.clone();
    for (name, bond) in bonds {
        let old = now.get(name);
        let state = match old.map(|old| old.state) {
            Some(state @ (State::Waits { .. } | State::Off)) => state,
            Some(State::Open) | None => State::Waits { replaced: None },
        };
        let entry = Entry {
            state,
            turn,
            cards: old.map_or_else(|| bond.cards.clone(), |old| old.cards.clone()),
            above: old.map_or_else(|| bond.above.clone(), |old| old.above.clone()),
        };
        next.insert(name.clone(), entry);
    }
    next
}

/// A restart, since a unit that has just seen the last bond open is about to end
/// and would not look again.
fn wake_release(store: &Store) {
    let waits = |entries: Entries| {
        entries
            .values()
            .any(|e| matches!(e.state, State::Waits { .. }))
    };
    if store.entries().is_ok_and(|entries| !waits(entries)) {
        return;
    }
    if let Err(error) = system::service_restart_nowait(RELEASE_UNIT) {
        eprintln!("warning: a closed bond waits for {RELEASE_UNIT}: {error:#}");
    }
}

/// Before networkd starts. Returns what the boot is to apply: the configuration as
/// it is, or without the members of bonds that could not be closed. The boot goes
/// on then, since the way in that is left may be a link without a zone.
pub(crate) fn before_boot(appliance: Appliance) -> Result<Appliance> {
    close_or_empty(&Store::system(), appliance, &KERNEL)
}

fn close_or_empty(store: &Store, appliance: Appliance, kernel: &Kernel) -> Result<Appliance> {
    let request = Request {
        step: Step::Close,
        bonds: wanted(&appliance),
        names: BTreeSet::new(),
        restore: true,
    };
    let not_closed = match run(store, &request, kernel) {
        Ok(not_closed) => not_closed,
        Err(error) => NotClosed {
            bonds: zoned(&request.bonds),
            why: format!("{error:#}"),
        },
    };
    if not_closed.bonds.is_empty() {
        return Ok(appliance);
    }
    Ok(empty(store, appliance, &not_closed))
}

fn zoned(bonds: &Bonds) -> BTreeSet<String> {
    let zoned = bonds.iter().filter(|(_, bond)| !bond.disabled);
    zoned.map(|(name, _)| name.clone()).collect()
}

/// Whether the bonds have no members already. A commit goes on without them then:
/// what it changes may be what the box needs.
pub(crate) fn are_empty(not_closed: &NotClosed) -> bool {
    let failed = Store::system().failed();
    failed.is_some_and(|(bonds, _)| not_closed.bonds.is_subset(&bonds))
}

/// `appliance` without the members of the bonds that could not be closed.
pub(crate) fn emptied(appliance: &Appliance, not_closed: &NotClosed) -> Appliance {
    empty(&Store::system(), appliance.clone(), not_closed)
}

fn empty(store: &Store, appliance: Appliance, not_closed: &NotClosed) -> Appliance {
    let why = format!("{not_closed}. It has no members. Commit again to retry");
    let names: Vec<&str> = not_closed.bonds.iter().map(String::as_str).collect();
    eprintln!("error: {}: {why}", names.join(" "));
    if let Err(error) = store.set_failed(&not_closed.bonds, &why) {
        eprintln!("warning: recording it: {error:#}");
    }
    without_members(appliance, &not_closed.bonds)
}

/// The bonds that were left without members. A commit makes them anew, closed like
/// any other.
pub(crate) fn left_empty(appliance: &Appliance) -> BTreeSet<String> {
    let failed = Store::system().failed();
    still_bonds(
        appliance,
        failed.map(|(bonds, _)| bonds).unwrap_or_default(),
    )
}

fn still_bonds(appliance: &Appliance, failed: BTreeSet<String>) -> BTreeSet<String> {
    let bonds = appliance.interfaces.iter().filter(|i| i.is_bond());
    let bonds: BTreeSet<&str> = bonds.map(|i| i.name.as_str()).collect();
    failed
        .into_iter()
        .filter(|name| bonds.contains(name.as_str()))
        .collect()
}

/// Whether `link` is a bond that lets nothing in, up or not.
pub(crate) fn is_closed(link: &str) -> bool {
    let store = Store::system();
    let entries = store.entries().unwrap_or_default();
    entries.get(link).is_some_and(|e| e.state != State::Open)
        || store
            .failed()
            .is_some_and(|(bonds, _)| bonds.contains(link))
}

/// The lines `show interfaces` adds: for a bond that is up and still closed, and
/// for one without members.
pub(crate) fn show_lines() -> String {
    let store = Store::system();
    let up = |bond: &str| link_index(bond).is_some() && !link_down(bond);
    lines(&store.entries().unwrap_or_default(), up, store.failed())
}

fn lines(
    entries: &Entries,
    up: impl Fn(&str) -> bool,
    failed: Option<(BTreeSet<String>, String)>,
) -> String {
    let closed = entries.iter().filter(|(_, e)| e.state != State::Open);
    let closed = closed.filter(|(bond, _)| up(bond)).map(|(bond, _)| {
        format!(
            "{bond}: up, and lets nothing in until the firewall holds it. Check: \
             systemctl status velstra {RELEASE_UNIT}\n"
        )
    });
    let failed = failed.into_iter().flat_map(|(bonds, why)| {
        let line = move |bond: String| format!("{bond}: {why}\n");
        bonds.into_iter().map(line)
    });
    closed.chain(failed).collect()
}

/// Whether the firewall holds `bond`, else what is missing.
fn held_by_firewall(bond: &str, replaced: Option<u32>) -> Result<(), String> {
    let index = link_index(bond).ok_or("it does not exist")?;
    if replaced == Some(index) {
        return Err("it is about to be made anew".into());
    }
    if link_down(bond) {
        return Err("it is down".into());
    }
    crate::hook_wait::filtered_and_settled(bond)?;
    if link_index(bond) != Some(index) {
        return Err("it was made anew".into());
    }
    Ok(())
}

/// `sentinel release-bonds`, the release unit: open each bond that waits once the
/// firewall holds it, and end when none is left. What keeps a bond closed longer
/// than a start takes goes to the journal, once for each reason.
pub fn release() -> Result<()> {
    release_from(&Store::system(), held_by_firewall, std::thread::sleep)
}

fn release_from(
    store: &Store,
    firewall: impl Fn(&str, Option<u32>) -> Result<(), String>,
    sleep: impl Fn(Duration),
) -> Result<()> {
    let start = Instant::now();
    let mut said: BTreeMap<String, String> = BTreeMap::new();
    let mut is_loaded = false;
    loop {
        let mut entries = store.entries()?;
        entries.retain(|_, entry| matches!(entry.state, State::Waits { .. }));
        if entries.is_empty() {
            return Ok(());
        }
        let late = start.elapsed() >= HELD_ALERT_AFTER;
        let mut say = |bond: &str, why: String| {
            if late && said.get(bond) != Some(&why) {
                eprintln!("{bond}: still closed: {why}");
                said.insert(bond.to_owned(), why);
            }
        };
        // It may not be in force: whoever closed the bonds was interrupted, or the
        // ruleset was flushed.
        if !is_loaded && let Err(error) = store.change(Entries::clone, |_, _, _| None) {
            for bond in entries.keys() {
                say(bond, format!("the table cannot be loaded: {error:#}"));
            }
            sleep(LONG_PAUSE);
            continue;
        }
        is_loaded = true;
        entries.retain(|bond, entry| {
            let State::Waits { replaced } = entry.state else {
                return false;
            };
            firewall(bond, replaced)
                .map_err(|why| say(bond, why))
                .is_ok()
        });
        if entries.is_empty() {
            sleep(if late { LONG_PAUSE } else { PAUSE });
            continue;
        }
        let opened = open(store, &entries)?;
        for bond in opened {
            eprintln!("{bond}: open, the firewall holds it");
        }
    }
}

/// Open the bonds in `seen`, except one that has been closed again since: that one
/// has another turn.
fn open(store: &Store, seen: &Entries) -> Result<Vec<String>> {
    let mut opened = Vec::new();
    store
        .change(
            |now| {
                let mut next = now.clone();
                for (bond, entry) in &mut next {
                    if seen.get(bond) == Some(entry) {
                        entry.state = State::Open;
                        opened.push(bond.clone());
                    }
                }
                next
            },
            |_, _, _| None,
        )
        .context("opening a bond the firewall holds")?;
    Ok(opened)
}

#[cfg(test)]
#[path = "bond_hold_tests.rs"]
mod tests;
