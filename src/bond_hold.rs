//! A bond with a zone lets nothing in until the firewall holds it.
//!
//! networkd leaves a zoned link down until the agent has hooked it
//! ([`crate::net::held_until_attached`]). A bond is closed by an nftables table on
//! top of that. The table names the bond and its members, and a name needs no
//! device to exist, so it covers a card that is plugged in later and a bond that is
//! made anew. It is in place before networkd builds the bond, at boot and in a
//! commit, and `sentinel-bond-release.service` takes a bond out of it once the bond
//! is up, carries the hooks its policy needs and the agent has its configuration in
//! force ([`release`]). Until then the bond counts as held wherever a held link is
//! shown.
//!
//! Without a bond that waits there is no table. An SPB port is never the member
//! of a bond, so [`crate::spb_isolation`] has nothing to do with this.

use std::{
    collections::{BTreeMap, BTreeSet},
    os::fd::AsRawFd as _,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use crate::{
    config::Appliance,
    held_links::{HELD_ALERT_AFTER, link_down, link_index},
    system,
};

/// The table, in both families it is created in (`inet`, `arp`).
const TABLE: &str = "sentinel_bond_hold";
const DIR: &str = "/run/sentinel";
/// The closed bonds, one per line: the name, the index of the device it is to
/// replace or `-`, and the members. What the table holds, for everybody to read.
const HELD: &str = "bond-hold";
const RULES: &str = "bond-hold.nft";
const LOCK: &str = "bond-hold.lock";
/// Present while the table could not be installed at boot: the bonds without
/// members in the first line, then why.
const FAILED: &str = "bond-hold.failed";

const RELEASE_UNIT: &str = "sentinel-bond-release.service";

/// Ahead of anything else on the hooks: nothing should see these packets.
const PRIORITY: i32 = -300;

const PAUSE: Duration = Duration::from_millis(100);
/// The pause for a bond that has waited longer than a normal start takes.
const LONG_PAUSE: Duration = Duration::from_secs(1);

/// The closed bonds by name.
type Closed = BTreeMap<String, Wait>;

/// What is known of a closed bond.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Wait {
    /// The index of the device that a commit is about to replace: that one being
    /// filtered says nothing about the next.
    replaced: Option<u32>,
    members: BTreeSet<String>,
}

/// Bonds and their members.
pub(crate) type Bonds = BTreeMap<String, BTreeSet<String>>;

/// The bonds that wait for the firewall: enabled and in a zone.
pub(crate) fn zoned(appliance: &Appliance) -> Bonds {
    let bonds = appliance.interfaces.iter().filter(|i| i.is_bond());
    bonds
        .filter(|i| crate::net::held_until_attached(i))
        .map(|i| (i.name.clone(), i.members.iter().cloned().collect()))
        .collect()
}

/// The ruleset that installs the table for `bonds`, replacing it if present, or
/// removes it when there are none. One transaction either way: creating an empty
/// table first makes the delete valid whether or not the table exists.
fn render(bonds: &Closed) -> String {
    let mut text: String = ["inet", "arp"]
        .map(|family| format!("table {family} {TABLE} {{}}\ndelete table {family} {TABLE}\n"))
        .concat();
    if bonds.is_empty() {
        return text;
    }
    let names: Vec<String> = names(bonds).iter().map(|n| format!("\"{n}\"")).collect();
    let names = names.join(", ");
    for (family, hook) in [("inet", "prerouting"), ("arp", "input")] {
        text.push_str(&format!(
            "table {family} {TABLE} {{\n \
             comment \"Sentinel: closed until the firewall holds the bond\"\n \
             chain {hook} {{\n  type filter hook {hook} priority {PRIORITY}; policy accept;\n  \
             iifname {{ {names} }} counter drop\n }}\n}}\n"
        ));
    }
    text
}

fn names(bonds: &Closed) -> BTreeSet<&String> {
    let members = bonds.values().flat_map(|wait| &wait.members);
    bonds.keys().chain(members).collect()
}

/// A name goes into the ruleset quoted, so only that of an interface may.
fn check_name(link: &str) -> Result<()> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    ensure!(
        !link.is_empty() && link.len() < 16 && link.bytes().all(allowed),
        "{link:?} is not an interface name"
    );
    Ok(())
}

fn parse(text: &str) -> Closed {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let bond = words.next()?.to_owned();
            let replaced = words.next().and_then(|index| index.parse().ok());
            let members = words.map(str::to_owned).collect();
            Some((bond, Wait { replaced, members }))
        })
        .collect()
}

fn print(bonds: &Closed) -> String {
    let line = |(bond, wait): (&String, &Wait)| {
        let replaced = wait
            .replaced
            .map_or("-".to_owned(), |index| index.to_string());
        let members: String = wait.members.iter().map(|m| format!(" {m}")).collect();
        format!("{bond} {replaced}{members}\n")
    };
    bonds.iter().map(line).collect()
}

/// The table and the files that describe it.
struct Store<'a> {
    dir: PathBuf,
    load: &'a dyn Fn(&Path) -> Result<()>,
}

/// Load a ruleset into the kernel.
fn nft(rules: &Path) -> Result<()> {
    let rules = rules.to_str().context("the path of the ruleset")?;
    let output = system::escalated_output("nft", &["--file", rules])?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

impl Store<'static> {
    fn system() -> Self {
        Self {
            dir: DIR.into(),
            load: &nft,
        }
    }
}

impl Store<'_> {
    fn closed(&self) -> Result<Closed> {
        match std::fs::read_to_string(self.dir.join(HELD)) {
            Ok(text) => Ok(parse(&text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Closed::new()),
            Err(error) => Err(error).context("reading which bonds are closed"),
        }
    }

    /// Replace the closed bonds by what `next` makes of them. A commit and the
    /// release unit do this at the same time, so one waits for the other.
    fn change(&self, next: impl FnOnce(&Closed) -> Closed) -> Result<()> {
        let lock = std::fs::File::create(self.dir.join(LOCK)).context("bonds: the lock")?;
        // SAFETY: the descriptor is open for the whole call; closing it unlocks.
        let locked = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };
        ensure!(
            locked == 0,
            "bonds: the lock: {}",
            std::io::Error::last_os_error()
        );
        let now = self.closed()?;
        let next = next(&now);
        if now.is_empty() && next.is_empty() {
            return Ok(());
        }
        names(&next)
            .into_iter()
            .try_for_each(|name| check_name(name))?;
        // A bond is named before it is closed and until it is open, whatever
        // interrupts this: one that is closed and not named is never opened.
        let mut both = now.clone();
        both.extend(next.clone());
        self.write(&both)?;
        let rules = self.dir.join(RULES);
        system::install_file(&rules, &render(&next))?;
        if let Err(error) = (self.load)(&rules) {
            self.write(&now)?;
            return Err(error);
        }
        self.write(&next)
    }

    fn write(&self, bonds: &Closed) -> Result<()> {
        let path = self.dir.join(HELD);
        if bonds.is_empty() {
            system::remove_file(&path)
        } else {
            system::install_file(&path, &print(bonds))
        }
    }

    /// The bonds that lack their members since the table failed at boot, and why.
    fn failed(&self) -> Option<(BTreeSet<String>, String)> {
        let text = std::fs::read_to_string(self.dir.join(FAILED)).ok()?;
        let (bonds, why) = text.split_once('\n')?;
        let bonds = bonds.split_whitespace().map(str::to_owned).collect();
        Some((bonds, why.trim().to_owned()))
    }
}

/// The bonds to close out of `bonds`, those of the configuration that is about to
/// be applied. One in `replaced` is made anew. One that carries traffic through
/// the firewall is left alone, and one that is closed stays so until the release
/// unit opens it.
fn to_close(bonds: &Bonds, replaced: &BTreeSet<String>, now: &Closed, kernel: &Kernel) -> Closed {
    let close = |(bond, members): (&String, &BTreeSet<String>)| {
        let mut wait = Wait {
            replaced: None,
            members: members.clone(),
        };
        if replaced.contains(bond) {
            wait.replaced = (kernel.index)(bond);
            // Those it has now are let go before the next one takes its own.
            wait.members.extend((kernel.members)(bond));
        } else if !now.contains_key(bond) && (kernel.filtered)(bond) {
            return None;
        }
        Some((bond.clone(), wait))
    };
    bonds.iter().filter_map(close).collect()
}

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

/// `sentinel hold-bonds`: close `bonds`, each given as `bond=member,member`, and no
/// other, before networkd builds them. Root only.
pub fn hold(bonds: &[String], replaced: &[String]) -> Result<()> {
    let bonds = bonds.iter().map(|bond| {
        let (bond, members) = bond.split_once('=').unwrap_or((bond, ""));
        let members = members.split(',').filter(|member| !member.is_empty());
        (bond.to_owned(), members.map(str::to_owned).collect())
    });
    let bonds: Bonds = bonds.collect();
    let replaced = replaced.iter().cloned().collect();
    let store = Store::system();
    store
        .change(|now| to_close(&bonds, &replaced, now, &KERNEL))
        .context("closing the bonds until the firewall holds them")?;
    wake_release(&store);
    Ok(())
}

/// Close `bonds` in addition to those that are: the agent has left them.
pub(crate) fn hold_too(bonds: Bonds) -> Result<()> {
    if bonds.is_empty() {
        return Ok(());
    }
    let store = Store::system();
    store.change(|now| {
        let wait = |members| Wait {
            replaced: None,
            members,
        };
        let more = bonds.into_iter().map(|(bond, m)| (bond, wait(m)));
        now.clone().into_iter().chain(more).collect()
    })?;
    wake_release(&store);
    Ok(())
}

/// A restart, since a unit that has just seen the last bond open is about to end
/// and would not look again.
fn wake_release(store: &Store) {
    if store.closed().is_ok_and(|closed| closed.is_empty()) {
        return;
    }
    if let Err(error) = system::service_restart_nowait(RELEASE_UNIT) {
        eprintln!("warning: a closed bond waits for {RELEASE_UNIT}: {error:#}");
    }
}

/// Before a commit changes any link. `replaced` are the devices it makes anew.
/// Nothing has been changed when this fails.
pub(crate) fn before_commit(appliance: &Appliance, replaced: &BTreeSet<String>) -> Result<()> {
    let bonds = zoned(appliance);
    let store = Store::system();
    if !bonds.is_empty() || !store.closed()?.is_empty() {
        let replaced = replaced.iter().filter(|name| bonds.contains_key(*name));
        let replaced: Vec<String> = replaced.cloned().collect();
        let bonds = bonds.into_iter().map(|(bond, members)| {
            let members: Vec<String> = members.into_iter().collect();
            format!("{bond}={}", members.join(","))
        });
        let bonds: Vec<String> = bonds.collect();
        if system::is_root() {
            hold(&bonds, &replaced)?;
        } else {
            hold_escalated(&bonds, &replaced)?;
        }
    }
    if store.failed().is_some() {
        system::remove_file(&store.dir.join(FAILED))?;
    }
    Ok(())
}

fn hold_escalated(bonds: &[String], replaced: &[String]) -> Result<()> {
    let mut args = vec!["hold-bonds"];
    args.extend(replaced.iter().flat_map(|bond| ["--replaced", bond]));
    args.push("--");
    args.extend(bonds.iter().map(String::as_str));
    let output = system::escalated_output("sentinel-self", &args)?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Before networkd starts. Returns what the boot is to apply: the configuration as
/// it is, or without the members of bonds that could not be closed. The boot goes
/// on then, since the way in that is left may be a link without a zone.
pub(crate) fn before_boot(appliance: Appliance) -> Result<Appliance> {
    close_or_empty(&Store::system(), appliance)
}

fn close_or_empty(store: &Store, appliance: Appliance) -> Result<Appliance> {
    let bonds = zoned(&appliance);
    let none = BTreeSet::new();
    let closed = store.change(|now| to_close(&bonds, &none, now, &KERNEL));
    let failed = store.dir.join(FAILED);
    let Err(error) = closed else {
        if store.failed().is_some() {
            system::remove_file(&failed)?;
        }
        return Ok(appliance);
    };
    let names = bonds.keys().cloned().collect::<Vec<_>>().join(" ");
    let why = format!(
        "closing the bond until the firewall holds it failed: {error:#}. It has no members. \
         Commit again to retry"
    );
    eprintln!("error: {names}: {why}");
    if let Err(error) = system::install_file(&failed, &format!("{names}\n{why}\n")) {
        eprintln!("warning: recording it: {error:#}");
    }
    Ok(without_members(appliance, &bonds))
}

/// The members are off, so that neither networkd nor the HA guard of the agent
/// raises them as links of their own.
fn without_members(mut appliance: Appliance, bonds: &Bonds) -> Appliance {
    let left_out: BTreeSet<String> = appliance
        .interfaces
        .iter_mut()
        .filter(|i| bonds.contains_key(&i.name))
        .flat_map(|bond| std::mem::take(&mut bond.members))
        .collect();
    let members = appliance.interfaces.iter_mut();
    members
        .filter(|i| left_out.contains(&i.name))
        .for_each(|member| member.disabled = true);
    appliance
}

/// The bonds that the boot left without members. A commit makes them anew, closed
/// like any other.
pub(crate) fn emptied_at_boot(appliance: &Appliance) -> BTreeSet<String> {
    let failed = Store::system().failed();
    emptied(
        appliance,
        failed.map(|(bonds, _)| bonds).unwrap_or_default(),
    )
}

fn emptied(appliance: &Appliance, failed: BTreeSet<String>) -> BTreeSet<String> {
    let bonds = appliance.interfaces.iter().filter(|i| i.is_bond());
    let bonds: BTreeSet<&str> = bonds.map(|i| i.name.as_str()).collect();
    failed
        .into_iter()
        .filter(|name| bonds.contains(name.as_str()))
        .collect()
}

/// Whether `link` is a bond that waits for the firewall, up or not.
pub(crate) fn waits(link: &str) -> bool {
    let store = Store::system();
    store.closed().is_ok_and(|closed| closed.contains_key(link))
        || store
            .failed()
            .is_some_and(|(bonds, _)| bonds.contains(link))
}

/// The lines `show interfaces` adds: for a bond that is up and still closed, and
/// for one without members.
pub(crate) fn show_lines() -> String {
    let store = Store::system();
    let up = |bond: &str| link_index(bond).is_some() && !link_down(bond);
    lines(&store.closed().unwrap_or_default(), up, store.failed())
}

fn lines(
    closed: &Closed,
    up: impl Fn(&str) -> bool,
    failed: Option<(BTreeSet<String>, String)>,
) -> String {
    let closed = closed.keys().filter(|bond| up(bond)).map(|bond| {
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
    crate::hook_wait::filtered(bond)
}

/// `sentinel release-bonds`, the release unit: open each closed bond once the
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
    loop {
        let closed = store.closed()?;
        if closed.is_empty() {
            return Ok(());
        }
        let late = start.elapsed() >= HELD_ALERT_AFTER;
        let mut open = Closed::new();
        for (bond, wait) in closed {
            match firewall(&bond, wait.replaced) {
                Ok(()) => drop(open.insert(bond, wait)),
                Err(why) if late && said.get(&bond) != Some(&why) => {
                    eprintln!("{bond}: still closed: {why}");
                    said.insert(bond, why);
                }
                Err(_) => {}
            }
        }
        if !open.is_empty() {
            // Closed again by a commit since the look: that entry stays.
            store
                .change(|now| {
                    let mut left = now.clone();
                    left.retain(|bond, wait| open.get(bond) != Some(wait));
                    left
                })
                .context("opening a bond the firewall holds")?;
            let still = store.closed()?;
            for bond in open.keys().filter(|bond| !still.contains_key(*bond)) {
                eprintln!("{bond}: open, the firewall holds it");
            }
            continue;
        }
        sleep(if late { LONG_PAUSE } else { PAUSE });
    }
}

#[cfg(test)]
#[path = "bond_hold_tests.rs"]
mod tests;
