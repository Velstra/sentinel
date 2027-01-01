//! The nftables table that closes bonds, and the file that says what is in it.
//! What closes and opens a bond is in [`crate::bond_hold`].

use std::{
    collections::{BTreeMap, BTreeSet},
    os::fd::AsRawFd as _,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use crate::system;

/// The table, in both families it is created in (`inet`, `arp`).
pub(crate) const TABLE: &str = "sentinel_bond_hold";
const DIR: &str = "/run/sentinel";
/// The bonds of the table, one per line (see [`print`]), for everybody to read.
pub(crate) const HELD: &str = "bond-hold";
const RULES: &str = "bond-hold.nft";
/// The names that the table is known to drop. [`HELD`] can name more: a bond that is
/// to be closed and is not yet.
const IN_FORCE: &str = "bond-hold.in-force";
const LOCK: &str = "bond-hold.lock";
/// Present while bonds have no members because the table could not be installed:
/// their names in the first line, then why.
const FAILED: &str = "bond-hold.failed";

/// Ahead of anything else on the hooks: nothing should see these packets.
const PRIORITY: i32 = -300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// The firewall holds it.
    Open,
    /// Closed until the firewall holds it. `replaced` is the index of the device
    /// that a commit is about to replace: that one being filtered says nothing
    /// about the next.
    Waits { replaced: Option<u32> },
    /// Disabled: closed until a commit says otherwise.
    Off,
}

/// A bond in the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) state: State,
    /// Counts up each time the bond is closed, also when it was: who has looked at
    /// the bond before that must not open it.
    pub(crate) turn: u64,
    /// Its members. They are in the table whatever the state is: a member that
    /// belongs to its bond receives nothing under its own name.
    pub(crate) cards: BTreeSet<String>,
    /// The links on top of it, such as VLANs. Closed and open with the bond.
    pub(crate) above: BTreeSet<String>,
}

pub(crate) type Entries = BTreeMap<String, Entry>;

/// The names that the table drops.
pub(crate) fn dropped(entries: &Entries) -> BTreeSet<&str> {
    let closed = entries.iter().filter(|(_, e)| e.state != State::Open);
    let bonds = closed.flat_map(|(bond, entry)| entry.above.iter().chain([bond]));
    let cards = entries.values().flat_map(|entry| &entry.cards);
    bonds.chain(cards).map(String::as_str).collect()
}

/// The ruleset that installs the table for `entries`, replacing it if present, or
/// removes it when nothing is to be dropped. One transaction either way: creating
/// an empty table first makes the delete valid whether or not the table exists.
pub(crate) fn render(entries: &Entries) -> String {
    let mut text: String = ["inet", "arp"]
        .map(|family| format!("table {family} {TABLE} {{}}\ndelete table {family} {TABLE}\n"))
        .concat();
    let names: Vec<String> = dropped(entries)
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect();
    if names.is_empty() {
        return text;
    }
    let names = names.join(", ");
    for (family, hook) in [("inet", "prerouting"), ("arp", "input")] {
        text.push_str(&format!(
            "table {family} {TABLE} {{\n \
             comment \"Sentinel: bonds the firewall does not hold, and the members of bonds\"\n \
             chain {hook} {{\n  type filter hook {hook} priority {PRIORITY}; policy accept;\n  \
             iifname {{ {names} }} counter drop\n }}\n}}\n"
        ));
    }
    text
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

/// `bond state turn members links-above`, a list being `-` or `a,b`.
pub(crate) fn print(entries: &Entries) -> String {
    let list = |names: &BTreeSet<String>| match names.is_empty() {
        true => "-".to_owned(),
        false => names.iter().cloned().collect::<Vec<_>>().join(","),
    };
    let line = |(bond, entry): (&String, &Entry)| {
        let state = match entry.state {
            State::Open => "open".to_owned(),
            State::Off => "off".to_owned(),
            State::Waits { replaced: None } => "waits".to_owned(),
            State::Waits { replaced: Some(i) } => format!("waits:{i}"),
        };
        let (cards, above) = (list(&entry.cards), list(&entry.above));
        format!("{bond} {state} {} {cards} {above}\n", entry.turn)
    };
    entries.iter().map(line).collect()
}

/// A line that cannot be read in full names a bond that waits: that one is looked
/// at, shown and opened like any other.
pub(crate) fn parse(text: &str) -> Entries {
    let list = |word: Option<&str>| -> BTreeSet<String> {
        let names = word.unwrap_or("-").split(',');
        names.filter(|n| *n != "-").map(str::to_owned).collect()
    };
    let entry = |line: &str| {
        let mut words = line.split_whitespace();
        let bond = words.next()?.to_owned();
        let state = match words.next() {
            Some("open") => State::Open,
            Some("off") => State::Off,
            word => State::Waits {
                replaced: word
                    .and_then(|word| word.strip_prefix("waits:"))
                    .and_then(|index| index.parse().ok()),
            },
        };
        let turn = words.next().and_then(|turn| turn.parse().ok());
        let entry = Entry {
            state,
            turn: turn.unwrap_or(0),
            cards: list(words.next()),
            above: list(words.next()),
        };
        Some((bond, entry))
    };
    text.lines().filter_map(entry).collect()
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

/// The table and the files that describe it.
pub(crate) struct Store<'a> {
    pub(crate) dir: PathBuf,
    pub(crate) load: &'a dyn Fn(&Path) -> Result<()>,
}

impl Store<'static> {
    pub(crate) fn system() -> Self {
        Self {
            dir: DIR.into(),
            load: &nft,
        }
    }
}

impl Store<'_> {
    pub(crate) fn entries(&self) -> Result<Entries> {
        match std::fs::read_to_string(self.dir.join(HELD)) {
            Ok(text) => Ok(parse(&text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Entries::new()),
            Err(error) => Err(error).context("reading which bonds are closed"),
        }
    }

    /// Replace the entries by what `next` makes of them. The table is loaded also
    /// when nothing changes: somebody may have flushed the ruleset. If it does not
    /// load, the old one is in force, and `without`, given the old entries, the new
    /// ones and the names that the old table drops, says what describes it from now
    /// on, or `None` if that is to remain as it was.
    ///
    /// A commit and the release unit do this at the same time, so one waits for
    /// the other.
    pub(crate) fn change(
        &self,
        next: impl FnOnce(&Entries) -> Entries,
        without: impl FnOnce(&Entries, &Entries, &BTreeSet<String>) -> Option<Entries>,
    ) -> Result<()> {
        let lock = std::fs::File::create(self.dir.join(LOCK)).context("bonds: the lock")?;
        // SAFETY: the descriptor is open for the whole call; closing it unlocks.
        let locked = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };
        ensure!(
            locked == 0,
            "bonds: the lock: {}",
            std::io::Error::last_os_error()
        );
        let now = self.entries()?;
        let next = next(&now);
        if now.is_empty() && next.is_empty() {
            return Ok(());
        }
        dropped(&next).into_iter().try_for_each(check_name)?;
        next.keys().try_for_each(|bond| check_name(bond))?;
        // A bond is named before it is closed and until it is open, whatever
        // interrupts this: one that is closed and not named is never opened.
        self.write(&either(&now, &next))?;
        let rules = self.dir.join(RULES);
        system::install_file(&rules, &render(&next))?;
        let old = self.in_force();
        let new: BTreeSet<String> = dropped(&next).into_iter().map(str::to_owned).collect();
        // What both drop is dropped whichever of them is in force.
        self.write_in_force(&old.intersection(&new).cloned().collect())?;
        if let Err(error) = (self.load)(&rules) {
            self.write_in_force(&old)?;
            self.write(&without(&now, &next, &old).unwrap_or(now))?;
            return Err(error);
        }
        self.write_in_force(&new)?;
        self.write(&next)
    }

    /// Without the file, nothing is known to be dropped.
    fn in_force(&self) -> BTreeSet<String> {
        let names = std::fs::read_to_string(self.dir.join(IN_FORCE)).unwrap_or_default();
        names.split_whitespace().map(str::to_owned).collect()
    }

    fn write_in_force(&self, names: &BTreeSet<String>) -> Result<()> {
        let names: String = names.iter().map(|name| format!("{name}\n")).collect();
        system::install_file(&self.dir.join(IN_FORCE), &names)
    }

    fn write(&self, entries: &Entries) -> Result<()> {
        let path = self.dir.join(HELD);
        if entries.is_empty() {
            system::remove_file(&path)
        } else {
            system::install_file(&path, &print(entries))
        }
    }

    /// The bonds that have no members since the table failed, and why.
    pub(crate) fn failed(&self) -> Option<(BTreeSet<String>, String)> {
        let text = std::fs::read_to_string(self.dir.join(FAILED)).ok()?;
        let (bonds, why) = text.split_once('\n')?;
        let bonds = bonds.split_whitespace().map(str::to_owned).collect();
        Some((bonds, why.trim().to_owned()))
    }

    pub(crate) fn set_failed(&self, bonds: &BTreeSet<String>, why: &str) -> Result<()> {
        let path = self.dir.join(FAILED);
        if bonds.is_empty() {
            return match path.exists() {
                true => system::remove_file(&path),
                false => Ok(()),
            };
        }
        let names = bonds.iter().cloned().collect::<Vec<_>>().join(" ");
        system::install_file(&path, &format!("{names}\n{why}\n"))
    }
}

/// What holds as long as nobody knows whether the table is that of `now` or that
/// of `next`: a bond that is closed in one of them is not said to be open.
pub(crate) fn either(now: &Entries, next: &Entries) -> Entries {
    let mut both = now.clone();
    for (bond, new) in next {
        let old = now.get(bond);
        let is_closed = old.is_some_and(|old| old.state != State::Open);
        let state = match new.state {
            State::Open if is_closed => State::Waits { replaced: None },
            state => state,
        };
        let with = |new: &BTreeSet<String>, old: Option<&BTreeSet<String>>| {
            old.into_iter().flatten().chain(new).cloned().collect()
        };
        let entry = Entry {
            state,
            turn: new.turn,
            cards: with(&new.cards, old.map(|old| &old.cards)),
            above: with(&new.above, old.map(|old| &old.above)),
        };
        both.insert(bond.clone(), entry);
    }
    both
}
