use std::{
    cell::{Cell, RefCell},
    path::{Path, PathBuf},
};

use super::*;
use crate::bond_table::{HELD, TABLE, parse, print, render};

const BOX: &str = "[system]\nhostname = \"fw\"\n[zone.wan]\n[zone.lan]\n\
    [[interface]]\nname = \"eth0\"\n[[interface]]\nname = \"eth1\"\n\
    [[interface]]\nname = \"eth2\"\nzone = \"lan\"\n";

fn bond(name: &str, member: &str, more: &str) -> String {
    format!("[[interface]]\nname = \"{name}\"\ntype = \"bond\"\nmember = [\"{member}\"]\n{more}")
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

const WAITS: State = State::Waits { replaced: None };

fn entry(state: State, turn: u64, cards: &[&str]) -> Entry {
    Entry {
        state,
        turn,
        cards: names(cards),
        above: BTreeSet::new(),
    }
}

fn entries(list: &[(&str, Entry)]) -> Entries {
    let own = |(name, entry): &(&str, Entry)| ((*name).to_owned(), entry.clone());
    list.iter().map(own).collect()
}

fn a_bond(disabled: bool, cards: &[&str]) -> Bond {
    Bond {
        disabled,
        cards: names(cards),
        above: BTreeSet::new(),
    }
}

fn bonds(list: &[(&str, Bond)]) -> Bonds {
    let own = |(name, bond): &(&str, Bond)| ((*name).to_owned(), bond.clone());
    list.iter().map(own).collect()
}

fn close(bonds: Bonds, anew: &[&str], restore: bool) -> Request {
    Request {
        step: Step::Close,
        bonds,
        names: names(anew),
        restore,
    }
}

fn settle(bonds: Bonds) -> Request {
    Request {
        step: Step::Settle,
        bonds,
        names: BTreeSet::new(),
        restore: false,
    }
}

/// Every bond is there with index 9 and nothing else: no hook, no member.
const IDLE: Kernel = Kernel {
    index: |_| Some(9),
    members: |_| BTreeSet::new(),
    filtered: |_| false,
};

const LIVE: Kernel = Kernel {
    filtered: |_| true,
    ..IDLE
};

fn works(dir: &Dir) -> Store<'static> {
    Store {
        dir: dir.path().into(),
        load: &|_| Ok(()),
    }
}

fn broken(dir: &Dir) -> Store<'static> {
    Store {
        dir: dir.path().into(),
        load: &|_| anyhow::bail!("no nft"),
    }
}

/// Write the entries down as if the table had them.
fn put(store: &Store, entries: &Entries) {
    store.change(|_| entries.clone(), |_, _, _| None).unwrap();
}

/// A directory of its own for each test, gone when the test ends.
struct Dir(PathBuf);

impl Dir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> Dir {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!("sentinel-bond-hold-{}-{next}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    std::fs::create_dir_all(&dir).unwrap();
    Dir(dir)
}

#[test]
fn a_bond_in_a_zone_waits_and_a_disabled_one_is_off() {
    let of = |more: &str| {
        let text = format!("{BOX}{}", bond("bond0", "eth1", more));
        wanted(&Appliance::from_toml(&text).unwrap())
    };
    let waits = bonds(&[("bond0", a_bond(false, &["eth1"]))]);
    let off = bonds(&[("bond0", a_bond(true, &["eth1"]))]);
    assert_eq!(of("zone = \"wan\"\n"), waits);
    assert!(of("").is_empty());
    assert_eq!(of("zone = \"wan\"\ndisabled = true\n"), off);
    assert_eq!(of("disabled = true\n"), off);
    // Every mode: which of them pass packets on while down is the kernel's affair.
    for mode in ["802.3ad", "balance-xor", "broadcast", "balance-alb"] {
        let more = format!("zone = \"wan\"\nbond-mode = \"{mode}\"\n");
        assert_eq!(of(&more), waits, "{mode}");
    }
    // A link of another kind stays down and needs no table.
    assert!(wanted(&Appliance::from_toml(BOX).unwrap()).is_empty());
}

#[test]
fn the_links_on_top_of_a_bond_belong_to_it() {
    let vlan = |name: &str, parent: &str, id: u16| {
        format!("[[interface]]\nname = \"{name}\"\nparent = \"{parent}\"\nvlan = {id}\n")
    };
    let text = [
        BOX.to_owned(),
        bond("bond0", "eth1", "zone = \"wan\"\n"),
        vlan("bond0.20", "bond0", 20),
        vlan("inner", "bond0.20", 7),
        vlan("eth2.5", "eth2", 5),
    ]
    .concat();
    let found = wanted(&Appliance::from_toml(&text).unwrap());
    assert_eq!(found["bond0"].above, names(&["bond0.20", "inner"]));
}

#[test]
fn the_members_of_a_disabled_bond_are_off_and_in_no_bond() {
    let more = "bond-mode = \"active-backup\"\n";
    let on = format!(
        "{BOX}{}[interface.bond]\nprimary = \"eth1\"\n",
        bond("bond0", "eth1", more)
    );
    let on = Appliance::from_toml(&on).unwrap();
    assert!(matches!(without_idle_cards(&on), Cow::Borrowed(_)));
    assert!(idle_cards(&on).is_empty());

    let mut off = on.clone();
    let is_bond = |i: &&mut Interface| i.name == "bond0";
    off.interfaces.iter_mut().find(is_bond).unwrap().disabled = true;
    assert_eq!(idle_cards(&off), BTreeSet::from(["eth1"]));
    let links = without_idle_cards(&off).into_owned();
    let link = |name: &str| links.interfaces.iter().find(|i| i.name == name).unwrap();
    assert!(link("bond0").disabled && link("bond0").members.is_empty());
    assert_eq!(link("bond0").bond.primary, None);
    assert!(link("eth1").disabled && !link("eth0").disabled);
}

#[test]
fn the_table_has_closed_bonds_and_the_members_of_all() {
    let mut three = entries(&[
        ("bond0", entry(WAITS, 1, &["eth1", "eth2"])),
        ("bond1", entry(State::Open, 2, &["eth3"])),
        ("up.1", entry(State::Off, 3, &[])),
    ]);
    three.get_mut("bond0").unwrap().above = names(&["bond0.20"]);
    three.get_mut("bond1").unwrap().above = names(&["bond1.20"]);
    let replaced = State::Waits { replaced: Some(7) };
    three.insert("z".into(), entry(replaced, 4, &[]));
    assert_eq!(parse(&print(&three)), three);
    let text = render(&three);
    for family in ["inet", "arp"] {
        let start = format!("table {family} {TABLE} {{}}\ndelete table {family} {TABLE}\n");
        assert!(text.contains(&start), "{text}");
    }
    let rule = "iifname { \"bond0\", \"bond0.20\", \"eth1\", \"eth2\", \"eth3\", \"up.1\", \"z\" } \
                counter drop";
    assert_eq!(text.matches(rule).count(), 2, "{text}");
    assert!(text.contains("type filter hook prerouting priority -300; policy accept;"));
    assert!(text.contains("type filter hook input priority -300; policy accept;"));
    // Nothing to drop, no table.
    for none in [
        Entries::new(),
        entries(&[("bond0", entry(State::Open, 1, &[]))]),
    ] {
        let none = render(&none);
        assert_eq!(none.matches("delete table").count(), 2);
        assert!(!none.contains("drop"));
    }
}

#[test]
fn a_line_cut_short_names_a_bond_that_waits() {
    assert_eq!(
        parse("bond0\n"),
        entries(&[("bond0", entry(WAITS, 0, &[]))])
    );
    let half = parse("bond0 wai\nbond1 off 3 eth1\n");
    assert_eq!(half["bond0"].state, WAITS);
    assert_eq!(half["bond1"], entry(State::Off, 3, &["eth1"]));
}

#[test]
fn only_the_name_of_an_interface_goes_into_the_ruleset() {
    let dir = dir();
    let store = works(&dir);
    put(
        &store,
        &entries(&[("bond0.20", entry(WAITS, 1, &["eth1"]))]),
    );
    for bad in ["a\" } accept", "sixteen-letters-", "a;b"] {
        for wrong in [
            (bad, entry(WAITS, 1, &[])),
            ("bond0", entry(WAITS, 1, &[bad])),
        ] {
            let wrong = entries(&[wrong]);
            store.change(|_| wrong, |_, _, _| None).unwrap_err();
        }
    }
}

#[test]
fn a_commit_closes_new_and_replaced_and_disabled_bonds_and_leaves_live_ones_open() {
    let kernel = Kernel {
        index: |name| (name != "new").then_some(9),
        members: |name| match name {
            "remade" => names(&["eth9"]),
            _ => BTreeSet::new(),
        },
        filtered: |name| name != "new",
    };
    let own = |name| (name, a_bond(false, &["eth1"]));
    let bonds = bonds(&[
        own("live"),
        own("new"),
        own("remade"),
        own("waiting"),
        own("back"),
        ("off", a_bond(true, &["eth1"])),
    ]);
    let now = entries(&[
        ("back", entry(State::Off, 6, &["eth1"])),
        ("live", entry(State::Open, 1, &["eth1", "left"])),
        ("off", entry(State::Open, 2, &["eth1"])),
        (
            "waiting",
            entry(State::Waits { replaced: Some(4) }, 3, &["eth1"]),
        ),
        ("deleted", entry(WAITS, 4, &["eth5"])),
    ]);
    let next = closing(&bonds, &names(&["remade", "deleted"]), &now, &kernel);
    let want = entries(&[
        ("back", entry(WAITS, 7, &["eth1"])),
        // One that is taken out is still in it.
        ("live", entry(State::Open, 7, &["eth1", "left"])),
        ("new", entry(WAITS, 7, &["eth1"])),
        // With the member it is about to let go.
        (
            "remade",
            entry(State::Waits { replaced: Some(9) }, 7, &["eth1", "eth9"]),
        ),
        ("off", entry(State::Off, 7, &["eth1"])),
        ("waiting", entry(WAITS, 7, &["eth1"])),
        // Closed until it is gone.
        ("deleted", entry(WAITS, 4, &["eth5"])),
    ]);
    assert_eq!(next, want);
    // Then only what the new configuration has remains.
    let after = settled(&bonds, &next);
    assert!(!after.contains_key("deleted"));
    assert_eq!(after["live"].cards, names(&["eth1"]));
    assert_eq!(after["remade"].cards, names(&["eth1"]));
    assert_eq!(after["off"].state, State::Off);
}

#[test]
fn a_bond_that_goes_is_closed_before_the_agent_hears_of_it() {
    let text = [
        BOX.to_owned(),
        bond("off", "eth1", "zone = \"wan\"\ndisabled = true\n"),
        bond("stays", "eth0", "zone = \"wan\"\n"),
    ]
    .concat();
    let appliance = Appliance::from_toml(&text).unwrap();
    let now = entries(&[
        ("gone", entry(State::Open, 1, &["eth5"])),
        ("off", entry(State::Open, 1, &["eth1"])),
        ("stays", entry(State::Open, 1, &["eth0"])),
        ("was-off", entry(State::Off, 1, &[])),
    ]);
    let gone = leaving(&appliance, &now);
    assert_eq!(gone, names(&["gone", "off"]));

    let dir = dir();
    let store = works(&dir);
    put(&store, &now);
    let request = |step, restore| Request {
        step,
        bonds: Bonds::new(),
        names: gone.clone(),
        restore,
    };
    // Without the table the commit is refused, and nothing has changed.
    run(&broken(&dir), &request(Step::Leave, false), &LIVE).unwrap_err();
    assert_eq!(store.entries().unwrap(), now);
    run(&store, &request(Step::Leave, false), &LIVE).unwrap();
    let closed = store.entries().unwrap();
    assert_eq!(
        (closed["gone"].state, closed["off"].state),
        (State::Off, State::Off)
    );
    assert_eq!(closed["stays"], now["stays"]);
    // The commit fails there: they wait for the agent.
    run(&store, &request(Step::Return, true), &LIVE).unwrap();
    let back = store.entries().unwrap();
    assert_eq!((back["gone"].state, back["off"].state), (WAITS, WAITS));
    assert!(back["off"].turn > closed["off"].turn);
}

#[test]
fn a_bond_without_a_zone_leaves_the_table_when_the_links_are_released() {
    let dir = dir();
    let store = works(&dir);
    put(&store, &entries(&[("bond0", entry(WAITS, 1, &["eth1"]))]));
    run(&store, &close(Bonds::new(), &[], false), &IDLE).unwrap();
    assert_eq!(store.entries().unwrap().len(), 1);
    run(&store, &settle(Bonds::new()), &IDLE).unwrap();
    assert!(!dir.path().join(HELD).exists());
}

#[test]
fn what_is_closed_is_written_down_while_the_table_has_it() {
    let dir = dir();
    let loaded = RefCell::new(Vec::new());
    let path = dir.path().to_owned();
    let load = |rules: &Path| {
        // Named before the table has it, and still named as it loses it.
        let named = std::fs::read_to_string(path.join(HELD)).unwrap();
        let rules = std::fs::read_to_string(rules).unwrap();
        loaded.borrow_mut().push((named, rules));
        Ok(())
    };
    let store = Store {
        dir: dir.path().into(),
        load: &load,
    };
    // Nothing to close: the kernel is left alone.
    put(&store, &Entries::new());
    assert!(loaded.borrow().is_empty());

    let two = entries(&[
        ("bond0", entry(WAITS, 1, &[])),
        (
            "bond1",
            entry(State::Waits { replaced: Some(5) }, 1, &["eth1"]),
        ),
    ]);
    put(&store, &two);
    assert_eq!(store.entries().unwrap(), two);
    // Unchanged is loaded again: somebody may have flushed the ruleset.
    store.change(Entries::clone, |_, _, _| None).unwrap();
    let mut open = two;
    open.get_mut("bond1").unwrap().state = State::Open;
    put(&store, &open);
    put(&store, &Entries::new());
    assert!(!dir.path().join(HELD).exists());

    let named: Vec<String> = loaded
        .borrow()
        .iter()
        .map(|(named, _)| named.clone())
        .collect();
    let closed = "bond0 waits 1 - -\nbond1 waits:5 1 eth1 -\n";
    let opening = "bond0 waits 1 - -\nbond1 waits 1 eth1 -\n";
    let opened = "bond0 waits 1 - -\nbond1 open 1 eth1 -\n";
    assert_eq!(named, [closed, closed, opening, opened]);
    let rules = loaded.into_inner();
    assert!(rules[1].1.contains("drop") && !rules[3].1.contains("drop"));
}

#[test]
fn a_commit_that_cannot_close_a_bond_is_refused_and_changes_nothing() {
    let dir = dir();
    let before = entries(&[("old", entry(State::Open, 1, &["eth1"]))]);
    put(&works(&dir), &before);
    let store = broken(&dir);
    let old = || ("old", a_bond(false, &["eth1"]));
    // A new bond, a new member, a bond made anew.
    let new = bonds(&[old(), ("new", a_bond(false, &["eth2"]))]);
    let grown = bonds(&[("old", a_bond(false, &["eth1", "eth2"]))]);
    for (bonds, anew, which) in [
        (new, &[][..], "new"),
        (grown, &[], "old"),
        (bonds(&[old()]), &["old"], "old"),
    ] {
        let refused = run(&store, &close(bonds, anew, false), &LIVE);
        // Without the state file of `old`, `new` would be taken for a live one.
        let refused = refused.unwrap();
        assert_eq!(refused.bonds, names(&[which]));
        assert!(refused.to_string().contains("no nft"), "{refused}");
        assert_eq!(store.entries().unwrap(), before);
    }
    // One that changes nothing about the bonds goes on.
    let same = run(&store, &close(bonds(&[old()]), &[], false), &LIVE).unwrap();
    assert!(same.bonds.is_empty());
    // And one that has to open something does not claim to have done it.
    let closed = entries(&[("old", entry(WAITS, 1, &["eth1"]))]);
    put(&works(&dir), &closed);
    run(&store, &settle(Bonds::new()), &IDLE).unwrap_err();
    assert_eq!(store.entries().unwrap(), closed);
}

#[test]
fn going_back_without_the_table_empties_what_is_open_and_goes_on() {
    let dir = dir();
    put(
        &works(&dir),
        &entries(&[
            ("live", entry(State::Open, 1, &["eth1"])),
            ("off", entry(State::Off, 1, &["eth2"])),
            ("remade", entry(State::Open, 1, &["eth3"])),
        ]),
    );
    let store = broken(&dir);
    let back = |remade: &[&str]| {
        bonds(&[
            // With a member more than the table names: the firewall filters it.
            ("live", a_bond(false, &["eth1", "eth9"])),
            ("off", a_bond(false, &["eth2"])),
            ("remade", a_bond(false, remade)),
        ])
    };
    let kernel = Kernel {
        filtered: |name| name != "off",
        ..IDLE
    };
    let not_closed = run(&store, &close(back(&["eth3"]), &["remade"], true), &kernel).unwrap();
    assert_eq!(not_closed.bonds, names(&["remade"]));
    // The second time that one has no members.
    let not_closed = run(&store, &close(back(&[]), &["remade"], true), &kernel).unwrap();
    assert!(not_closed.bonds.is_empty());
    // The table still drops `off`, and the release unit opens it when it can.
    let now = store.entries().unwrap();
    assert_eq!((now["off"].state, now["live"].state), (WAITS, State::Open));
    let mut after = settle(back(&[]));
    after.restore = true;
    run(&store, &after, &kernel).unwrap();
    assert_eq!(store.entries().unwrap()["off"].state, WAITS);
}

#[test]
fn a_table_that_did_not_load_is_not_taken_for_one_in_force() {
    let dir = dir();
    put(
        &works(&dir),
        &entries(&[("bond0", entry(State::Open, 1, &["eth1"]))]),
    );
    let store = broken(&dir);
    let bond0 = |cards: &[&str]| bonds(&[("bond0", a_bond(false, cards))]);
    // Going back leaves the bond without members, and it waits.
    let not_closed = run(&store, &close(bond0(&["eth1"]), &["bond0"], true), &IDLE).unwrap();
    assert_eq!(not_closed.bonds, names(&["bond0"]));
    run(&store, &close(bond0(&[]), &["bond0"], true), &IDLE).unwrap();
    let state = store.entries().unwrap()["bond0"].state;
    assert!(matches!(state, State::Waits { .. }));
    // The next commit does not give it the members: the table names eth1 alone.
    let not_closed = run(&store, &close(bond0(&["eth1"]), &["bond0"], false), &IDLE).unwrap();
    assert_eq!(not_closed.bonds, names(&["bond0"]));
    // Until the table loads again.
    let closed = run(
        &works(&dir),
        &close(bond0(&["eth1"]), &["bond0"], false),
        &IDLE,
    )
    .unwrap();
    assert!(closed.bonds.is_empty());
    let closed = run(&store, &close(bond0(&["eth1"]), &["bond0"], false), &IDLE).unwrap();
    assert!(closed.bonds.is_empty());
}

#[test]
fn a_boot_without_the_table_leaves_the_members_out_and_says_why() {
    let dir = dir();
    let failed = names(&["qa-bond0", "qa-bond1"]);
    let configured = Appliance::from_toml(&format!(
        "{BOX}{}[[interface]]\nname = \"eth3\"\n{}[[interface]]\nname = \"eth4\"\n{}",
        bond("qa-bond0", "eth1", "zone = \"wan\"\n"),
        bond("qa-bond1", "eth3", "zone = \"wan\"\n"),
        bond("qa-plain", "eth4", ""),
    ))
    .unwrap();
    let off = |a: &Appliance| -> BTreeSet<String> {
        let off = a.interfaces.iter().filter(|i| i.disabled);
        off.map(|i| i.name.clone()).collect()
    };
    let members = |a: &Appliance| -> Vec<String> {
        a.interfaces
            .iter()
            .flat_map(|i| i.members.clone())
            .collect()
    };
    let store = broken(&dir);
    let booted = close_or_empty(&store, configured.clone(), &IDLE).unwrap();
    assert_eq!(off(&booted), names(&["eth1", "eth3"]));
    // A bond without a zone is not concerned.
    assert_eq!(members(&booted), ["eth4"]);
    let (left, why) = store.failed().unwrap();
    assert_eq!(left, failed);
    assert!(why.contains("no nft"), "{why}");
    // The next commit makes it anew, if it is still a bond then.
    assert_eq!(still_bonds(&configured, left.clone()), failed);
    assert!(still_bonds(&configured, names(&["eth1", "gone"])).is_empty());
    let text = lines(&Entries::new(), |_| true, store.failed());
    assert!(
        text.starts_with("qa-bond0: ") && text.contains("no members"),
        "{text}"
    );

    let store = works(&dir);
    let booted = close_or_empty(&store, configured, &IDLE).unwrap();
    assert!(off(&booted).is_empty());
    assert_eq!(members(&booted).len(), 3);
    assert!(store.failed().is_none());
}

#[test]
fn show_names_a_bond_that_is_up_and_still_closed() {
    let of = |state| {
        entries(&[
            ("bond0", entry(state, 1, &[])),
            ("bond1", entry(state, 1, &[])),
        ])
    };
    let text = lines(&of(WAITS), |bond| bond == "bond0", None);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("bond0: up") && text.contains(RELEASE_UNIT));
    assert!(lines(&of(State::Open), |_| true, None).is_empty());
}

#[test]
fn a_bond_opens_when_the_firewall_holds_it_and_not_before() {
    let dir = dir();
    let store = works(&dir);
    put(
        &store,
        &entries(&[
            ("bond0", entry(WAITS, 1, &["eth1"])),
            ("bond1", entry(State::Waits { replaced: Some(5) }, 1, &[])),
            ("off", entry(State::Off, 1, &["eth3"])),
        ]),
    );
    let looks = Cell::new(0);
    let firewall = |bond: &str, _: Option<u32>| {
        looks.set(looks.get() + 1);
        match (bond, looks.get()) {
            ("off", _) => panic!("a disabled bond does not wait"),
            ("bond0", 5..) | ("bond1", 10..) => Ok(()),
            _ => Err("the firewall has not hooked it".to_owned()),
        }
    };
    let waiting = || {
        let entries = store.entries().unwrap();
        let waits = entries
            .values()
            .filter(|e| matches!(e.state, State::Waits { .. }));
        waits.count()
    };
    let seen = RefCell::new(Vec::new());
    release_from(&store, firewall, |_| seen.borrow_mut().push(waiting())).unwrap();
    let seen = seen.into_inner();
    assert!(
        seen.starts_with(&[2, 2]) && seen.ends_with(&[1]),
        "{seen:?}"
    );
    // The members stay in the table, and so does the bond that is off.
    let left = store.entries().unwrap();
    assert_eq!(dropped(&left), BTreeSet::from(["eth1", "eth3", "off"]));
}

#[test]
fn a_bond_that_is_closed_again_meanwhile_stays_closed() {
    // By a commit that makes it anew, and by the agent that stops: the entry is the
    // same as before then.
    let anew = |now: &Entries| {
        let bonds = bonds(&[("bond0", a_bond(false, &["eth1"]))]);
        closing(&bonds, &names(&["bond0"]), now, &IDLE)
    };
    let stopped = |now: &Entries| left(&bonds(&[("bond0", a_bond(false, &["eth1"]))]), now);
    let again: [&dyn Fn(&Entries) -> Entries; 2] = [&anew, &stopped];
    for again in again {
        let dir = dir();
        let store = works(&dir);
        put(&store, &entries(&[("bond0", entry(WAITS, 1, &["eth1"]))]));
        let looks = Cell::new(0);
        let firewall = |_: &str, _: Option<u32>| {
            looks.set(looks.get() + 1);
            if looks.get() > 1 {
                return Err("it is down".to_owned());
            }
            // The look finds it filtered; then somebody closes it.
            store.change(again, |_, _, _| None).unwrap();
            Ok(())
        };
        let sleep = |_| {
            let entry = store.entries().unwrap()["bond0"].clone();
            assert!(matches!(entry.state, State::Waits { .. }) && entry.turn == 2);
            put(&store, &Entries::new());
        };
        release_from(&store, firewall, sleep).unwrap();
        assert_eq!(looks.get(), 2);
    }
}

#[test]
fn an_agent_that_stops_does_not_hide_that_a_bond_is_being_replaced() {
    let replaced = State::Waits { replaced: Some(4) };
    let now = entries(&[
        ("anew", entry(replaced, 1, &["eth1", "old"])),
        ("live", entry(State::Open, 1, &["eth2"])),
        ("off", entry(State::Off, 1, &["eth3"])),
    ]);
    let own = |name| (name, a_bond(false, &["eth1"]));
    let next = left(&bonds(&[own("anew"), own("live"), own("off")]), &now);
    assert_eq!(next["anew"], entry(replaced, 2, &["eth1", "old"]));
    assert_eq!(next["live"], entry(WAITS, 2, &["eth2"]));
    assert_eq!(next["off"].state, State::Off);
}

#[test]
fn the_release_unit_loads_the_table_before_it_looks() {
    let dir = dir();
    put(
        &works(&dir),
        &entries(&[("bond0", entry(WAITS, 1, &["eth1"]))]),
    );
    let loads = RefCell::new(Vec::new());
    let load = |rules: &Path| {
        loads
            .borrow_mut()
            .push(std::fs::read_to_string(rules).unwrap());
        // Not at once: the unit tries again and looks at nothing meanwhile.
        anyhow::ensure!(loads.borrow().len() > 2, "no nft");
        Ok(())
    };
    let store = Store {
        dir: dir.path().into(),
        load: &load,
    };
    let firewall = |_: &str, _: Option<u32>| {
        assert_eq!(loads.borrow().len(), 3);
        Ok(())
    };
    release_from(&store, firewall, |_| ()).unwrap();
    let loads = loads.into_inner();
    assert_eq!(loads.len(), 4);
    assert!(loads[2].contains("\"bond0\", \"eth1\"") && !loads[3].contains("bond0"));
}
