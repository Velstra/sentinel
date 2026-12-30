use std::cell::{Cell, RefCell};

use super::*;

const BOX: &str = "[system]\nhostname = \"fw\"\n[zone.wan]\n[zone.lan]\n\
    [[interface]]\nname = \"eth0\"\n[[interface]]\nname = \"eth1\"\n\
    [[interface]]\nname = \"eth2\"\nzone = \"lan\"\n";

fn bond(name: &str, member: &str, more: &str) -> String {
    format!("[[interface]]\nname = \"{name}\"\ntype = \"bond\"\nmember = [\"{member}\"]\n{more}")
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

fn closed(list: &[(&str, Option<u32>)]) -> Closed {
    let own = |(name, replaced): &(&str, Option<u32>)| {
        let wait = Wait {
            replaced: *replaced,
            members: BTreeSet::new(),
        };
        ((*name).to_owned(), wait)
    };
    list.iter().map(own).collect()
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
fn a_bond_waits_for_the_firewall_if_it_is_on_and_in_a_zone() {
    let waits = |more: &str| {
        let text = format!("{BOX}{}", bond("bond0", "eth1", more));
        zoned(&Appliance::from_toml(&text).unwrap())
    };
    let bond0 = Bonds::from([("bond0".to_owned(), names(&["eth1"]))]);
    assert_eq!(waits("zone = \"wan\"\n"), bond0);
    assert!(waits("").is_empty());
    assert!(waits("zone = \"wan\"\ndisabled = true\n").is_empty());
    // Every mode: which of them pass packets on while down is the kernel's affair.
    for mode in ["802.3ad", "balance-xor", "broadcast", "balance-alb"] {
        let more = format!("zone = \"wan\"\nbond-mode = \"{mode}\"\n");
        assert_eq!(waits(&more), bond0, "{mode}");
    }
    // A link of another kind stays down and needs no table.
    assert!(zoned(&Appliance::from_toml(BOX).unwrap()).is_empty());
}

#[test]
fn the_table_names_the_bonds_and_goes_with_the_last_one() {
    let mut two = closed(&[("bond0", None), ("up.1", Some(7))]);
    two.get_mut("bond0").unwrap().members = names(&["eth1", "eth2"]);
    assert_eq!(parse(&print(&two)), two);
    let text = render(&two);
    for family in ["inet", "arp"] {
        let start = format!("table {family} {TABLE} {{}}\ndelete table {family} {TABLE}\n");
        assert!(text.contains(&start), "{text}");
    }
    assert_eq!(
        text.matches("iifname { \"bond0\", \"eth1\", \"eth2\", \"up.1\" } counter drop")
            .count(),
        2,
        "{text}"
    );
    assert!(text.contains("type filter hook prerouting priority -300; policy accept;"));
    assert!(text.contains("type filter hook input priority -300; policy accept;"));
    let none = render(&Closed::new());
    assert_eq!(none.matches("delete table").count(), 2);
    assert!(!none.contains("drop"));
}

#[test]
fn only_the_name_of_an_interface_goes_into_the_ruleset() {
    check_name("bond0.20").unwrap();
    for bad in ["", "a\" } accept", "bond 0", "sixteen-letters-"] {
        check_name(bad).unwrap_err();
    }
}

#[test]
fn a_commit_closes_new_bonds_and_those_it_replaces_and_leaves_live_ones_open() {
    let bonds = ["live", "new", "remade", "waiting"];
    let bonds: Bonds = bonds.map(|b| (b.to_owned(), names(&["eth1"]))).into();
    let kernel = Kernel {
        index: |name| (name != "new").then_some(9),
        members: |_| names(&["eth9"]),
        filtered: |name| name != "new",
    };
    let now = closed(&[("waiting", Some(4)), ("gone", None)]);
    let next = to_close(&bonds, &names(&["remade"]), &now, &kernel);
    let wait = |replaced, members: &[&str]| Wait {
        replaced,
        members: names(members),
    };
    assert_eq!(
        next,
        Closed::from([
            ("new".to_owned(), wait(None, &["eth1"])),
            // With the members it is about to let go.
            ("remade".to_owned(), wait(Some(9), &["eth1", "eth9"])),
            ("waiting".to_owned(), wait(None, &["eth1"])),
        ])
    );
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
    store.change(|_| Closed::new()).unwrap();
    assert!(loaded.borrow().is_empty());

    let two = closed(&[("bond0", None), ("bond1", Some(5))]);
    store.change(|_| two.clone()).unwrap();
    assert_eq!(store.closed().unwrap(), two);
    // Unchanged is loaded again: somebody may have flushed the ruleset.
    store.change(Closed::clone).unwrap();
    store.change(|_| Closed::new()).unwrap();
    assert!(!dir.path().join(HELD).exists());

    let loaded = loaded.into_inner();
    assert_eq!(loaded.len(), 3);
    assert!(
        loaded
            .iter()
            .all(|(named, _)| named == "bond0 -\nbond1 5\n")
    );
    assert!(loaded[1].1.contains("drop") && !loaded[2].1.contains("drop"));
}

#[test]
fn a_table_that_does_not_load_changes_nothing_that_is_written_down() {
    let dir = dir();
    let store = Store {
        dir: dir.path().into(),
        load: &|_| anyhow::bail!("no nft"),
    };
    store.change(|_| closed(&[("bond0", None)])).unwrap_err();
    assert!(store.closed().unwrap().is_empty());
    std::fs::write(dir.path().join(HELD), "bond0\n").unwrap();
    store.change(|_| Closed::new()).unwrap_err();
    assert_eq!(store.closed().unwrap(), closed(&[("bond0", None)]));
}

#[test]
fn a_boot_without_the_table_leaves_the_members_out_and_says_why() {
    let dir = dir();
    let broken = Store {
        dir: dir.path().into(),
        load: &|_| anyhow::bail!("no nft"),
    };
    let bonds = names(&["qa-bond0", "qa-bond1"]);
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
    let booted = close_or_empty(&broken, configured.clone()).unwrap();
    assert_eq!(off(&booted), names(&["eth1", "eth3"]));
    // A bond without a zone is not concerned.
    assert_eq!(members(&booted), ["eth4"]);
    let (left, why) = broken.failed().unwrap();
    assert_eq!(left, bonds);
    assert!(why.contains("no nft"), "{why}");
    // The next commit makes it anew, if it is still a bond then.
    assert_eq!(emptied(&configured, left.clone()), bonds);
    assert!(emptied(&configured, names(&["eth1", "gone"])).is_empty());
    let text = lines(&Closed::new(), |_| true, broken.failed());
    assert!(
        text.starts_with("qa-bond0: ") && text.contains("no members"),
        "{text}"
    );

    let works = Store {
        dir: dir.path().into(),
        load: &|_| Ok(()),
    };
    let booted = close_or_empty(&works, configured).unwrap();
    assert!(off(&booted).is_empty());
    assert_eq!(members(&booted).len(), 3);
    assert!(works.failed().is_none());
}

#[test]
fn show_names_a_bond_that_is_up_and_still_closed() {
    let closed = closed(&[("bond0", None), ("bond1", None)]);
    let text = lines(&closed, |bond| bond == "bond0", None);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("bond0: up") && text.contains(RELEASE_UNIT));
}

#[test]
fn a_bond_opens_when_the_firewall_holds_it_and_not_before() {
    let dir = dir();
    let store = Store {
        dir: dir.path().into(),
        load: &|_| Ok(()),
    };
    store
        .change(|_| closed(&[("bond0", None), ("bond1", Some(5))]))
        .unwrap();
    let looks = Cell::new(0);
    let firewall = |bond: &str, _: Option<u32>| {
        looks.set(looks.get() + 1);
        match (bond, looks.get()) {
            ("bond0", 5..) | ("bond1", 10..) => Ok(()),
            _ => Err("the firewall has not hooked it".to_owned()),
        }
    };
    let seen = RefCell::new(Vec::new());
    let sleep = |_| seen.borrow_mut().push(store.closed().unwrap().len());
    release_from(&store, firewall, sleep).unwrap();
    assert!(store.closed().unwrap().is_empty());
    let seen = seen.into_inner();
    assert!(
        seen.starts_with(&[2, 2]) && seen.ends_with(&[1]),
        "{seen:?}"
    );
}

#[test]
fn a_bond_that_a_commit_closes_again_meanwhile_stays_closed() {
    let dir = dir();
    let store = Store {
        dir: dir.path().into(),
        load: &|_| Ok(()),
    };
    store.change(|_| closed(&[("bond0", None)])).unwrap();
    // The look finds the old device filtered; then the commit comes in.
    let firewall = |_: &str, replaced: Option<u32>| match replaced {
        None => {
            store.change(|_| closed(&[("bond0", Some(9))])).unwrap();
            Ok(())
        }
        Some(_) => Err("it is about to be made anew".to_owned()),
    };
    let sleep = |_| {
        assert_eq!(store.closed().unwrap(), closed(&[("bond0", Some(9))]));
        store.change(|_| Closed::new()).unwrap();
    };
    release_from(&store, firewall, sleep).unwrap();
}
