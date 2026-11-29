//! `hw-id`: give each bound NIC its configured name at boot.
//!
//! A `.link` unit (`[Match] MACAddress=` + `[Link] Name=`) only renames a
//! device on its udev "add" event. sentinel-boot renders those units into
//! /run, a tmpfs, so on every boot they appeared after udev coldplug had
//! already named every NIC — nothing was ever renamed, and a box whose
//! configuration said `eth0` with an `hw-id` came up with `enp3s0` and failed
//! boot health (P0-1, audit 2026-11-27). Re-triggering "add" would not have
//! been enough either: udev cannot rename onto a name another device holds,
//! so a binding that swaps two names (the kernel's own `eth*` on a box booted
//! with `net.ifnames=0`, or a target another NIC got from the naming policy)
//! fails on both devices.
//!
//! So the boot stage renames the bound NICs itself, before networkd starts
//! and before anything reads interface names: wait for udev to finish naming,
//! then move every NIC that is in the way (bound elsewhere or holding a
//! target) to a name derived from its MAC, then each bound NIC to its target.
//! A NIC that holds a target but is not bound keeps the MAC-derived name; it
//! had no configured name to begin with. The `.link` units stay: they name a
//! NIC that appears later (hot-plug, a slow driver) the same way.
//!
//! Only DOWN links are renamed (the kernel refuses an UP one, and taking a
//! link down is not this stage's call): at boot nothing has raised them yet.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use anyhow::{Context, Result};

use crate::config::Appliance;
use crate::system;

/// How long the boot stage waits for udev to finish the coldplug naming.
const UDEV_SETTLE_TIMEOUT: &str = "--timeout=30";
/// Longest interface name the kernel accepts (IFNAMSIZ - 1).
const MAX_NAME: usize = 15;

/// A physical NIC as the kernel reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Nic {
    pub(crate) ifindex: u32,
    pub(crate) name: String,
    /// The permanent address when the kernel has one, else the current one;
    /// lower case.
    pub(crate) mac: String,
    pub(crate) altnames: Vec<String>,
    pub(crate) up: bool,
}

/// One netlink change, in the order it must run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// Free a target name a device holds as an alternative name.
    DropAltname {
        name: String,
        altname: String,
    },
    /// Give an alternative name back (only when undoing a [`Step::DropAltname`]).
    AddAltname {
        name: String,
        altname: String,
    },
    Rename {
        from: String,
        to: String,
    },
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    pub(crate) steps: Vec<Step>,
    /// Bindings this plan cannot satisfy now, worded for the journal.
    pub(crate) problems: Vec<String>,
}

/// `(name, mac)` for every interface bound by `hw-id`, MAC in lower case.
pub(crate) fn bindings(appliance: &Appliance) -> Vec<(String, String)> {
    appliance
        .interfaces
        .iter()
        .filter_map(|i| {
            i.hw_id
                .as_ref()
                .map(|mac| (i.name.clone(), mac.to_ascii_lowercase()))
        })
        .collect()
}

/// The name a NIC is parked under while names are moved, and keeps if it held
/// a target without being bound: unique per MAC, stable across boots, and
/// outside every naming scheme the kernel or udev use.
fn parked_name(mac: &str) -> String {
    format!("nic{}", mac.replace(':', ""))
}

/// Work out the renames that put every bound NIC under its configured name.
/// Pure: `nics` is the box as it is now.
pub(crate) fn plan(bindings: &[(String, String)], nics: &[Nic]) -> Plan {
    let mut plan = Plan::default();
    // ifindex -> target, for the bindings that name exactly one present NIC.
    let mut wanted: BTreeMap<u32, &str> = BTreeMap::new();
    for (target, mac) in bindings {
        let matching: Vec<&Nic> = nics.iter().filter(|n| &n.mac == mac).collect();
        match matching.as_slice() {
            [] => plan.problems.push(format!(
                "{target}: no NIC with hw-id {mac} is present; it takes the name when it appears"
            )),
            [nic] if wanted.contains_key(&nic.ifindex) => plan.problems.push(format!(
                "{target}: hw-id {mac} is already bound to {}",
                wanted[&nic.ifindex]
            )),
            [nic] => {
                wanted.insert(nic.ifindex, target.as_str());
            }
            several => plan.problems.push(format!(
                "{target}: {} NICs share hw-id {mac} ({}); none is renamed",
                several.len(),
                several
                    .iter()
                    .map(|n| n.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
    let targets: BTreeSet<&str> = wanted.values().copied().collect();
    let settled = |n: &Nic| wanted.get(&n.ifindex) == Some(&n.name.as_str());
    // Everything that has to move: a bound NIC not yet under its name, and
    // any NIC holding a target that is not its own.
    let movers: Vec<&Nic> = nics
        .iter()
        .filter(|n| !settled(n))
        .filter(|n| wanted.contains_key(&n.ifindex) || targets.contains(n.name.as_str()))
        .collect();
    let altname_holders: Vec<(&Nic, &str)> = nics
        .iter()
        .flat_map(|n| {
            n.altnames
                .iter()
                .filter(|a| targets.contains(a.as_str()))
                .map(move |a| (n, a.as_str()))
        })
        .collect();
    if movers.is_empty() && altname_holders.is_empty() {
        return plan;
    }
    if let Some(busy) = movers.iter().find(|n| n.up) {
        plan.problems.push(format!(
            "{} is up, so no NIC is renamed until the next boot",
            busy.name
        ));
        return plan;
    }
    // The parking names must not collide with anything that stays put, with a
    // target, or with each other.
    let staying: BTreeSet<&str> = nics
        .iter()
        .filter(|n| !movers.iter().any(|m| m.ifindex == n.ifindex))
        .flat_map(|n| std::iter::once(n.name.as_str()).chain(n.altnames.iter().map(String::as_str)))
        .collect();
    let mut parked: BTreeMap<u32, String> = BTreeMap::new();
    for nic in &movers {
        let name = parked_name(&nic.mac);
        if name.len() > MAX_NAME
            || staying.contains(name.as_str())
            || targets.contains(name.as_str())
            || parked.values().any(|p| p == &name)
        {
            plan.problems.push(format!(
                "{}: cannot park it as {name}; no NIC is renamed",
                nic.name
            ));
            return plan;
        }
        parked.insert(nic.ifindex, name);
    }
    for (nic, altname) in altname_holders {
        plan.steps.push(Step::DropAltname {
            name: nic.name.clone(),
            altname: altname.to_string(),
        });
    }
    for nic in &movers {
        if nic.name != parked[&nic.ifindex] {
            plan.steps.push(Step::Rename {
                from: nic.name.clone(),
                to: parked[&nic.ifindex].clone(),
            });
        }
    }
    // Altnames are dropped before the first rename, so each holder is still
    // under its original name there.
    for nic in &movers {
        if let Some(target) = wanted.get(&nic.ifindex) {
            plan.steps.push(Step::Rename {
                from: parked[&nic.ifindex].clone(),
                to: (*target).to_string(),
            });
        }
    }
    plan
}

/// The physical NICs in `ip -j -d link show` output. `physical` says whether a
/// name has a backing device (`/sys/class/net/<name>/device`).
pub(crate) fn parse_links(json: &str, physical: impl Fn(&str) -> bool) -> Result<Vec<Nic>> {
    let links: Vec<serde_json::Value> =
        serde_json::from_str(json).context("parsing `ip -j -d link show`")?;
    let mut nics = Vec::new();
    for link in links {
        let (Some(ifindex), Some(name)) = (
            link.get("ifindex").and_then(|v| v.as_u64()),
            link.get("ifname").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        if link.get("link_type").and_then(|v| v.as_str()) != Some("ether") || !physical(name) {
            continue;
        }
        let address = link
            .get("permaddr")
            .or_else(|| link.get("address"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let altnames = link
            .get("altnames")
            .and_then(|v| v.as_array())
            .map(|names| {
                names
                    .iter()
                    .filter_map(|n| n.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let up = link
            .get("flags")
            .and_then(|v| v.as_array())
            .is_some_and(|flags| flags.iter().any(|f| f.as_str() == Some("UP")));
        nics.push(Nic {
            ifindex: u32::try_from(ifindex).context("ifindex out of range")?,
            name: name.to_string(),
            mac: address,
            altnames,
            up,
        });
    }
    Ok(nics)
}

/// The box's physical NICs, read from the kernel.
pub(crate) fn present() -> Result<Vec<Nic>> {
    let out = Command::new(system::bin("ip"))
        .args(["-j", "-d", "link", "show"])
        .output()
        .context("running ip link show")?;
    anyhow::ensure!(out.status.success(), "ip link show failed");
    parse_links(&String::from_utf8_lossy(&out.stdout), |name| {
        std::path::Path::new("/sys/class/net")
            .join(name)
            .join("device")
            .exists()
    })
}

/// Wait until udev has finished processing queued events (the coldplug names
/// NICs). Best effort: a timeout is reported, the boot goes on.
pub(crate) fn settle_udev() {
    match Command::new(system::bin("udevadm"))
        .args(["settle", UDEV_SETTLE_TIMEOUT])
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => {
            eprintln!("warning: udev did not settle ({status}); interface names may still change")
        }
        Err(error) => eprintln!("warning: could not wait for udev: {error}"),
    }
}

/// The step that undoes `step`.
fn inverse(step: &Step) -> Step {
    match step {
        Step::DropAltname { name, altname } => Step::AddAltname {
            name: name.clone(),
            altname: altname.clone(),
        },
        Step::AddAltname { name, altname } => Step::DropAltname {
            name: name.clone(),
            altname: altname.clone(),
        },
        Step::Rename { from, to } => Step::Rename {
            from: to.clone(),
            to: from.clone(),
        },
    }
}

/// Run `steps` in order. When one fails, undo the ones already done, newest
/// first, so the box is left as it was found — never with a NIC parked under
/// its MAC name or a bound name half-moved. Returns the failure, and any
/// step of the undo that failed too.
pub(crate) fn execute(
    steps: &[Step],
    mut run: impl FnMut(&Step) -> Result<()>,
) -> std::result::Result<(), (anyhow::Error, Vec<anyhow::Error>)> {
    for (done, step) in steps.iter().enumerate() {
        if let Err(error) = run(step) {
            let undo_failures = steps[..done]
                .iter()
                .rev()
                .filter_map(|step| run(&inverse(step)).err())
                .collect();
            return Err((error, undo_failures));
        }
    }
    Ok(())
}

fn run_step(step: &Step) -> Result<()> {
    let args: Vec<&str> = match step {
        Step::DropAltname { name, altname } => {
            vec!["link", "property", "del", "dev", name, "altname", altname]
        }
        Step::AddAltname { name, altname } => {
            vec!["link", "property", "add", "dev", name, "altname", altname]
        }
        Step::Rename { from, to } => vec!["link", "set", "dev", from, "name", to],
    };
    let out = Command::new(system::bin("ip"))
        .args(&args)
        .output()
        .context("running ip")?;
    anyhow::ensure!(
        out.status.success(),
        "ip {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// The boot-stage entry point: rename every `hw-id`-bound NIC to its
/// configured name. Never fails the boot — a binding it cannot satisfy is
/// reported, and boot health judges the result.
pub(crate) fn apply_at_boot(appliance: &Appliance) {
    let bindings = bindings(appliance);
    if bindings.is_empty() {
        return;
    }
    settle_udev();
    let nics = match present() {
        Ok(nics) => nics,
        Err(error) => {
            eprintln!("warning: hw-id: cannot list the NICs: {error:#}");
            return;
        }
    };
    let plan = plan(&bindings, &nics);
    for problem in &plan.problems {
        eprintln!("warning: hw-id: {problem}");
    }
    match execute(&plan.steps, run_step) {
        Ok(()) => {
            for step in &plan.steps {
                if let Step::Rename { from, to } = step {
                    eprintln!("hw-id: renamed {from} to {to}");
                }
            }
        }
        Err((error, undo)) if undo.is_empty() => eprintln!(
            "warning: hw-id: {error:#}; every rename of this boot was undone, the NICs keep the names they had"
        ),
        Err((error, undo)) => {
            eprintln!("warning: hw-id: {error:#}; undoing the renames failed too:");
            for failure in undo {
                eprintln!("warning: hw-id:   {failure:#}");
            }
        }
    }
    if !plan.steps.is_empty() {
        // Let udev process the rename events before networkd enumerates links.
        settle_udev();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nic(ifindex: u32, name: &str, mac: &str) -> Nic {
        Nic {
            ifindex,
            name: name.into(),
            mac: mac.into(),
            altnames: Vec::new(),
            up: false,
        }
    }

    fn bind(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, m)| (n.to_string(), m.to_string()))
            .collect()
    }

    /// Apply a plan to a model of the kernel's name table, refusing what the
    /// kernel refuses: a name (or altname) another device holds.
    fn simulate(nics: &[Nic], steps: &[Step]) -> Vec<Nic> {
        let mut nics = nics.to_vec();
        for step in steps {
            match step {
                Step::DropAltname { name, altname } => {
                    let nic = nics.iter_mut().find(|n| &n.name == name).expect("holder");
                    nic.altnames.retain(|a| a != altname);
                }
                Step::AddAltname { name, altname } => {
                    let nic = nics.iter_mut().find(|n| &n.name == name).expect("holder");
                    nic.altnames.push(altname.clone());
                }
                Step::Rename { from, to } => {
                    assert!(
                        !nics
                            .iter()
                            .any(|n| &n.name == to || n.altnames.iter().any(|a| a == to)),
                        "{to} is in use: {steps:?}"
                    );
                    assert!(to.len() <= MAX_NAME);
                    nics.iter_mut()
                        .find(|n| &n.name == from)
                        .expect("source")
                        .name = to.clone();
                }
            }
        }
        nics
    }

    fn name_of(nics: &[Nic], mac: &str) -> String {
        nics.iter().find(|n| n.mac == mac).unwrap().name.clone()
    }

    const A: &str = "52:54:00:5e:00:01";
    const B: &str = "52:54:00:5e:00:02";
    const C: &str = "52:54:00:5e:00:03";
    const D: &str = "52:54:00:5e:00:04";

    #[test]
    fn predictable_names_are_replaced_by_the_bound_names() {
        // The audit's box: udev named the four ports enp3s0..enp6s0.
        let nics = [
            nic(2, "enp3s0", A),
            nic(3, "enp4s0", B),
            nic(4, "enp5s0", C),
            nic(5, "enp6s0", D),
        ];
        let b = bind(&[("eth0", D), ("eth1", C), ("eth2", B), ("eth3", A)]);
        let plan = plan(&b, &nics);
        assert!(plan.problems.is_empty(), "{:?}", plan.problems);
        let after = simulate(&nics, &plan.steps);
        for (name, mac) in &b {
            assert_eq!(&name_of(&after, mac), name);
        }
    }

    #[test]
    fn swapped_kernel_names_are_exchanged_through_parking_names() {
        // net.ifnames=0: every target is held by another bound NIC.
        let nics = [
            nic(2, "eth0", A),
            nic(3, "eth1", B),
            nic(4, "eth2", C),
            nic(5, "eth3", D),
        ];
        let b = bind(&[("eth0", D), ("eth1", C), ("eth2", B), ("eth3", A)]);
        let plan = plan(&b, &nics);
        assert!(plan.problems.is_empty(), "{:?}", plan.problems);
        let after = simulate(&nics, &plan.steps);
        for (name, mac) in &b {
            assert_eq!(&name_of(&after, mac), name);
        }
    }

    #[test]
    fn nothing_happens_when_every_name_is_already_right() {
        let nics = [nic(2, "eth0", A), nic(3, "lan0", B)];
        let plan = plan(&bind(&[("eth0", A), ("lan0", B)]), &nics);
        assert_eq!(plan, Plan::default());
    }

    #[test]
    fn an_unbound_nic_holding_a_target_is_parked_by_its_mac() {
        let nics = [nic(2, "enp1s0", A), nic(3, "enp2s0", B)];
        let plan = plan(&bind(&[("enp1s0", B)]), &nics);
        assert!(plan.problems.is_empty(), "{:?}", plan.problems);
        let after = simulate(&nics, &plan.steps);
        assert_eq!(name_of(&after, B), "enp1s0");
        assert_eq!(name_of(&after, A), "nic5254005e0001");
    }

    #[test]
    fn a_target_held_as_an_altname_is_freed_first() {
        let mut holder = nic(2, "ens3", A);
        holder.altnames = vec!["enp0s3".into()];
        let nics = [holder, nic(3, "ens4", B)];
        let plan = plan(&bind(&[("enp0s3", B)]), &nics);
        assert!(plan.problems.is_empty(), "{:?}", plan.problems);
        let after = simulate(&nics, &plan.steps);
        assert_eq!(name_of(&after, B), "enp0s3");
        assert_eq!(name_of(&after, A), "ens3");
    }

    #[test]
    fn a_missing_or_ambiguous_mac_is_reported_and_the_rest_still_renamed() {
        let nics = [
            nic(2, "enp1s0", A),
            nic(3, "enp2s0", B),
            nic(4, "enp3s0", B),
        ];
        let plan = plan(&bind(&[("eth0", A), ("eth1", B), ("eth2", C)]), &nics);
        assert_eq!(plan.problems.len(), 2, "{:?}", plan.problems);
        assert!(
            plan.problems
                .iter()
                .any(|p| p.starts_with("eth1: 2 NICs share"))
        );
        assert!(plan.problems.iter().any(|p| p.starts_with("eth2: no NIC")));
        let after = simulate(&nics, &plan.steps);
        assert_eq!(name_of(&after, A), "eth0");
        assert_eq!(after[1].name, "enp2s0");
        assert_eq!(after[2].name, "enp3s0");
    }

    #[test]
    fn a_failed_rename_undoes_every_earlier_step() {
        let mut holder = nic(1, "ens3", "52:54:00:5e:00:09");
        holder.altnames = vec!["eth9".into()];
        let nics = [
            nic(2, "eth0", A),
            nic(3, "eth1", B),
            nic(4, "eth2", C),
            nic(5, "eth3", D),
            holder,
        ];
        let b = bind(&[("eth0", D), ("eth1", C), ("eth2", B), ("eth3", A)]);
        let plan = plan(&b, &nics);
        let mut with_altname = plan.steps.clone();
        with_altname.insert(
            0,
            Step::DropAltname {
                name: "ens3".into(),
                altname: "eth9".into(),
            },
        );
        // Fail at every possible step: the box always ends as it started.
        for fail_at in 0..with_altname.len() {
            let mut state = nics.to_vec();
            let mut count = 0;
            let result = execute(&with_altname, |step| {
                count += 1;
                if count == fail_at + 1 {
                    anyhow::bail!("refused");
                }
                state = simulate(&state, std::slice::from_ref(step));
                Ok(())
            });
            let (_, undo) = result.expect_err("the injected failure");
            assert!(undo.is_empty());
            let mut sorted = state.clone();
            sorted.iter_mut().for_each(|n| n.altnames.sort());
            assert_eq!(sorted, nics.to_vec(), "failing at step {fail_at}");
        }
        assert!(execute(&with_altname, |_| Ok(())).is_ok());
    }

    #[test]
    fn an_up_link_is_never_renamed() {
        let mut live = nic(2, "enp1s0", A);
        live.up = true;
        let plan = plan(&bind(&[("eth0", A)]), &[live]);
        assert!(plan.steps.is_empty());
        assert_eq!(plan.problems.len(), 1);
    }

    #[test]
    fn links_parse_with_the_permanent_address_and_only_physical_ethernet() {
        let json = r#"[
          {"ifindex":1,"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","flags":["LOOPBACK","UP"]},
          {"ifindex":2,"ifname":"enp1s0","link_type":"ether","address":"02:00:00:00:00:99",
           "permaddr":"52:54:00:5E:00:01","altnames":["enx5254005e0001"],"flags":["BROADCAST","MULTICAST"]},
          {"ifindex":3,"ifname":"enp2s0","link_type":"ether","address":"52:54:00:5e:00:02","flags":["UP"]},
          {"ifindex":4,"ifname":"enp2s0.20","link_type":"ether","address":"52:54:00:5e:00:02","flags":[]}
        ]"#;
        let nics = parse_links(json, |name| !name.contains('.')).unwrap();
        assert_eq!(
            nics,
            vec![
                Nic {
                    ifindex: 2,
                    name: "enp1s0".into(),
                    mac: A.into(),
                    altnames: vec!["enx5254005e0001".into()],
                    up: false,
                },
                Nic {
                    ifindex: 3,
                    name: "enp2s0".into(),
                    mac: B.into(),
                    altnames: Vec::new(),
                    up: true,
                },
            ]
        );
    }

    #[test]
    fn bindings_read_hw_id_in_lower_case() {
        let appliance = Appliance::from_toml(
            "[system]\nhostname = \"t\"\n\n[[interface]]\nname = \"eth0\"\nhw-id = \"52:54:00:5E:00:01\"\n\n[[interface]]\nname = \"eth1\"\n",
        )
        .unwrap();
        assert_eq!(bindings(&appliance), bind(&[("eth0", A)]));
    }
}
