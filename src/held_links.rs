//! Zoned links held dark because the data plane has not hooked them.
//!
//! A zoned link comes up only once the agent has attached its packet hooks and
//! put the policy in force (see [`crate::net::held_until_attached`]). That is
//! the fail-closed half, and it has a cost: an agent that cannot start — a
//! datapath the kernel's verifier refuses, an object that does not match the
//! agent, a crash loop — or a NIC that cannot take XDP leaves those segments
//! dark, the console's LAN among them. Dark is the right state for a link
//! nobody can filter; a dark link nobody is told about is how an operator
//! spends an hour on the cabling. So this module makes the state loud: `show
//! interfaces` and the console name it, and a worker alerts when it outlasts a
//! normal start.
//!
//! Everything here reads the configuration and `/sys`, never the agent: the
//! case that matters most is the agent not answering at all.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};

use crate::config::Appliance;

/// What a held, dark link is called wherever it is shown.
pub const HELD_STATE: &str = "held: waiting for datapath";

/// How long a held link may stay dark before somebody is told. Long enough to
/// cover the agent's own start (load, verify, attach) after a boot or a
/// restart, short enough that the gap is not discovered by a user.
pub const HELD_ALERT_AFTER: Duration = Duration::from_secs(30);
const WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Whether `name` exists and is administratively down. Absent is not dark (it
/// is not there), and flags that cannot be read are not claimed down either.
pub fn link_down(name: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
        .ok()
        .and_then(|flags| u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|flags| flags & libc::IFF_UP as u32 == 0)
}

/// Whether nothing gets in through `name`: it is down, or a bond that waits for the
/// firewall ([`crate::bond_hold`]).
pub fn shut(name: &str) -> bool {
    link_down(name) || crate::bond_hold::waits(name)
}

/// The links `appliance` holds for the data plane to raise.
pub fn held(appliance: &Appliance) -> BTreeSet<String> {
    appliance
        .interfaces
        .iter()
        .filter(|i| crate::net::held_until_attached(i))
        .map(|i| i.name.clone())
        .collect()
}

/// The held links that wait for the data plane right now: those that are down,
/// by `down`. A radio or a modem's link can also be down because its program
/// does not run or somebody switched it off, so there the program has to say
/// that it waits, by `waiting`.
pub fn dark(
    appliance: &Appliance,
    down: impl Fn(&str) -> bool,
    waiting: impl Fn(&str) -> bool,
) -> Vec<String> {
    appliance
        .interfaces
        .iter()
        .filter(|i| crate::net::held_until_attached(i))
        .filter(|i| down(&i.name) && (!crate::hook_wait::has_own_program(i) || waiting(&i.name)))
        .map(|i| i.name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The configuration the box is running: the last commit's snapshot, else the
/// saved document a boot applied. `None` when neither can be read, which a
/// caller showing state treats as "nothing to add", never as an error.
pub fn running_appliance() -> Option<Appliance> {
    let saved = Path::new(crate::session::DEFAULT_CONFIG);
    load_applied(Path::new(crate::session::Session::RUNNING), saved).ok()
}

/// Reads as tolerantly as the boot does: a box that came up on a document this
/// version would refuse in a commit has the same links to hold.
fn load_applied(running: &Path, saved: &Path) -> Result<Appliance> {
    if running.exists() {
        match Appliance::load_lenient(running) {
            Ok(appliance) => return Ok(appliance),
            Err(error) => eprintln!("warning: the running configuration: {error:#}"),
        }
    }
    Appliance::load_lenient(saved).context("cannot tell which links have a zone")
}

/// The lines `show interfaces` adds under the kernel's own listing: one per
/// held link that is dark, saying why and where to look. Empty when none is.
pub fn show_lines(dark: &[String]) -> String {
    dark.iter()
        .map(|name| {
            format!(
                "{name}: {HELD_STATE} (a zoned link stays down until the firewall has \
                 hooked it; see `show status`)\n"
            )
        })
        .collect()
}

/// Turns a stream of dark-link observations into at most one alert per link
/// and episode once it outlasts [`HELD_ALERT_AFTER`], and one when they are
/// all up again.
#[derive(Default)]
pub struct DarkLinkWatch {
    since: BTreeMap<String, Instant>,
    alerted: BTreeSet<String>,
}
impl DarkLinkWatch {
    /// `agent_running` only shapes the message: with the data plane down the
    /// cause is the agent, not the link, and the alert says where to look.
    pub fn observe(
        &mut self,
        dark: &[String],
        agent_running: bool,
        now: Instant,
    ) -> Option<crate::alert::Alert> {
        self.since.retain(|name, _| dark.contains(name));
        let cleared: Vec<String> = self
            .alerted
            .iter()
            .filter(|name| !dark.contains(name))
            .cloned()
            .collect();
        self.alerted.retain(|name| dark.contains(name));
        for name in dark {
            self.since.entry(name.clone()).or_insert(now);
        }
        let due: Vec<&String> = self
            .since
            .iter()
            .filter(|(name, since)| {
                !self.alerted.contains(*name)
                    && now.saturating_duration_since(**since) >= HELD_ALERT_AFTER
            })
            .map(|(name, _)| name)
            .collect();
        if due.is_empty() {
            return (!cleared.is_empty() && self.alerted.is_empty()).then(|| crate::alert::Alert {
                subject: "held links up again".into(),
                detail: "every zoned link this watch reported dark has been hooked by \
                             the data plane and is up again"
                    .into(),
            });
        }
        let names: Vec<String> = due.into_iter().cloned().collect();
        let cause = if agent_running {
            "the data plane is running but could not hook them (see `show interfaces` \
             and the velstra journal)"
        } else {
            "the data plane (velstra.service) is not running"
        };
        let detail = format!(
            "{} {} been held for over {} s: {cause}. They stay down rather than forward \
             unfiltered; anything reached through them, the web console included, is \
             unreachable until they come up.",
            names.join(", "),
            if names.len() == 1 { "has" } else { "have" },
            HELD_ALERT_AFTER.as_secs()
        );
        self.alerted.extend(names);
        Some(crate::alert::Alert {
            subject: "zoned links held down".into(),
            detail,
        })
    }
}

/// `sentinel link-watch`, run by systemd: the alert path for zoned links the
/// data plane has not raised. A dead agent fails its unit and alerts through
/// `OnFailure=`; a running agent that cannot hook one NIC fails nothing, and a
/// crash-looping one is easy to miss among its own restarts.
pub fn watch(config: &Path) -> Result<()> {
    let running = Path::new(crate::session::Session::RUNNING);
    let mut watch = DarkLinkWatch::default();
    let mut read = None;
    let mut appliance = None;
    loop {
        // Parsed again only after a change: reading may leave warnings behind.
        let texts = [running, config].map(|path| std::fs::read(path).ok());
        if read.as_ref() != Some(&texts) {
            appliance = load_applied(running, config)
                .inspect_err(|error| eprintln!("link watch: {error:#}"))
                .ok();
            read = Some(texts);
        }
        if let Some(appliance) = &appliance {
            let dark = dark(appliance, shut, crate::hook_wait::waiting);
            let running = crate::system::unit_active("velstra.service");
            if let Some(alert) = watch.observe(&dark, running, Instant::now()) {
                eprintln!("{}: {}", alert.subject, alert.detail);
                match Appliance::load_lenient(config) {
                    Ok(a) => {
                        crate::alert::deliver(&a.services.alerts, &alert);
                    }
                    Err(error) => eprintln!("link watch: cannot read alert targets: {error:#}"),
                }
            }
        }
        std::thread::sleep(WATCH_INTERVAL);
    }
}

/// The held links an agent that stopped leaves open: those that are up.
///
/// An XDP program lives only as long as the process that attached it, so when
/// `velstra` exits — a crash, an OOM kill, a restart a commit asked for — every
/// zoned link it had raised keeps forwarding with nothing on it. The hold only
/// ever covered a link that was *created* while the agent was away; this is the
/// other half: a link the agent leaves behind is put back into the hold, and
/// the agent raises it again once its hooks are in place, exactly as at boot.
///
/// A link the HA guard fences is left alone. Its pinned TC guard outlives the
/// agent and drops every frame the moment the exit tracepoint clears the
/// owner, so it is already closed — and taking it down as well is not free:
/// `ip link set down` flushes its addresses, the shared VIPs and the neighbour
/// table, so a member that recovers and preempts comes back with established
/// flows stalled until all of that is relearned. A zoned link outside the HA
/// guard (on an HA box or not) has no other fence and is still held.
pub fn to_hold_down(appliance: &Appliance, up: impl Fn(&str) -> bool) -> Vec<String> {
    let fenced = crate::ha::guarded_interfaces(appliance);
    held(appliance)
        .into_iter()
        .filter(|n| !fenced.contains(n) && up(n))
        .collect()
}

/// Whether `name` exists and is administratively up.
fn link_up(name: &str) -> bool {
    std::path::Path::new(&format!("/sys/class/net/{name}")).exists() && !link_down(name)
}

/// Where a persisting agent pins its interface hooks (fabric `persist.rs`).
const PINNED_LINKS: &str = "/sys/fs/bpf/velstra/links";

/// The hooks pinned for a link that are attached to the link as it exists now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PinnedHooks {
    ingress: bool,
    egress: bool,
    /// A pin is left from an earlier device of this name, or cannot be read.
    stale: bool,
}

/// The hooks a persisting agent has on `link`.
fn pinned_hooks(link: &str) -> PinnedHooks {
    read_pinned_hooks(link, PINNED_LINKS, link_index, pinned_link_ifindex)
}

fn read_pinned_hooks(
    link: &str,
    dir: &str,
    index: impl Fn(&str) -> Option<u32>,
    pinned: impl Fn(&Path) -> Option<u32>,
) -> PinnedHooks {
    let mut hooks = PinnedHooks::default();
    // The kernel takes no name with a dot there, and no link name has a colon.
    let pin = link.replace('.', ":");
    let Some(current) = index(link) else {
        return hooks;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return hooks;
    };
    for entry in entries.flatten() {
        let file = entry.file_name();
        let file = file.to_string_lossy();
        let is_xdp = ["xdp-drv-", "xdp-skb-", "xdp-hw-"]
            .iter()
            .any(|prefix| file.strip_prefix(prefix) == Some(&*pin));
        let is_egress = file.strip_prefix("egress-") == Some(&*pin);
        if !is_xdp && !is_egress {
            continue;
        }
        if pinned(&entry.path()) != Some(current) {
            hooks.stale = true;
            continue;
        }
        hooks.ingress |= is_xdp;
        hooks.egress |= is_egress;
    }
    hooks
}

/// Whether the hooks an agent left behind still filter their link: ingress is
/// attached, and no pin belongs to an earlier device of that name. A link with
/// a stale pin is held as before.
fn still_enforced(hooks: PinnedHooks) -> bool {
    hooks.ingress && !hooks.stale
}

pub(crate) fn link_index(name: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The ifindex a pinned XDP or TCX bpf_link is attached to; `None` when it
/// cannot be read and `Some(0)` when its interface is gone.
fn pinned_link_ifindex(path: &Path) -> Option<u32> {
    use std::os::unix::ffi::OsStrExt as _;
    const BPF_OBJ_GET: libc::c_long = 7;
    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
    const LINK_XDP: u32 = 6;
    const LINK_TCX: u32 = 11;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // union bpf_attr for BPF_OBJ_GET: pathname (u64), bpf_fd, file_flags.
    let mut get = [0u64; 2];
    get[0] = name.as_ptr() as u64;
    // SAFETY: the attr buffer and the path outlive the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET,
            get.as_mut_ptr(),
            size_of_val(&get),
        )
    };
    if fd < 0 {
        return None;
    }
    // struct bpf_link_info: type, id, prog_id, then the per-type union at 16,
    // whose first field for XDP and TCX is the ifindex.
    let mut info = [0u8; 64];
    // info attr: bpf_fd (u32), info_len (u32), info (u64).
    let mut attr = [0u64; 2];
    attr[0] = (fd as u64) | ((info.len() as u64) << 32);
    attr[1] = info.as_mut_ptr() as u64;
    // SAFETY: `info` is writable for the length the kernel is told.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET_INFO_BY_FD,
            attr.as_mut_ptr(),
            size_of_val(&attr),
        )
    };
    // SAFETY: fd was returned by BPF_OBJ_GET above and is closed once.
    unsafe { libc::close(fd as i32) };
    if rc < 0 {
        return None;
    }
    let kind = u32::from_ne_bytes(info[0..4].try_into().ok()?);
    if kind != LINK_XDP && kind != LINK_TCX {
        return None;
    }
    Some(u32::from_ne_bytes(info[16..20].try_into().ok()?))
}

/// `sentinel hold-links-down`, run as the agent unit's `ExecStopPost=`: put
/// every zoned link back into the hold. Each link is tried even if one fails,
/// and a failure fails the command, so the unit's `OnFailure=` alert names it.
pub fn hold_down(config: &Path) -> Result<()> {
    let appliance = load_applied(Path::new(crate::session::Session::RUNNING), config)
        .context("no link is held")?;
    let mut failed = Vec::new();
    let mut links = to_hold_down(&appliance, link_up);
    // A persisting agent (`[state] persist`) leaves its pinned hooks
    // attached and enforcing the last policy when it stops, and the next
    // agent swaps its programs into them atomically. Downing such a link
    // would only add an outage — and flush its addresses — across a
    // restart that keeps every connection (DP-12/DP-27).
    links.retain(|link| {
        let enforced = still_enforced(pinned_hooks(link));
        if enforced {
            eprintln!(
                "hold-links-down: {link} kept up: its pinned datapath hooks are still attached"
            );
        }
        !enforced
    });
    // A bond is closed by its table too.
    let mut bonds = crate::bond_hold::zoned(&appliance);
    bonds.retain(|bond, _| links.contains(bond));
    let names: Vec<String> = bonds.keys().cloned().collect();
    if let Err(error) = crate::bond_hold::hold_too(bonds) {
        eprintln!("hold-links-down: {}: {error:#}", names.join(", "));
        failed.extend(names);
    }
    for link in links {
        match crate::system::ip_link(&["set", "dev", &link, "down"]) {
            Ok(()) => eprintln!("hold-links-down: {link} held until the data plane hooks it again"),
            Err(error) => {
                eprintln!("hold-links-down: {link}: {error:#}");
                failed.push(link);
            }
        }
    }
    anyhow::ensure!(
        failed.is_empty(),
        "zoned links left up without a data plane: {}",
        failed.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_whose_pinned_hooks_are_attached_is_not_held_down() {
        let dir = std::env::temp_dir().join(format!("sentinel-pins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for file in [
            "xdp-skb-wan0",
            "egress-wan0",
            "xdp-drv-lan0",
            "xdp-skb-lan0:20",
        ] {
            std::fs::write(dir.join(file), b"").unwrap();
        }
        let dir_text = dir.to_str().unwrap();
        fn pinned_hooks_enforce(
            link: &str,
            dir: &str,
            index: impl Fn(&str) -> Option<u32>,
            pinned: impl Fn(&Path) -> Option<u32>,
        ) -> bool {
            still_enforced(read_pinned_hooks(link, dir, index, pinned))
        }
        let index = |name: &str| match name {
            "wan0" => Some(7),
            "lan0" => Some(8),
            "dmz0" => Some(9),
            "lan0.20" => Some(10),
            _ => None,
        };
        // Both of wan0's pins on its current ifindex: still enforcing.
        assert!(pinned_hooks_enforce("wan0", dir_text, index, |_| Some(7)));
        assert!(pinned_hooks_enforce("lan0.20", dir_text, index, |_| Some(
            10
        )));
        // lan0's pin belongs to an earlier incarnation: hold it.
        assert!(!pinned_hooks_enforce("lan0", dir_text, index, |_| Some(3)));
        // An egress pin that is detached spoils an attached XDP pin.
        let detached_egress = |p: &Path| Some(if p.ends_with("egress-wan0") { 0 } else { 7 });
        assert!(!pinned_hooks_enforce(
            "wan0",
            dir_text,
            index,
            detached_egress
        ));
        assert_eq!(
            read_pinned_hooks("wan0", dir_text, index, detached_egress),
            PinnedHooks {
                ingress: true,
                egress: false,
                stale: true
            }
        );
        assert!(!read_pinned_hooks("lan0", dir_text, index, |_| Some(8)).egress);
        // No pin, an unreadable pin, a missing link or a missing directory: hold.
        assert!(!pinned_hooks_enforce("dmz0", dir_text, index, |_| Some(9)));
        assert!(!pinned_hooks_enforce("wan0", dir_text, index, |_| None));
        assert!(!pinned_hooks_enforce("gone0", dir_text, index, |_| Some(7)));
        assert!(!pinned_hooks_enforce(
            "wan0",
            "/nonexistent/velstra/links",
            index,
            |_| Some(7)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_enabled_zoned_links_networkd_raises_are_held() {
        let appliance = Appliance::from_toml(
            r#"
[system]
hostname = "fw"
[zone.lan]
[[interface]]
name = "lan0"
zone = "lan"
[[interface]]
name = "mgmt0"
[[interface]]
name = "off0"
zone = "lan"
disabled = true
"#,
        )
        .unwrap();
        assert_eq!(held(&appliance), BTreeSet::from(["lan0".to_string()]));
        assert_eq!(dark(&appliance, |_| true, |_| false), names(&["lan0"]));
        assert!(dark(&appliance, |_| false, |_| true).is_empty());
    }

    #[test]
    fn show_interfaces_names_each_dark_link_and_why() {
        assert_eq!(show_lines(&[]), "");
        let text = show_lines(&names(&["lan0", "dmz0"]));
        assert_eq!(text.lines().count(), 2);
        assert!(
            text.starts_with("lan0: held: waiting for datapath"),
            "{text}"
        );
    }

    #[test]
    fn a_dark_link_alerts_once_after_the_threshold_and_once_when_up() {
        let mut watch = DarkLinkWatch::default();
        let start = Instant::now();
        let lan = names(&["lan0"]);
        assert!(watch.observe(&lan, false, start).is_none());
        assert!(
            watch
                .observe(
                    &lan,
                    false,
                    start + HELD_ALERT_AFTER - Duration::from_millis(1)
                )
                .is_none(),
            "an ordinary agent start must stay quiet"
        );
        let alert = watch
            .observe(&lan, false, start + HELD_ALERT_AFTER)
            .expect("past the threshold");
        assert_eq!(alert.subject, "zoned links held down");
        assert!(alert.detail.contains("lan0"), "{}", alert.detail);
        assert!(
            alert.detail.contains("velstra.service) is not running"),
            "{}",
            alert.detail
        );
        assert!(
            watch
                .observe(&lan, false, start + 10 * HELD_ALERT_AFTER)
                .is_none(),
            "one alert per episode"
        );
        // A second link going dark later is its own news.
        let both = names(&["lan0", "dmz0"]);
        let later = start + 11 * HELD_ALERT_AFTER;
        assert!(watch.observe(&both, true, later).is_none());
        let second = watch
            .observe(&both, true, later + HELD_ALERT_AFTER)
            .expect("dmz0 past its own threshold");
        assert!(second.detail.starts_with("dmz0 has"), "{}", second.detail);
        assert!(second.detail.contains("could not hook them"));
        // Recovery is reported once everything alerted on is up again.
        assert!(
            watch
                .observe(&names(&["dmz0"]), true, later + 2 * HELD_ALERT_AFTER)
                .is_none()
        );
        let up = watch
            .observe(&[], true, later + 3 * HELD_ALERT_AFTER)
            .expect("all up again");
        assert_eq!(up.subject, "held links up again");
        assert!(
            watch
                .observe(&[], true, later + 4 * HELD_ALERT_AFTER)
                .is_none()
        );
    }

    #[test]
    fn a_brief_dark_spell_stays_quiet_in_both_directions() {
        let mut watch = DarkLinkWatch::default();
        let start = Instant::now();
        assert!(watch.observe(&names(&["lan0"]), true, start).is_none());
        assert!(
            watch
                .observe(&[], true, start + Duration::from_secs(3))
                .is_none()
        );
    }

    #[test]
    fn a_stopped_agent_leaves_only_its_raised_zoned_links_to_hold() {
        let appliance = Appliance::from_toml(
            r#"
[system]
hostname = "fw"
[zone.lan]
[zone.wan]
[[interface]]
name = "eth1"
zone = "lan"
[[interface]]
name = "eth0"
zone = "wan"
[[interface]]
name = "eth2"
"#,
        )
        .unwrap();
        // eth0 is already down; eth2 is unzoned and never held.
        let up = |n: &str| n != "eth0";
        assert_eq!(to_hold_down(&appliance, up), vec!["eth1".to_string()]);
    }

    #[test]
    fn a_document_that_only_the_boot_accepts_still_names_the_links_to_hold() {
        let dir = std::env::temp_dir().join(format!("sentinel-applied-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (running, saved) = (dir.join("running.toml"), dir.join("appliance.toml"));
        let document = |link: &str, more: &str| {
            format!(
                "{more}\n[system]\nhostname = \"fw\"\n[zone.lan]\n[zone.wan]\n\
                 [[interface]]\nname = \"{link}\"\nzone = \"lan\"\n"
            )
        };
        let old_rule =
            "[[rule]]\nname = \"old\"\nfrom = \"lan\"\nto = \"wan\"\naction = \"accept\"";
        let held = || load_applied(&running, &saved).map(|a| to_hold_down(&a, |_| true));

        for more in ["from-a-newer-version = true", old_rule] {
            std::fs::write(&saved, document("eth1", more)).unwrap();
            assert!(Appliance::load(&saved).is_err(), "a commit accepts {more}");
            assert_eq!(held().unwrap(), ["eth1"], "{more}");
        }
        // What a commit left behind comes first, unless it cannot be read.
        std::fs::write(&running, document("eth2", "")).unwrap();
        assert_eq!(held().unwrap(), ["eth2"]);
        std::fs::write(&running, "[system").unwrap();
        assert_eq!(held().unwrap(), ["eth1"]);
        std::fs::write(&saved, "[system").unwrap();
        assert!(held().is_err());
        std::fs::remove_file(&running).unwrap();
        std::fs::remove_file(&saved).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn an_ha_member_leaves_guard_fenced_links_up_and_holds_the_rest() {
        let mut appliance = Appliance::from_toml(
            r#"
[system]
hostname = "fw"
[zone.lan]
[zone.sync]
[[interface]]
name = "lan0"
zone = "lan"
[[interface]]
name = "sync0"
zone = "sync"
"#,
        )
        .unwrap();
        // Pairing material is beside the point here; only the mapping from
        // `system.ha` to the guarded links matters.
        appliance.system.ha = Some(crate::config::Ha {
            enabled: true,
            witness: "192.0.2.10:5440".into(),
            sync_interface: "sync0".into(),
            ..Default::default()
        });
        assert!(crate::ha::guarded_interfaces(&appliance).contains("lan0"));
        assert!(!crate::ha::guarded_interfaces(&appliance).contains("sync0"));
        // lan0 is fenced by the pinned HA guard, which outlives the agent;
        // downing it would flush its addresses, VIPs and neighbours and stall
        // established flows after recovery. sync0 is zoned but outside the
        // guard, so nothing else closes it: it is still held.
        assert_eq!(
            to_hold_down(&appliance, |_| true),
            vec!["sync0".to_string()]
        );
    }
}
