//! Waiting for the data plane before a link comes up that somebody else raises.
//!
//! networkd leaves a zoned link down and the agent raises it
//! ([`crate::net::held_until_attached`]). A link that a program of its own
//! makes or raises needs the other way round: the program waits. Every such
//! wait goes through this module, so that there is one answer to "is this link
//! filtered".
//!
//! The answer is read from the kernel (the hooks attached to the link
//! as it exists now) and from the agent's `status`. Nothing here asks the agent
//! to do anything: it hooks a new link by itself within its two-second poll,
//! and a request to reconcile would also raise links an operator took down.

use std::{
    io::Write as _,
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::attached_hooks::{AttachedHooks, attached_hooks};
use crate::config::{Appliance, Interface};
use crate::held_links::{HELD_ALERT_AFTER, HELD_STATE};

/// How long a PPP session waits for its hooks. The peer gives up on a session
/// that does not negotiate after about 30 s (RFC 1661: ten requests, 3 s
/// apart); one question to the agent may take three of them.
const HOOK_WAIT: Duration = Duration::from_secs(20);

/// The pause of a unit between two tries (`RestartSec=` in the image), and the
/// longest one after it has doubled with every try.
const FIRST_PAUSE: Duration = Duration::from_secs(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(300);

/// The line in a rendered file that tells the unit to wait. A file without it is
/// for a link without a zone, which nothing filters.
pub(crate) const WAITS: &str = "# waits for the firewall\n";

/// What each link waits for: the number of failed tries, then the reason.
const NOTES: &str = "/run/sentinel/waiting";

/// What to do about a link that waits. It can be the link the operator came in
/// over, so this names the way in that is left.
const WAY_OUT: &str = "On the console of the box, check: systemctl status velstra";

/// The hooks a link has to carry before it may forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Needs {
    Ingress,
    IngressAndEgress,
}

/// The hooks the agent puts on `link` under its configuration `config`; `None`
/// when the configuration does not name the link.
///
/// The agent attaches ingress to every interface it is given, and egress where
/// something needs it (`egress_interfaces` in fabric): a stateful policy, which
/// makes it cover every interface, source NAT, an MSS ceiling, a rule or a
/// default for the way out, or a prefix translation.
pub(crate) fn needs(config: &str, link: &str) -> Result<Option<Needs>> {
    let config: toml::Table = config.parse().context("the firewall's configuration")?;
    let rows = |table: &toml::Table, key: &str| -> Vec<toml::Table> {
        let rows = table.get(key).and_then(toml::Value::as_array);
        rows.into_iter()
            .flatten()
            .filter_map(|row| row.as_table().cloned())
            .collect()
    };
    let is = |table: &toml::Table, key: &str| {
        table.get(key).and_then(toml::Value::as_bool) == Some(true)
    };
    let interfaces = rows(&config, "interface");
    let named =
        |row: &toml::Table, key: &str| row.get(key).and_then(toml::Value::as_str) == Some(link);
    let Some(interface) = interfaces.iter().find(|row| named(row, "name")) else {
        return Ok(None);
    };
    let policies = rows(&config, "policy");
    let own_policy = policies
        .iter()
        .find(|policy| policy.get("id") == interface.get("policy"));
    let egress = is(&config, "stateful")
        || policies.iter().any(|policy| is(policy, "stateful"))
        || is(interface, "masquerade")
        || interface.contains_key("mss")
        || own_policy.is_some_and(|policy| {
            is(policy, "egress_default_drop")
                || rows(policy, "port_rule")
                    .iter()
                    .any(|rule| rule.get("direction").and_then(toml::Value::as_str) == Some("out"))
        })
        || rows(&config, "npt66")
            .iter()
            .any(|rule| named(rule, "interface"));
    Ok(Some(if egress {
        Needs::IngressAndEgress
    } else {
        Needs::Ingress
    }))
}

const ABSENT: &str = "the link does not exist";

/// Whether the data plane filters `link` now, else the reason why not.
pub(crate) fn filtered(link: &str) -> Result<(), String> {
    filtered_within(link, Duration::ZERO)
}

fn agent_config() -> Result<String, String> {
    std::fs::read_to_string(crate::repl::DEFAULT_VELSTRA_OUT)
        .map_err(|error| format!("the firewall has no configuration: {error}"))
}

/// Whether `link` has the hooks it needs under the agent's configuration, else
/// what it lacks. The agent is not asked.
fn hooked(link: &str, config: &str) -> Result<(), String> {
    let needs = needs(config, link)
        .map_err(|error| format!("{error:#}"))?
        .ok_or("the firewall's configuration does not name it")?;
    let index = device(link).ok_or(ABSENT)?;
    let hooks = attached_hooks(index)
        .map_err(|error| format!("the kernel does not say what filters it: {error}"))?;
    enough(needs, hooks)
}

fn enough(needs: Needs, hooks: AttachedHooks) -> Result<(), String> {
    if !hooks.ingress {
        return Err("the firewall has not hooked it".into());
    }
    if needs == Needs::IngressAndEgress && !hooks.egress {
        return Err("the firewall has not hooked its way out".into());
    }
    Ok(())
}

/// Like [`filtered`], and the agent's last update went through: after one that
/// failed it can be ready with the configuration from before.
pub(crate) fn filtered_and_settled(link: &str) -> Result<(), String> {
    filtered(link)?;
    settled(&crate::velstra::query("status"))
}

fn settled(status: &Result<String>) -> Result<(), String> {
    firewall_ready(status)?;
    match status {
        Ok(reply) if reply.trim() != "Ready" => Err(reply.trim().replace('\n', "; ")),
        _ => Ok(()),
    }
}

/// Whether the agent answered `status` with its configuration in force.
fn firewall_ready(status: &Result<String>) -> Result<(), String> {
    match status {
        Ok(reply) if reply.lines().next() == Some("Ready") => Ok(()),
        Ok(reply) => Err(reply.trim().replace('\n', "; ")),
        Err(error) => Err(format!("{error:#}")),
    }
}

/// `sentinel await-hooks`, run by pppd twice for each session: once its device
/// exists, which is before the login at the provider, and again before the
/// device is raised. Return once the link is filtered.
///
/// An error means it is not, and the caller has to end the session. The error
/// names the next try.
pub fn await_hooks(link: &str) -> Result<()> {
    let Err(why) = filtered_within(link, HOOK_WAIT) else {
        Note::clear(link);
        return Ok(());
    };
    let tries = Note::read(link).tries.saturating_add(1);
    Note::write(link, tries, &why);
    anyhow::bail!(
        "the firewall is not active on this link after {} s ({why}). The line stays down until \
         it is; next try in {} s",
        HOOK_WAIT.as_secs(),
        pause(tries).as_secs()
    )
}

/// `sentinel await-session`, run for each client of the VPN and each PPPoE
/// subscriber once the link of the session exists, before it carries anything
/// ([`crate::session_links`]). An error means that the link is not filtered, and
/// the caller has to refuse the session.
pub fn await_session(link: &str, config: &Path) -> Result<()> {
    let appliance = Appliance::load_active(config)
        .with_context(|| format!("{link}: session refused, whose link it is is not known"))?;
    crate::session_links::refuse_taken(&appliance, link)?;
    switch_ipv6_off(link)
        .with_context(|| format!("{link}: session refused, IPv6 cannot be switched off on it"))?;
    filtered_within(link, HOOK_WAIT).map_err(|why| {
        anyhow::anyhow!(
            "{link}: session refused, the firewall is not active on its link after {} s ({why}). \
             Check: systemctl status velstra",
            HOOK_WAIT.as_secs()
        )
    })
}

/// No session has IPv6. A client can send it all the same: `noipv6` only keeps pppd
/// from negotiating it, and the kernel takes what comes.
fn switch_ipv6_off(link: &str) -> std::io::Result<()> {
    match std::fs::write(format!("/proc/sys/net/ipv6/conf/{link}/disable_ipv6"), "1") {
        // The kernel has no IPv6, or the link is gone.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// Look at `link` until it is filtered, or give the reason why it is not after
/// `patience`.
fn filtered_within(link: &str, patience: Duration) -> Result<(), String> {
    look_until(
        patience,
        || hooked(link, &agent_config()?),
        || firewall_ready(&crate::velstra::query("status")),
    )
}

/// The kernel is asked at every look, the agent only once the hooks are there:
/// many links may wait at the same time for an agent that is at work.
fn look_until(
    patience: Duration,
    mut hooks: impl FnMut() -> Result<(), String>,
    mut agent: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let start = Instant::now();
    loop {
        // The hooks first: the agent answers only once it is through with a change.
        let hooks = hooks();
        let last = start.elapsed() >= patience;
        let absent = hooks.as_ref().is_err_and(|why| why == ABSENT);
        // An agent that is not ready is the better reason to give in the end.
        let state = if hooks.is_ok() || (last && !absent) {
            agent().and(hooks)
        } else {
            hooks
        };
        if state.is_ok() || last {
            return state;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `sentinel await-firewall`, run in front of a program that makes or raises
/// `link`: return once that is safe.
///
/// There is no limit. The unit counts as started meanwhile, so neither a commit
/// nor the boot waits for this.
///
/// The device of a `session` does not exist before it is dialled, so all there
/// is to wait for is the agent; [`await_hooks`] does the rest. After tries that
/// found no hooks the pause grows, unless somebody started the unit.
pub fn await_firewall(link: &str, session: bool) {
    if session {
        let tries = Note::read(link).tries;
        if tries > 0 && restarted_by_systemd(&format!("sentinel-pppoe@{link}.service")) {
            std::thread::sleep(pause(tries).saturating_sub(FIRST_PAUSE));
        } else {
            Note::clear(link);
        }
    }
    // A modem or a radio that is not plugged in is nobody's fault: that time
    // does not count.
    let mut start = Instant::now();
    let mut told = false;
    let mut noted = String::new();
    loop {
        let state = if session {
            firewall_ready(&crate::velstra::query("status"))
        } else {
            filtered(link)
        };
        let Err(why) = state else { break };
        if why == ABSENT {
            start = Instant::now();
        }
        if why != noted {
            Note::write(link, Note::read(link).tries, &why);
            noted.clone_from(&why);
        }
        if !told && start.elapsed() >= HELD_ALERT_AFTER {
            // `<3>` is the priority, for journald.
            eprintln!(
                "<3>{link}: stays down until the firewall runs and is active on it ({why}). \
                 {WAY_OUT}"
            );
            told = true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let tries = if session { Note::read(link).tries } else { 0 };
    if tries > 0 {
        // The count stays until a session finds its hooks, the reason does not.
        Note::write(link, tries, "");
    } else {
        Note::clear(link);
    }
    if told {
        eprintln!("{link}: the firewall is ready, starting");
    }
}

/// How patient a commit is with the data plane. A commit that is rolled back for
/// nothing costs more than one that waits.
struct Patience {
    /// For a hook that is missing while the agent says that it is ready. The
    /// agent was asked to put the hooks on before this starts.
    hooks: Duration,
    /// For an agent that does not answer or is still at work, which says nothing
    /// about the hooks.
    agent: Duration,
    /// Between two looks.
    pause: Duration,
}

const COMMIT: Patience = Patience {
    hooks: Duration::from_secs(10),
    agent: Duration::from_secs(60),
    pause: Duration::from_millis(100),
};

/// What a look at the hooks after a commit found.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Findings {
    /// Why the agent did not say that it is ready, if it never did. The other
    /// fields are empty then: nobody knows.
    #[serde(default)]
    pub(crate) not_ready: Option<String>,
    /// Links that are up and not filtered, with the reason.
    pub(crate) open: Vec<(String, String)>,
    /// What the agent warns about, for a link that is filtered.
    pub(crate) warnings: Vec<(String, String)>,
    /// Links on which the firewall does not run in the driver.
    #[serde(default)]
    pub(crate) generic: Vec<String>,
}

/// Look at the hooks of `links`, and at the `members` (`port=bond` or
/// `port=bridge`) that must not have one of their own. The hooks are root's to read, so an operator's
/// commit has it done by [`check_hooks`].
pub(crate) fn look(links: &[&str], members: &[String]) -> Result<Findings> {
    if crate::system::is_root() {
        return Ok(find(links, members));
    }
    let mut args = vec!["check-hooks"];
    args.extend(members.iter().flat_map(|member| ["--member", member]));
    args.push("--");
    args.extend(links);
    let output = crate::system::escalated_output("sentinel-self", &args)?;
    anyhow::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    serde_json::from_slice(&output.stdout).context("reading what the look at the hooks found")
}

/// `sentinel check-hooks`: [`look`], as root and as JSON.
pub fn check_hooks(links: &[String], members: &[String]) -> Result<()> {
    let links: Vec<&str> = links.iter().map(String::as_str).collect();
    println!("{}", serde_json::to_string(&find(&links, members))?);
    Ok(())
}

fn find(links: &[&str], members: &[String]) -> Findings {
    let is_up = |link: &&&str| device(link).is_some() && !crate::held_links::link_down(link);
    let look = || {
        let config = agent_config();
        let hooked = |link: &str| hooked(link, config.as_ref().map_err(Clone::clone)?);
        links
            .iter()
            .filter(is_up)
            .filter_map(|link| Some(((*link).to_owned(), hooked(link).err()?)))
            // It can have gone away in between.
            .filter(|(link, _)| device(link).is_some())
            .chain(members.iter().filter_map(|member| kept_out(member)))
            .collect()
    };
    // Asked once for all links: a slow agent takes seconds for each answer.
    let agent = || match links.iter().any(|link| is_up(&link)) {
        true => firewall_ready(&crate::velstra::query("status")),
        false => Ok(()),
    };
    match settle(&COMMIT, look, agent) {
        Ok(open) => {
            let agent = crate::velstra::query("hooks").unwrap_or_default();
            explain(open, &agent, links)
        }
        Err(why) => Findings {
            not_ready: Some(why),
            ..Findings::default()
        },
    }
}

/// Look until every link has its hooks and the agent is ready. What is missing
/// counts only if a look finds it that began after the agent was ready, whatever
/// the clock says. An error is the reason why the agent never was.
fn settle(
    patience: &Patience,
    mut look: impl FnMut() -> Vec<(String, String)>,
    mut agent: impl FnMut() -> Result<(), String>,
) -> Result<Vec<(String, String)>, String> {
    let start = Instant::now();
    let mut ready: Option<Instant> = None;
    loop {
        // The hooks first: the agent answers only once it is through with a change.
        let open = look();
        match agent() {
            Ok(()) if open.is_empty() => return Ok(open),
            Ok(()) if ready.is_some_and(|ready| ready.elapsed() >= patience.hooks) => {
                return Ok(open);
            }
            Ok(()) => {
                ready.get_or_insert_with(Instant::now);
            }
            Err(why) if start.elapsed() >= patience.agent => return Err(why),
            Err(_) => ready = None,
        }
        std::thread::sleep(patience.pause);
    }
}

/// Add what the agent says about the links. An agent that does not know the
/// question answers with something else than JSON, and adds nothing.
fn explain(open: Vec<(String, String)>, agent: &str, links: &[&str]) -> Findings {
    let agent: serde_json::Value = serde_json::from_str(agent).unwrap_or_default();
    let says = |link: &str, what: &str| agent[link][what].as_str().map(str::to_owned);
    Findings {
        not_ready: None,
        generic: links
            .iter()
            .filter(|link| says(link, "xdp").as_deref() == Some("generic"))
            .map(|link| (*link).to_owned())
            .collect(),
        warnings: links
            .iter()
            .filter(|link| !open.iter().any(|(name, _)| name == *link))
            .filter_map(|link| Some(((*link).to_owned(), says(link, "warning")?)))
            .collect(),
        open: open
            .into_iter()
            .map(|(link, why)| match says(&link, "error") {
                Some(error) => (link, format!("{why}: {error}")),
                None => (link, why),
            })
            .collect(),
    }
}

/// Whether `member` (`port=bond` or `port=bridge`) still has a hook from a zone
/// of its own.
fn kept_out(member: &str) -> Option<(String, String)> {
    let (port, upper) = member.split_once('=')?;
    let hooks = device(port).and_then(|index| attached_hooks(index).ok());
    if !hooks.is_some_and(|hooks| hooks.ingress) || device(upper).is_none() {
        return None;
    }
    let master = std::fs::read_link(format!("/sys/class/net/{port}/master")).ok();
    let joined = master.is_some_and(|path| path.file_name() == Some(upper.as_ref()));
    let bridge = Path::new(&format!("/sys/class/net/{upper}/bridge")).exists();
    Some((port.to_owned(), old_filter(port, upper, joined, bridge)?))
}

/// What is wrong with a `port` that still has a hook of its own. The kernel does
/// not take it into a bond that has one. A bridge takes it, but then the old
/// hook judges the traffic of the port in place of the bridge's zone.
fn old_filter(port: &str, upper: &str, joined: bool, bridge: bool) -> Option<String> {
    let effect = match (bridge, joined) {
        (true, _) => format!(", which judges its traffic before {upper} does"),
        (false, false) => format!(" and cannot join {upper}"),
        (false, true) => return None,
    };
    Some(format!(
        "it still has its packet filter{effect}. Remove the zone from {port}, \
         commit, save and reboot. Then add {port} to {upper}"
    ))
}

/// `sentinel run-hooked`, the main process of a radio's unit: run `command` once
/// `link` is filtered, and end it as soon as that device or its hook is gone.
///
/// hostapd and wpa_supplicant wait for a card that went away and raise it when
/// it returns, as a new device without hooks. They also raise a link that was
/// held down, once its radio is switched on. So they do not get to see either:
/// the unit fails and starts again, with the wait in front, which says why the
/// link is down.
pub fn run_hooked(link: &str, command: &[String]) -> Result<()> {
    // Before the wait, so that no change after it is missed.
    let changes = link_changes().context("watching the links")?;
    let index = loop {
        await_firewall(link, false);
        let index = device(link);
        // The hooks were on the device that has this index now.
        if index.is_some() && filtered(link).is_ok() && device(link) == index {
            break index;
        }
    };
    let (program, args) = command.split_first().context("no program to run")?;
    let mut child = Command::new(program)
        .args(args)
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let ended = supervise(&mut child, &changes, || {
        device(link) == index && !lost_its_hook(link)
    });
    if let Ok(Some(status)) = &ended {
        anyhow::ensure!(status.success(), "{program} ended: {status}");
        return Ok(());
    }
    child
        .kill()
        .and_then(|()| child.wait().map(drop))
        .with_context(|| format!("ending {program}"))?;
    ended.with_context(|| format!("watching {program}"))?;
    // In case the program was quicker with a card that is back already.
    if device(link).is_some() && filtered(link).is_err() {
        crate::system::ip_link(&["set", "dev", link, "down"])?;
    }
    anyhow::bail!(
        "{link}: the device or its packet filter is gone; {program} starts again once the \
         firewall is active on the link"
    )
}

/// `sentinel still-hooked`, asked by the dial script of a modem while the bearer
/// is up. An error means that nothing filters the link any more; it is down then.
pub fn still_hooked(link: &str) -> Result<()> {
    if !lost_its_hook(link) {
        return Ok(());
    }
    crate::system::ip_link(&["set", "dev", link, "down"])?;
    anyhow::bail!("{link}: the packet filter is gone; the link is down until it is back")
}

/// Whether `link` exists without the hook for what it receives. The hook for
/// what it sends is not looked at: a commit that makes one necessary has it put
/// on a moment later. A pin that is just being replaced does not count either.
fn lost_its_hook(link: &str) -> bool {
    // A kernel that does not say counts as gone: this keeps a radio off.
    let filters = |index| attached_hooks(index).is_ok_and(|hooks| hooks.ingress);
    let gone = || device(link).is_some_and(|index| !filters(index));
    gone()
        && (0..3).all(|_| {
            std::thread::sleep(Duration::from_millis(150));
            gone()
        })
}

/// Wait until `child` ends, and return its status, or until `same` no longer
/// holds, and return `None`.
fn supervise(
    child: &mut Child,
    changes: &OwnedFd,
    same: impl Fn() -> bool,
) -> std::io::Result<Option<ExitStatus>> {
    // SAFETY: the call has no pointers; a negative result is not a descriptor.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
    if pidfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: just opened, and owned by nobody else.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as i32) };
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if !same() {
            return Ok(None);
        }
        let mut wait = [pidfd.as_raw_fd(), changes.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: `wait` holds two entries. The time limit covers messages the
        // kernel dropped; an interrupted wait looks again as well.
        unsafe { libc::poll(wait.as_mut_ptr(), 2, 1000) };
        if wait[1].revents != 0 {
            // What changed does not matter, `same` looks. An overrun is a
            // change as well.
            let mut message = [0u8; 8192];
            // SAFETY: the buffer is as long as the call is told.
            unsafe {
                libc::recv(
                    changes.as_raw_fd(),
                    message.as_mut_ptr().cast(),
                    message.len(),
                    libc::MSG_DONTWAIT,
                )
            };
        }
    }
}

/// A socket that becomes readable when a link changes, appears or goes.
fn link_changes() -> std::io::Result<OwnedFd> {
    // SAFETY: a negative result is not a descriptor.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: just opened, and owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: all zeros is a valid address of this type.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    address.nl_groups = libc::RTMGRP_LINK as u32;
    // SAFETY: the address is as long as the call is told.
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const address).cast(),
            size_of_val(&address) as u32,
        )
    };
    if bound < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

/// The index of the device called `link`. Not from `/sys`, which still lists a
/// device while the kernel announces that it is gone.
fn device(link: &str) -> Option<u32> {
    let name = std::ffi::CString::new(link).ok()?;
    // SAFETY: a string with its end, which outlives the call.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => None,
        index => Some(index),
    }
}

/// The whole pause after `tries` failed ones.
fn pause(tries: u32) -> Duration {
    let doubled = 2u32.saturating_pow(tries.saturating_sub(1));
    FIRST_PAUSE.saturating_mul(doubled).min(LONGEST_PAUSE)
}

/// Whether systemd started `unit` again by itself. A commit, a boot or an
/// operator resets the count.
fn restarted_by_systemd(unit: &str) -> bool {
    Command::new(crate::system::bin("systemctl"))
        .args(["show", "--property=NRestarts", "--value", unit])
        .output()
        .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).trim() != "0")
}

/// Open `dir`, which has to be a directory of our own. The operators' group may
/// write in the directory above it, so nothing is written through the path.
fn own_directory(dir: &Path) -> std::io::Result<std::fs::File> {
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)?;
    // SAFETY: it has no arguments and cannot fail.
    if dir.metadata()?.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::other(
            "the directory belongs to somebody else",
        ));
    }
    Ok(dir)
}

/// The path of `name` in an open directory.
fn within(dir: &std::fs::File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()))
}

/// What a link waits for, kept for the next try and for `show interfaces`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Note {
    tries: u32,
    why: String,
}

impl Note {
    fn path(link: &str) -> PathBuf {
        Path::new(NOTES).join(link)
    }

    fn parse(text: &str) -> Self {
        let (tries, why) = text.split_once('\n').unwrap_or((text, ""));
        Self {
            tries: tries.parse().unwrap_or(0),
            why: why.trim().to_owned(),
        }
    }

    fn read(link: &str) -> Self {
        std::fs::read_to_string(Self::path(link))
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    /// A note that cannot be written costs the longer pause and a line in
    /// `show interfaces`, not the wait.
    fn write(link: &str, tries: u32, why: &str) {
        let note = Self {
            tries,
            why: why.replace('\n', "; "),
        };
        if let Err(error) = note.write_to(Path::new(NOTES), link) {
            eprintln!("{link}: {NOTES}: {error}");
        }
    }

    /// The modes are set, not left to the umask: pppd gives its scripts one that
    /// would keep an operator from reading the reason.
    fn write_to(&self, dir: &Path, link: &str) -> std::io::Result<()> {
        let mode = std::fs::Permissions::from_mode;
        std::fs::create_dir_all(dir)?;
        let dir = own_directory(dir)?;
        dir.set_permissions(mode(0o755))?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(within(&dir, link))?;
        file.set_permissions(mode(0o644))?;
        writeln!(file, "{}\n{}", self.tries, self.why)
    }

    fn clear(link: &str) {
        let removed = own_directory(Path::new(NOTES))
            .and_then(|dir| std::fs::remove_file(within(&dir, link)));
        match removed {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                eprintln!("{link}: {NOTES}: {error}");
            }
            _ => {}
        }
    }
}

/// Whether a program of its own raises `iface`, a radio or a modem, so that it
/// can be down without the data plane being the reason.
pub(crate) fn has_own_program(iface: &Interface) -> bool {
    iface.wireless.is_some() || iface.wwan.is_some()
}

/// Whether the program of `link` waits for the data plane now.
pub(crate) fn waiting(link: &str) -> bool {
    !Note::read(link).why.is_empty()
}

/// The lines `show interfaces` adds for the links that wait here.
pub fn show_lines(appliance: &Appliance) -> String {
    let links = appliance
        .interfaces
        .iter()
        .filter(|i| !i.disabled && i.zone.is_some() && (i.is_pppoe() || has_own_program(i)));
    lines(links.map(|i| (i.name.as_str(), Note::read(&i.name))))
}

fn lines<'a>(notes: impl Iterator<Item = (&'a str, Note)>) -> String {
    notes
        .filter(|(_, note)| !note.why.is_empty())
        .map(|(link, note)| format!("{link}: {HELD_STATE} ({}). {WAY_OUT}\n", note.why))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = r#"
stateful = false
[[policy]]
id = 1
stateful = false
[[policy.port_rule]]
direction = "in"
[[policy]]
id = 2
stateful = false
[[policy.port_rule]]
direction = "out"
[[interface]]
name = "plain0"
policy = 1
[[interface]]
name = "out0"
policy = 2
[[interface]]
name = "nat0"
policy = 1
masquerade = true
[[interface]]
name = "mss0"
policy = 1
mss = 1452
[[interface]]
name = "npt0"
policy = 1
[[npt66]]
interface = "npt0"
"#;

    #[test]
    fn a_link_needs_the_egress_hook_where_the_agent_attaches_one() {
        let of = |config: &str, link: &str| needs(config, link).unwrap();
        assert_eq!(of(AGENT, "plain0"), Some(Needs::Ingress));
        for link in ["out0", "nat0", "mss0", "npt0"] {
            assert_eq!(of(AGENT, link), Some(Needs::IngressAndEgress), "{link}");
        }
        // One stateful policy covers every interface, whatever its own says.
        for stateful in [
            AGENT.replacen("stateful = false", "stateful = true", 1),
            AGENT.replace("id = 2\nstateful = false", "id = 2\nstateful = true"),
        ] {
            assert_eq!(of(&stateful, "plain0"), Some(Needs::IngressAndEgress));
        }
        let drops = AGENT.replacen("id = 1\n", "id = 1\negress_default_drop = true\n", 1);
        assert_eq!(of(&drops, "plain0"), Some(Needs::IngressAndEgress));
        assert_eq!(of(AGENT, "other0"), None);
        assert!(needs("interface = [", "plain0").is_err());
    }

    /// The names above are the ones Sentinel renders.
    #[test]
    fn a_rendered_configuration_is_read_as_the_agent_reads_it() {
        let render = |stateful: bool, extra: &str| {
            let appliance = Appliance::from_toml(&format!(
                r#"
[system]
hostname = "fw"
[firewall]
stateful = {stateful}
[zone.wan]
[zone.lan]
[[interface]]
name = "eth0"
zone = "wan"
[[interface]]
name = "eth1"
zone = "lan"
{extra}
"#
            ))
            .unwrap();
            toml::to_string(&crate::compile::compile(&appliance)).unwrap()
        };
        let nat = "[[nat.source]]\nname = \"out\"\nzone = \"wan\"\n";
        assert_eq!(
            needs(&render(false, ""), "eth0").unwrap(),
            Some(Needs::Ingress)
        );
        for (config, link) in [(render(true, ""), "eth1"), (render(false, nat), "eth0")] {
            assert_eq!(
                needs(&config, link).unwrap(),
                Some(Needs::IngressAndEgress),
                "{config}"
            );
        }
    }

    #[test]
    fn an_agent_whose_last_update_failed_has_not_settled() {
        let settled = |reply: &str| settled(&Ok(reply.to_owned()));
        settled("Ready\n").unwrap();
        let why = settled("Ready\nLast update: no such port\n").unwrap_err();
        assert_eq!(why, "Ready; Last update: no such port");
        settled("Updating\n").unwrap_err();
        settled("").unwrap_err();
    }

    #[test]
    fn only_an_agent_with_its_configuration_in_force_is_ready() {
        for (reply, ready) in [
            ("Ready\n", true),
            ("Ready\nLast update: refused\n", true),
            ("Updating\n", false),
            ("Failed (traffic blocked)\nLast update: Ready\n", false),
            ("error: Ready\n", false),
            ("", false),
        ] {
            let answer = firewall_ready(&Ok(reply.to_owned()));
            assert_eq!(answer.is_ok(), ready, "{reply:?}");
        }
        assert!(firewall_ready(&Err(anyhow::anyhow!("no socket"))).is_err());
    }

    #[test]
    fn a_link_is_filtered_with_every_hook_it_needs() {
        let with = |ingress, egress| AttachedHooks { ingress, egress };
        let both = Needs::IngressAndEgress;
        assert!(enough(both, with(true, true)).is_ok());
        assert!(enough(Needs::Ingress, with(true, false)).is_ok());
        for (needs, hooks) in [
            (Needs::Ingress, with(false, false)),
            (both, with(false, true)),
            (both, with(true, false)),
        ] {
            let why = enough(needs, hooks).unwrap_err();
            assert!(why.contains("has not hooked"), "{why}");
        }
    }

    #[test]
    fn the_agent_is_asked_once_the_hooks_are_there_and_for_the_last_reason() {
        let missing = || Err::<(), _>("the firewall has not hooked it".to_owned());
        let busy = || Err::<(), _>("Updating".to_owned());
        let patience = Duration::from_millis(250);

        // Hooked at the third look: one question.
        let (mut looks, mut asked) = (0, 0);
        let hooks = || {
            looks += 1;
            if looks < 3 { missing() } else { Ok(()) }
        };
        let agent = || {
            asked += 1;
            Ok(())
        };
        assert_eq!(look_until(Duration::from_secs(60), hooks, agent), Ok(()));
        assert_eq!((looks, asked), (3, 1));

        // Never hooked: one question at the end, and its answer is the reason.
        let mut asked = 0;
        let agent = || {
            asked += 1;
            busy()
        };
        assert_eq!(look_until(patience, missing, agent), busy());
        assert_eq!(asked, 1);
        assert_eq!(look_until(patience, missing, || Ok(())), missing());

        // Hooked, and the agent is not ready: not filtered.
        assert_eq!(look_until(Duration::ZERO, || Ok(()), busy), busy());

        // A link that is not there is no question for the agent.
        let gone = || Err::<(), _>(ABSENT.to_owned());
        let agent = || unreachable!("the agent was asked about a link that does not exist");
        assert_eq!(look_until(Duration::ZERO, gone, agent), gone());
    }

    const HASTE: Patience = Patience {
        hooks: Duration::from_millis(60),
        agent: Duration::from_millis(400),
        pause: Duration::from_millis(5),
    };

    fn open() -> Vec<(String, String)> {
        vec![("eth1".into(), "the firewall has not hooked it".into())]
    }

    #[test]
    fn a_slow_agent_does_not_make_a_filtered_link_open() {
        // Each answer takes longer than the whole wait for a hook, and the first
        // three say nothing.
        let mut asked = 0;
        let found = settle(&HASTE, Vec::new, || {
            asked += 1;
            std::thread::sleep(HASTE.hooks + Duration::from_millis(10));
            if asked > 3 {
                Ok(())
            } else {
                Err("no answer".into())
            }
        });
        assert_eq!((found, asked), (Ok(Vec::new()), 4));
    }

    #[test]
    fn a_missing_hook_counts_once_the_agent_is_ready() {
        // Put on while the agent is at work, which is when it does that.
        let looks = std::cell::Cell::new(0);
        let look = || {
            looks.set(looks.get() + 1);
            if looks.get() > 30 { Vec::new() } else { open() }
        };
        let agent = || match looks.get() {
            0..=30 => Err("Updating".into()),
            _ => Ok(()),
        };
        assert_eq!(settle(&HASTE, look, agent), Ok(Vec::new()));
        // Never put on, and the only answer comes after everything has run out:
        // the look before it does not count, the one after it does.
        let mut looks = 0;
        let mut first = true;
        let found = settle(
            &HASTE,
            || {
                looks += 1;
                open()
            },
            || {
                if std::mem::take(&mut first) {
                    std::thread::sleep(HASTE.agent);
                }
                Ok(())
            },
        );
        assert_eq!(found, Ok(open()));
        assert!(looks > 1, "{looks}");
    }

    #[test]
    fn an_agent_that_goes_on_working_gets_its_time_again() {
        // Ready once, then at work for longer than the hooks may take. The look
        // that began in the meantime does not count.
        let mut asked = 0;
        let looks = std::cell::Cell::new(0);
        let look = || {
            looks.set(looks.get() + 1);
            if looks.get() > 3 { Vec::new() } else { open() }
        };
        let agent = || {
            asked += 1;
            if asked == 2 {
                std::thread::sleep(HASTE.hooks);
                return Err("Updating".into());
            }
            Ok(())
        };
        assert_eq!(settle(&HASTE, look, agent), Ok(Vec::new()));
    }

    #[test]
    fn an_agent_that_is_never_ready_is_a_finding_of_its_own() {
        for look in [Vec::new as fn() -> _, open] {
            let found = settle(&HASTE, look, || Err("Updating".into()));
            assert_eq!(found, Err("Updating".to_owned()));
        }
    }

    #[test]
    fn everyone_may_read_a_note_whatever_the_umask() {
        let root = std::env::temp_dir().join(format!("hook-wait-{}", std::process::id()));
        let dir = root.join("waiting");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let note = Note {
            tries: 2,
            why: "not hooked".into(),
        };
        note.write_to(&dir, "ppp0").unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&dir.join("ppp0"))), (0o755, 0o644));
        let text = std::fs::read_to_string(dir.join("ppp0")).unwrap();
        assert_eq!(Note::parse(&text), note);
        // Neither the directory nor a note may lead somewhere else.
        std::os::unix::fs::symlink(&dir, root.join("moved")).unwrap();
        assert!(note.write_to(&root.join("moved"), "ppp0").is_err());
        std::os::unix::fs::symlink(root.join("target"), dir.join("ppp1")).unwrap();
        assert!(note.write_to(&dir, "ppp1").is_err());
        assert!(!root.join("target").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_program_ends_with_its_device_and_its_own_end_is_passed_on() {
        let changes = link_changes().unwrap();
        let sh = |script: &str| Command::new("sh").args(["-c", script]).spawn().unwrap();

        let mut done = sh("exit 3");
        let status = supervise(&mut done, &changes, || true).unwrap();
        assert_eq!(status.unwrap().code(), Some(3));

        let mut runs = sh("exec sleep 60");
        assert!(supervise(&mut runs, &changes, || false).unwrap().is_none());
        runs.kill().unwrap();
        runs.wait().unwrap();
    }

    #[test]
    fn the_agents_words_are_added_and_not_needed() {
        let open = || {
            vec![(
                "eth8".to_owned(),
                "the firewall has not hooked it".to_owned(),
            )]
        };
        let hooks = r#"{"eth8":{"xdp":"none","closed":true,"error":"device busy"},
            "bond1":{"xdp":"generic","warning":"no native XDP"}}"#;
        let found = explain(open(), hooks, &["eth8", "bond1", "eth0"]);
        assert_eq!(
            found.open[0].1,
            "the firewall has not hooked it: device busy"
        );
        assert_eq!(
            found.warnings,
            [("bond1".to_owned(), "no native XDP".to_owned())]
        );
        assert_eq!(found.generic, ["bond1"]);
        for older in ["", "error: unknown query\n", "[]", "{\"eth8\":7}"] {
            let found = explain(open(), older, &["eth8"]);
            assert_eq!(found.open, open(), "{older:?}");
            assert!(found.warnings.is_empty() && found.generic.is_empty());
        }
        let text = serde_json::to_string(&found).unwrap();
        assert_eq!(serde_json::from_str::<Findings>(&text).unwrap(), found);
    }

    #[test]
    fn a_link_that_does_not_exist_is_not_open() {
        assert_eq!(find(&["no-such-link"], &["no-such=bond9".into()]).open, []);
    }

    #[test]
    fn a_device_is_found_by_its_name() {
        assert!(device("lo").is_some());
        assert_eq!(device("no-such-link"), None);
    }

    #[test]
    fn an_old_filter_is_reported_unless_the_bond_took_the_port() {
        let bond = old_filter("eth8", "bond0", false, false).unwrap();
        assert!(bond.starts_with("it still has its packet filter and cannot join bond0. Remove"));
        assert_eq!(old_filter("eth8", "bond0", true, false), None);
        for joined in [false, true] {
            let bridge = old_filter("eth8", "br0", joined, true).unwrap();
            assert!(bridge.contains("filter, which judges its traffic before br0 does. Remove"));
            assert!(bridge.ends_with("save and reboot. Then add eth8 to br0"));
        }
    }

    #[test]
    fn the_pause_doubles_up_to_five_minutes() {
        let seconds: Vec<u64> = (1..=8).map(|tries| pause(tries).as_secs()).collect();
        assert_eq!(seconds, [5, 10, 20, 40, 80, 160, 300, 300]);
        assert_eq!(pause(u32::MAX), LONGEST_PAUSE);
    }

    #[test]
    fn a_note_survives_the_round_trip_and_garbage_counts_as_none() {
        let note = Note::parse("3\nthe firewall has not hooked it\n");
        assert_eq!(note.tries, 3);
        assert_eq!(note.why, "the firewall has not hooked it");
        for text in ["", "x\n", "\n\n"] {
            assert_eq!(Note::parse(text), Note::default(), "{text:?}");
        }
        let shown = lines([("ppp0", note), ("ppp1", Note::default())].into_iter());
        assert_eq!(
            shown,
            format!(
                "ppp0: held: waiting for datapath (the firewall has not hooked it). {WAY_OUT}\n"
            )
        );
    }
}
