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
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::attached_hooks::{AttachedHooks, attached_hooks};
use crate::config::{Appliance, Interface};
use crate::held_links::{HELD_ALERT_AFTER, HELD_STATE, link_index};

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
    let config = std::fs::read_to_string(crate::repl::DEFAULT_VELSTRA_OUT)
        .map_err(|error| format!("the firewall has no configuration: {error}"))?;
    let needs = needs(&config, link)
        .map_err(|error| format!("{error:#}"))?
        .ok_or("the firewall's configuration does not name it")?;
    // The hooks first: the agent answers only once it is through with a change.
    let index = link_index(link).ok_or(ABSENT)?;
    let hooks = attached_hooks(index);
    judge(needs, hooks, &crate::velstra::query("status"))
}

/// Whether `hooks` are what the link needs and the agent is ready. An agent that
/// is not is the better reason, so it is looked at first.
fn judge(needs: Needs, hooks: AttachedHooks, status: &Result<String>) -> Result<(), String> {
    firewall_ready(status)?;
    if !hooks.ingress {
        return Err("the firewall has not hooked it".into());
    }
    if needs == Needs::IngressAndEgress && !hooks.egress {
        return Err("the firewall has not hooked its way out".into());
    }
    Ok(())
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
    let start = Instant::now();
    let why = loop {
        let Err(why) = filtered(link) else {
            Note::clear(link);
            return Ok(());
        };
        if start.elapsed() >= HOOK_WAIT {
            break why;
        }
        std::thread::sleep(Duration::from_millis(100));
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

/// How long a commit waits for the hooks of a link that is up. The agent was
/// asked to put them on before this starts, so it is a margin: a commit that is
/// rolled back for nothing costs more than a commit that waits.
const COMMIT_WAIT: Duration = Duration::from_secs(10);

/// What a look at the hooks after a commit found.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Findings {
    /// Links that are up and not filtered, with the reason.
    pub(crate) open: Vec<(String, String)>,
    /// What the agent warns about, for a link that is filtered.
    pub(crate) warnings: Vec<(String, String)>,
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
    let start = Instant::now();
    let open = loop {
        let open: Vec<(String, String)> = links
            .iter()
            .filter(|link| device(link).is_some() && !crate::held_links::link_down(link))
            .filter_map(|link| Some(((*link).to_owned(), filtered(link).err()?)))
            // It can have gone away in between.
            .filter(|(link, _)| device(link).is_some())
            .chain(members.iter().filter_map(|member| kept_out(member)))
            .collect();
        if open.is_empty() || start.elapsed() >= COMMIT_WAIT {
            break open;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let agent = crate::velstra::query("hooks").unwrap_or_default();
    explain(open, &agent, links)
}

/// Add what the agent says about the links. An agent that does not know the
/// question answers with something else than JSON, and adds nothing.
fn explain(open: Vec<(String, String)>, agent: &str, links: &[&str]) -> Findings {
    let agent: serde_json::Value = serde_json::from_str(agent).unwrap_or_default();
    let says = |link: &str, what: &str| agent[link][what].as_str().map(str::to_owned);
    Findings {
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
    let hooked = device(port).is_some_and(|index| attached_hooks(index).ingress);
    if !hooked || device(upper).is_none() {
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
    let gone = || device(link).is_some_and(|index| !attached_hooks(index).ingress);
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
        let path = dir.join(link);
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, mode(0o755))?;
        std::fs::write(&path, format!("{}\n{}\n", self.tries, self.why))?;
        std::fs::set_permissions(&path, mode(0o644))
    }

    fn clear(link: &str) {
        match std::fs::remove_file(Self::path(link)) {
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
    fn a_link_is_filtered_with_every_hook_it_needs_and_a_ready_agent() {
        let ready = Ok("Ready\n".to_owned());
        let with = |ingress, egress| AttachedHooks { ingress, egress };
        let both = Needs::IngressAndEgress;
        assert!(judge(both, with(true, true), &ready).is_ok());
        assert!(judge(Needs::Ingress, with(true, false), &ready).is_ok());
        for (needs, hooks) in [
            (Needs::Ingress, with(false, false)),
            (both, with(false, true)),
            (both, with(true, false)),
        ] {
            let why = judge(needs, hooks, &ready).unwrap_err();
            assert!(why.contains("has not hooked"), "{why}");
        }
        for status in [
            Ok("Updating\n".to_owned()),
            Err(anyhow::anyhow!("no socket")),
        ] {
            assert!(judge(both, with(true, true), &status).is_err());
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
        for older in ["", "error: unknown query\n", "[]", "{\"eth8\":7}"] {
            let found = explain(open(), older, &["eth8"]);
            assert_eq!(found.open, open(), "{older:?}");
            assert!(found.warnings.is_empty());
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
