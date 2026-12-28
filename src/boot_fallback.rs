//! Never boot dark because the data plane refuses the saved configuration.
//!
//! The DP-01 class: a configuration the agent will not load is cleanly rolled
//! back when it is committed live, but the same configuration SAVED makes the
//! agent crash-loop at boot. Its links stay held down (fail-closed), the
//! management NIC is zoned like any other, and the box is unreachable until
//! someone reaches its console. The triggers keep changing — an unknown
//! port-forward field, a protocol a port-forward cannot carry, more rules than
//! the agent's tries hold, a feed that grew past a cap — so this answers the
//! class rather than each trigger:
//!
//! 1. **Seed** (`sentinel-boot`, before the agent starts): ask the agent's own
//!    validator about the compiled saved config. If it refuses, boot the last
//!    configuration this box booted healthily with instead, and failing that a
//!    management-only policy derived from the saved one.
//! 2. **Verify** (`sentinel-boot-verify`, after the agent starts): a refusal
//!    the validator cannot see (a map that fills while loading) shows up as an
//!    agent that never becomes ready. Apply the same fallbacks live. When the
//!    agent is ready and nothing fell back, record the configuration as the
//!    new last-known-good.
//!
//! Either way the box says so: the journal and the console at boot, `show
//! system`, and the `configure` banner, until an operator saves a
//! configuration that works.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::agent_start;
use crate::config::{Action, Appliance};

/// Where a boot that fell back says so. Boot-local (tmpfs), like RUNNING.
pub const STATUS: &str = "/run/sentinel/config-fallback.json";

/// How long the verifier waits for the agent before judging it.
const READY_DEADLINE: Duration = Duration::from_secs(90);
/// How often one fallback is tried before the next one is.
const RESTORE_ATTEMPTS: u32 = 3;
/// The pause between those tries.
const RESTORE_RETRY_DELAY: Duration = Duration::from_secs(5);
/// No further try once this has passed since the first. A refusal that a retry
/// can cure comes within seconds; an agent that hangs in its start does not
/// recover, and the next fallback has to have its turn.
const RESTORE_RETRY_WINDOW: Duration = Duration::from_secs(45);
/// How long an agent may take to load with a fallback. The first wait is twice
/// as long, and a healthy agent has used 25 seconds on a slow box.
const FALLBACK_START: Duration = Duration::from_secs(45);
/// `TimeoutStartSec=` of `sentinel-boot-verify`, which nix/velstra-service.nix
/// reads from this line. multi-user.target, and with it the return to the other
/// image, waits that long at most.
///
/// The last fallback keeps the box reachable, so it has to have its turn also if
/// the agent hangs with everything before it: the first wait, the time for
/// retries of the last-known-good, one last try of it, which starts the agent
/// with it and then with what ran before, and the start with the last fallback:
/// 90 + (45 + 5) + (45 + (15 + 90) + 45) + 45 = 380 s. The rest is for everything
/// that is not a wait.
#[cfg_attr(not(test), expect(dead_code, reason = "read by the systemd unit"))]
const VERIFY_LIMIT_SECS: u64 = 420;
/// Restarts after which a never-ready agent is judged without waiting longer.
const RESTARTS_BEFORE_JUDGING: u32 = 3;

/// The last configuration this box booted with a ready data plane.
pub(crate) fn last_good_path(config: &Path) -> PathBuf {
    config.with_file_name("last-good.toml")
}

/// What the box fell back to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Applied {
    /// The last configuration this box booted healthily with.
    LastKnownGood,
    /// The saved configuration reduced to what management needs.
    ManagementOnly,
    /// Nothing the agent accepts could be built; the box runs what it has.
    Nothing,
}

/// The record behind every report of a fallback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Status {
    /// `seed` (before the agent started) or `verify` (after it failed to).
    pub stage: String,
    pub applied: Applied,
    /// Why the saved configuration was not used, scrubbed of secrets.
    pub reason: String,
    /// Management rules a management-only fallback had to leave out because
    /// what they match needs a live lookup (domain, feed or VPN-user groups).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<String>,
}

impl Status {
    /// The operator-facing sentence.
    pub(crate) fn describe(&self) -> String {
        let what = match self.applied {
            Applied::LastKnownGood => "running the last configuration this box booted with",
            Applied::ManagementOnly => {
                "running a MANAGEMENT-ONLY policy (no forwarding rules, NAT or block lists)"
            }
            Applied::Nothing => "and no fallback configuration was accepted either",
        };
        let dropped = if self.dropped.is_empty() {
            String::new()
        } else {
            format!(
                " Management rules left out because they need a live lookup: {}.",
                self.dropped.join(", ")
            )
        };
        format!(
            "CONFIGURATION FALLBACK: the data plane refused the saved configuration at boot \
             ({}); {what}.{dropped} Fix the configuration, `commit` it, then `save` to clear this.",
            self.reason
        )
    }
}

/// The current boot's fallback, if it had one.
pub(crate) fn read_status() -> Option<Status> {
    read_status_at(Path::new(STATUS))
}

fn read_status_at(path: &Path) -> Option<Status> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// A working configuration was saved: the next boot will not fall back.
pub fn clear_status() {
    let path = Path::new(STATUS);
    if path.exists()
        && std::fs::remove_file(path).is_err()
        && let Some(text) = path.to_str()
    {
        let _ = crate::system::sudo("rm", &["-f", "--", text]);
    }
}

/// Where a boot that ran saved rules as the previous version enforced them —
/// because this version refuses them as written — says so. Boot-local (tmpfs),
/// like [`STATUS`]: the next boot finds out afresh from the saved file.
pub const LEGACY: &str = "/run/sentinel/boot-legacy.json";

/// Record what the boot ran differently from how it is written, and journal
/// each of it. Nothing is written when there are none.
pub(crate) fn publish_legacy(notes: &[crate::config::BootLegacy]) -> Result<()> {
    if notes.is_empty() {
        return Ok(());
    }
    crate::system::install_file(Path::new(LEGACY), &serde_json::to_string(notes)?)
        .context("recording what booted differently from how it is saved")?;
    for note in notes {
        crate::journal::note(
            crate::journal::Severity::Error,
            "sentinel-boot",
            &note.message,
        );
    }
    eprintln!("{}", describe_legacy(notes).unwrap_or_default());
    Ok(())
}

/// How often, and how far apart, the alert about a boot is tried: the network
/// it goes out over may still be on its way up.
const ALERT_ATTEMPTS: u32 = 10;
const ALERT_PAUSE: Duration = Duration::from_secs(30);

/// `sentinel boot-notice`: one alert about what [`publish_legacy`] recorded.
/// Nobody may be looking at the console of a box that updated itself.
pub(crate) fn alert_legacy(config: &Path) -> Result<()> {
    let Some(alert) = legacy_alert(&read_legacy()) else {
        return Ok(());
    };
    let targets = Appliance::load_own(config)?.services.alerts;
    if targets.is_empty() {
        return Ok(());
    }
    for attempt in 1..=ALERT_ATTEMPTS {
        if crate::alert::deliver(&targets, &alert) > 0 {
            return Ok(());
        }
        if attempt < ALERT_ATTEMPTS {
            std::thread::sleep(ALERT_PAUSE);
        }
    }
    Err(anyhow!("no target accepted the alert about this boot"))
}

fn legacy_alert(notes: &[crate::config::BootLegacy]) -> Option<crate::alert::Alert> {
    let detail: Vec<&str> = notes.iter().map(|n| n.message.as_str()).collect();
    (!detail.is_empty()).then(|| crate::alert::Alert {
        subject: "saved configuration not applied as written".into(),
        detail: detail.join("\n"),
    })
}

/// The rules this boot ran differently from how they are written.
pub(crate) fn read_legacy() -> Vec<crate::config::BootLegacy> {
    read_legacy_at(Path::new(LEGACY))
}

pub(crate) fn read_legacy_at(path: &Path) -> Vec<crate::config::BootLegacy> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// The operator-facing summary for `show system` and the `configure` banner.
pub(crate) fn describe_legacy(notes: &[crate::config::BootLegacy]) -> Option<String> {
    let named = |key: &str| -> Vec<String> {
        notes
            .iter()
            .filter_map(|n| n.written.get(key).and_then(|v| v.as_str()))
            .map(|n| format!("{n:?}"))
            .collect()
    };
    let (rules, settings) = (named("name"), named("setting"));
    let rules = (!rules.is_empty()).then(|| {
        format!(
            "SAVED RULES THIS VERSION REFUSES: {} booted as the previous version enforced them, \
         which reaches further than they read (`journalctl -b -u sentinel-boot` says how). \
         A `configure` session shows them as written and `commit` refuses them until they are \
         fixed; `save` refuses to keep them as booted. Fix them, `commit`, then `save`.",
            rules.join(", ")
        )
    });
    let settings = (!settings.is_empty()).then(|| {
        format!(
            "SAVED BFD KEYS THIS VERSION REFUSES: {} booted without the key that cannot be used, \
             as the previous version ran it (`journalctl -b -u sentinel-boot` says why). \
             `commit` refuses the configuration until this is fixed. Fix it, `commit`, then \
             `save`.",
            settings.join(", ")
        )
    });
    let unknown = named("unknown");
    let unknown = (!unknown.is_empty()).then(|| {
        format!(
            "SAVED SETTINGS THIS VERSION DOES NOT KNOW: {} booted without them. An update is not \
             kept while they are in the saved file. Remove them there, or `commit` and `save` to \
             write it without them.",
            unknown.join(", ")
        )
    });
    let changed = (!named("changed").is_empty()).then(|| {
        "SAVED VALUES THIS VERSION REFUSES booted with a replacement or switched off \
         (`journalctl -b -u sentinel-boot` names them and says how). Set them anew, or `commit` \
         to accept the replacement, then `save`."
            .to_string()
    });
    let parts = [rules, settings, unknown, changed];
    let all: Vec<String> = parts.into_iter().flatten().collect();
    (!all.is_empty()).then(|| all.join("\n"))
}

/// Put each rule a boot neutralised back the way it is written, wherever
/// `appliance` still holds it exactly as booted — so a `configure` session
/// shows the operator what the saved file says, and the next commit refuses
/// it until it is fixed rather than quietly saving the booted form.
pub(crate) fn restore_written(appliance: &mut Appliance, notes: &[crate::config::BootLegacy]) {
    for note in notes {
        let Some(booted) = &note.booted else {
            continue;
        };
        let Ok(written) = serde_json::from_value::<crate::config::Rule>(note.written.clone())
        else {
            continue;
        };
        if let Some(rule) = appliance
            .rules
            .iter_mut()
            .find(|r| serde_json::to_value(&**r).ok().as_ref() == Some(booted))
        {
            *rule = written;
        }
    }
}

/// The rules of `appliance` that are still exactly as a boot neutralised them.
pub(crate) fn still_as_booted(
    appliance: &Appliance,
    notes: &[crate::config::BootLegacy],
) -> Vec<String> {
    notes
        .iter()
        .filter_map(|n| n.booted.as_ref())
        .filter(|booted| {
            appliance
                .rules
                .iter()
                .any(|r| serde_json::to_value(r).ok().as_ref() == Some(*booted))
        })
        .filter_map(|booted| {
            booted
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .collect()
}

/// Every rule a boot ran as the previous version enforced it has been fixed
/// (a session commit validated with them shown as written) or saved.
pub fn clear_legacy() {
    let path = Path::new(LEGACY);
    if path.exists()
        && std::fs::remove_file(path).is_err()
        && let Some(text) = path.to_str()
    {
        let _ = crate::system::sudo("rm", &["-f", "--", text]);
    }
}

/// One line of an error, with parser excerpts dropped and secrets scrubbed.
fn reason(error: &anyhow::Error, configurations: &[&Appliance]) -> String {
    let text = format!("{error:#}");
    crate::agent_contract::summary(&text, configurations)
}

/// Pick the configuration the seed stage renders. `accepts` is the agent's
/// verdict on a configuration as it would be rendered at boot.
pub(crate) fn select_seed(
    saved: Result<Appliance>,
    last_good: Option<Appliance>,
    accepts: impl Fn(&Appliance) -> Result<()>,
) -> Result<(Appliance, Option<Status>)> {
    let refusal = match &saved {
        Ok(appliance) => match accepts(appliance) {
            Ok(()) => return Ok((appliance.clone(), None)),
            Err(error) => error,
        },
        Err(error) => anyhow!("{error:#}"),
    };
    let secrets: Vec<&Appliance> = saved.iter().chain(last_good.iter()).collect();
    let why = reason(&refusal, &secrets);
    let base = saved.as_ref().ok().or(last_good.as_ref()).cloned();
    let status = |applied| status_for("seed", applied, why.clone(), base.as_ref());
    let refused = saved.as_ref().ok().and_then(|a| a.to_toml().ok());
    for (candidate, applied) in fallbacks(saved.as_ref().ok(), last_good.as_ref(), refused) {
        if accepts(&candidate).is_ok() {
            return Ok((candidate, Some(status(applied))));
        }
    }
    match saved {
        // Boot what there is: the agent will refuse it, but the rest of the box
        // (sshd, the console) still comes up and says why.
        Ok(appliance) => Ok((appliance, Some(status(Applied::Nothing)))),
        Err(error) => Err(error),
    }
}

fn status_for(stage: &str, applied: Applied, reason: String, base: Option<&Appliance>) -> Status {
    let dropped = match (applied, base) {
        (Applied::ManagementOnly, Some(base)) => {
            let ports = crate::lockout::management_ports(base);
            base.rules
                .iter()
                .filter(|rule| {
                    is_management_accept(base, rule, &ports) && !uses_static_groups_only(base, rule)
                })
                .map(|rule| rule.name.clone())
                .collect()
        }
        _ => Vec::new(),
    };
    Status {
        stage: stage.into(),
        applied,
        reason,
        dropped,
    }
}

/// The fallbacks, best first: the last-known-good configuration unless it is
/// the very one being refused, then the management-only reduction of the
/// newest intent available.
fn fallbacks(
    current: Option<&Appliance>,
    last_good: Option<&Appliance>,
    refused: Option<String>,
) -> Vec<(Appliance, Applied)> {
    let mut out = Vec::new();
    if let Some(good) = last_good
        && good.to_toml().ok() != refused
    {
        out.push((good.clone(), Applied::LastKnownGood));
    }
    if let Some(base) = current.or(last_good) {
        match management_only(base) {
            Ok(reduced) => out.push((reduced, Applied::ManagementOnly)),
            Err(error) => eprintln!("warning: no management-only fallback: {error:#}"),
        }
    }
    out
}

/// The configuration reduced to what reaching the box needs.
///
/// Kept: the system section (accounts, SSH, the console), interfaces, zones
/// and their posture, routing and VPNs — everything that decides whether an
/// administrator can get in. Kept from the policy: every enabled `accept`
/// rule that can carry a packet to this box on a management port (or on every
/// port), without its rate limit. A rule written with static groups (address,
/// port, MAC, interface) keeps them: the configuration that defines them is
/// part of the reduction, and the compiler expands them into the concrete
/// addresses and ports it always does. Dropped: every rule naming a group that
/// needs a live lookup (domain, feed, VPN user), reported in the status; every
/// other rule; NAT, load balancers, block lists, GeoIP and SYN protection — the
/// parts whose size or shape the agent has refused before.
pub(crate) fn management_only(appliance: &Appliance) -> Result<Appliance> {
    let mut reduced = appliance.clone();
    let ports = crate::lockout::management_ports(appliance);
    reduced.rules.retain(|rule| {
        is_management_accept(appliance, rule, &ports) && uses_static_groups_only(appliance, rule)
    });
    for rule in &mut reduced.rules {
        rule.limit = None;
        rule.burst = None;
    }
    reduced.nat = Default::default();
    reduced.load_balancers.clear();
    reduced.firewall.blocklist.clear();
    reduced.firewall.geoip_block.clear();
    reduced.firewall.syn_protect.clear();
    for zone in reduced.zones.values_mut() {
        zone.blocklist.clear();
        zone.geoip_block.clear();
    }
    // Through the full validator: a reduction that is not a valid
    // configuration is no fallback.
    Appliance::from_toml(&reduced.to_toml()?).context("validating the management-only policy")
}

/// An enabled accept that can carry a management packet to this box.
pub(crate) fn is_management_accept(
    appliance: &Appliance,
    rule: &crate::config::Rule,
    ports: &std::collections::BTreeSet<u16>,
) -> bool {
    let reaches_box = match &rule.to {
        None => true,
        Some(zone) => appliance.zones.get(zone).is_some_and(|zone| zone.local),
    };
    let groups = &appliance.firewall.group;
    let specs: Vec<crate::config::PortSpec> = match &rule.port_group {
        Some(name) => groups.port.get(name).cloned().unwrap_or_default(),
        None => rule.port.clone(),
    };
    let on_management = (specs.is_empty() && rule.port_group.is_none())
        || specs.iter().any(|spec| {
            ports
                .iter()
                .any(|&port| crate::lockout::covers(*spec, port))
        });
    !rule.disabled && rule.action == Action::Accept && reaches_box && on_management
}

/// Every group the rule names is one the configuration itself defines, so the
/// reduction can compile it without a lookup. Domain, feed and VPN-user groups
/// are folded into the address groups only at apply time, from DNS, the
/// network or live sessions, so a saved address-group name is static only when
/// it is not also one of those.
fn uses_static_groups_only(appliance: &Appliance, rule: &crate::config::Rule) -> bool {
    let groups = &appliance.firewall.group;
    let address = |name: &Option<String>| {
        name.as_ref().is_none_or(|name| {
            groups.address.contains_key(name)
                && !groups.domain.contains_key(name)
                && !groups.feed.contains_key(name)
                && !groups.user.contains_key(name)
        })
    };
    address(&rule.source_group)
        && address(&rule.destination_group)
        && rule
            .port_group
            .as_ref()
            .is_none_or(|name| groups.port.contains_key(name))
        && rule
            .source_mac_group
            .as_ref()
            .is_none_or(|name| groups.mac.contains_key(name))
        && rule
            .interface_group
            .as_ref()
            .is_none_or(|name| groups.interface.contains_key(name))
}

/// The last-known-good configuration, if there is a usable one. Read leniently
/// for the same reason the saved file is at boot: it may have been written by
/// a newer image before an A/B rollback.
pub(crate) fn read_last_good(config: &Path) -> Option<Appliance> {
    let path = last_good_path(config);
    if !path.exists() {
        return None;
    }
    match Appliance::load_lenient(&path) {
        Ok(appliance) => Some(appliance),
        Err(error) => {
            eprintln!(
                "warning: ignoring {}: {}",
                path.display(),
                reason(&error, &[])
            );
            None
        }
    }
}

/// Make the fallback the running configuration and say so everywhere an
/// operator looks. RUNNING is what every later reader starts from — the next
/// `configure`, the refresh timers, boot-late, the held-link guard — so none of
/// them recompiles the refused configuration over the fallback.
pub(crate) fn publish(appliance: Option<&Appliance>, status: &Status) -> Result<()> {
    if let Some(appliance) = appliance {
        crate::system::install_config_file(
            Path::new(crate::session::Session::RUNNING),
            &appliance.to_toml()?,
        )
        .context("recording the fallback as the running configuration")?;
    }
    crate::system::install_file(Path::new(STATUS), &serde_json::to_string(status)?)
        .context("recording the configuration fallback")?;
    let message = status.describe();
    eprintln!("{message}");
    crate::journal::note(crate::journal::Severity::Error, "sentinel-boot", &message);
    Ok(())
}

/// `sentinel boot-verify`: the second half, after the agent has had its chance.
pub(crate) fn verify(config: &Path, act: &crate::repl::Apply) -> Result<()> {
    if let Some(status) = read_status() {
        // The seed stage already fell back; repeat it on the console, which is
        // where somebody standing at a dark box looks first.
        eprintln!("{}", status.describe());
    }
    // A secret an earlier release replaced with the redaction marker: the box
    // runs, but no change is admitted until it is set — said on the console.
    if let Some(warning) = crate::config::Appliance::load_own(config)
        .ok()
        .and_then(|a| crate::redact::stored_marker_warning(&a))
    {
        eprintln!("warning: {warning}");
    }
    if !dataplane_selected(Path::new(crate::repl::DEFAULT_VELSTRA_OUT)) {
        // No interface is zoned: nothing is held down, so nothing can be dark,
        // and an unprovisioned agent's state is not a readiness signal. Such a
        // configuration is never recorded as last-known-good either: falling
        // back to it would trade a refused firewall for no firewall at all.
        return Ok(());
    }
    let ready = wait_for_dataplane(READY_DEADLINE);
    match (ready, read_status()) {
        (Ok(()), None) => record_last_good(config),
        (Ok(()), Some(_)) => Ok(()),
        (Err(error), Some(status)) if status.stage == "verify" => {
            Err(error.context("the data plane is not ready on the fallback configuration either"))
        }
        (Err(error), _) => fall_back_live(config, act, &error),
    }
}

/// Whether the compiled data-plane config binds any interface. An unreadable
/// or malformed one counts as selected, so it is judged rather than skipped.
fn dataplane_selected(compiled: &Path) -> bool {
    match std::fs::read(compiled) {
        Ok(bytes) => crate::system::compiled_dataplane_enabled(&bytes).unwrap_or(true),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Wait until the agent answers Ready, or it has restarted enough times, or the
/// deadline passes.
fn wait_for_dataplane(deadline: Duration) -> Result<()> {
    let until = Instant::now() + deadline;
    loop {
        let error = match crate::repl::dataplane_ready() {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        if Instant::now() >= until || restarts() >= RESTARTS_BEFORE_JUDGING {
            return Err(error.context("the data plane did not become ready"));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn restarts() -> u32 {
    std::process::Command::new(crate::system::bin("systemctl"))
        .args(["show", "--property=NRestarts", "--value", "velstra.service"])
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

/// The agent is ready on what the box booted: remember it.
fn record_last_good(config: &Path) -> Result<()> {
    let active = Appliance::load_active(config)
        .or_else(|_| Appliance::load_own(config))
        .context("reading the configuration the data plane accepted")?;
    crate::system::install_config_file(&last_good_path(config), &active.to_toml()?)
        .context("recording the last-known-good configuration")
}

/// The agent never became ready on the configuration it was given: apply the
/// fallbacks live, through the same restore path commit-confirm uses.
fn fall_back_live(config: &Path, act: &crate::repl::Apply, cause: &anyhow::Error) -> Result<()> {
    crate::safe_apply::ensure_writable(config)
        .context("a management transaction is pending; not falling back")?;
    let active = Appliance::load_active(config)
        .or_else(|_| Appliance::load_own(config))
        .ok();
    let last_good = read_last_good(config);
    let secrets: Vec<&Appliance> = active.iter().chain(last_good.iter()).collect();
    let why = reason(cause, &secrets);
    let refused = active.as_ref().and_then(|a| a.to_toml().ok());
    agent_start::shorten_limit(FALLBACK_START);
    for (candidate, applied) in fallbacks(active.as_ref(), last_good.as_ref(), refused) {
        if let Err(error) = crate::compile::check_capacity(&candidate) {
            eprintln!("fallback {applied:?} does not fit the data plane: {error:#}");
            continue;
        }
        if let Err(error) = crate::agent_contract::check(&candidate) {
            eprintln!("fallback {applied:?} refused by the data plane: {error:#}");
            continue;
        }
        agent_start::end_if_hung();
        if restore_with_retries(&candidate, act, applied) {
            let base = active.as_ref().or(last_good.as_ref());
            let status = status_for("verify", applied, why, base);
            return publish(Some(&candidate), &status);
        }
    }
    // The agent may be stopped now. One that is only very slow still gets there.
    if let Err(error) = crate::system::service_start_nowait(crate::repl::DEFAULT_UNIT) {
        eprintln!("warning: starting the firewall agent again: {error:#}");
    }
    let status = status_for("verify", Applied::Nothing, why, None);
    publish(None, &status)?;
    Err(anyhow!("{}", status.describe()))
}

/// Apply one fallback, retrying a few times. At this point of the boot the
/// held links are coming up and addresses are being assigned, and the agent
/// refuses a reload whose host inventory changed underneath it; the VM check
/// saw exactly that transient refuse a perfectly good last-known-good once.
fn restore_with_retries(candidate: &Appliance, act: &crate::repl::Apply, applied: Applied) -> bool {
    retry(RESTORE_RETRY_WINDOW, RESTORE_RETRY_DELAY, |attempt| {
        crate::repl::restore_live(candidate, act)
            .inspect_err(|error| {
                eprintln!(
                    "fallback {applied:?} attempt {attempt} of {RESTORE_ATTEMPTS} could not be applied: {error:#}"
                );
            })
            .is_ok()
    })
}

/// Whether one of up to [`RESTORE_ATTEMPTS`] tries succeeds. None begins once
/// `window` has passed, apart from a last `pause`.
fn retry(window: Duration, pause: Duration, mut attempt: impl FnMut(u32) -> bool) -> bool {
    let start = Instant::now();
    for number in 1..=RESTORE_ATTEMPTS {
        if attempt(number) {
            return true;
        }
        if number == RESTORE_ATTEMPTS || start.elapsed() >= window {
            return false;
        }
        std::thread::sleep(pause);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ended by systemd before that, the management-only fallback, which keeps
    /// the box reachable, would not have its turn.
    #[test]
    fn the_verifier_outlives_an_agent_that_hangs_until_the_last_fallback() {
        let last_try = FALLBACK_START + agent_start::HUNG + FALLBACK_START;
        let last_good = RESTORE_RETRY_WINDOW + RESTORE_RETRY_DELAY + last_try;
        let waits = READY_DEADLINE + last_good + FALLBACK_START;
        assert_eq!(waits.as_secs(), 380);
        assert!(Duration::from_secs(VERIFY_LIMIT_SECS) >= waits + Duration::from_secs(40));
        // And the first wait is long enough for a healthy agent.
        assert!(READY_DEADLINE >= agent_start::LIMIT);
    }

    #[test]
    fn a_fallback_is_tried_again_only_while_a_retry_can_help() {
        let tries = |window: Duration, succeeds_at: u32| {
            let mut tried = 0;
            let done = retry(window, Duration::from_millis(1), |number| {
                tried = number;
                number == succeeds_at
            });
            (done, tried)
        };
        let long = Duration::from_secs(60);
        assert_eq!(tries(long, 1), (true, 1));
        assert_eq!(tries(long, 3), (true, 3));
        assert_eq!(tries(long, 9), (false, RESTORE_ATTEMPTS));
        // The first try has used the time up: the next fallback has its turn.
        assert_eq!(tries(Duration::ZERO, 2), (false, 1));
    }

    const SAVED: &str = r#"
[system]
hostname = "fw"
[services.ssh]
enable = true
[zone.lan]
[zone.wan]
[zone.firewall]
local = true
[[interface]]
name = "lan0"
zone = "lan"
address = "192.0.2.1/24"
[[interface]]
name = "wan0"
zone = "wan"
address = "198.51.100.1/24"
[[rule]]
name = "ssh-from-lan"
from = "lan"
to = "firewall"
proto = "tcp"
port = 22
action = "accept"
limit = 10
[[rule]]
name = "web-out"
from = "lan"
to = "wan"
proto = "tcp"
port = 443
action = "accept"
[[rule]]
name = "drop-telnet"
from = "wan"
proto = "tcp"
port = 23
action = "drop"
[[nat.destination]]
name = "pf"
zone = "wan"
proto = "tcp"
port = 8080
to = "192.0.2.10:80"
"#;

    fn saved() -> Appliance {
        Appliance::from_toml(SAVED).unwrap()
    }

    fn good() -> Appliance {
        Appliance::from_toml("[system]\nhostname = \"last-good\"\n").unwrap()
    }

    #[test]
    fn an_accepted_saved_configuration_boots_as_it_is() {
        let (chosen, status) = select_seed(Ok(saved()), Some(good()), |_| Ok(())).unwrap();
        assert_eq!(chosen.system.hostname, "fw");
        assert!(status.is_none());
    }

    #[test]
    fn a_refused_saved_configuration_boots_the_last_known_good_and_says_why() {
        let (chosen, status) = select_seed(Ok(saved()), Some(good()), |candidate| {
            if candidate.nat.destination.is_empty() {
                Ok(())
            } else {
                anyhow::bail!(
                    "the data plane refuses this configuration: unknown field `local_destination`"
                )
            }
        })
        .unwrap();
        assert_eq!(chosen.system.hostname, "last-good");
        let status = status.unwrap();
        assert_eq!(status.applied, Applied::LastKnownGood);
        assert!(status.reason.contains("local_destination"), "{status:?}");
        assert!(status.describe().contains("CONFIGURATION FALLBACK"));
    }

    #[test]
    fn without_a_distinct_last_good_the_management_only_policy_keeps_the_way_in() {
        // The refused configuration is also the last-known-good (a feed grew,
        // a map filled): falling back to it would change nothing.
        let refused = saved();
        let (chosen, status) = select_seed(Ok(refused.clone()), Some(refused), |candidate| {
            if candidate.nat.destination.is_empty() && candidate.rules.len() < 3 {
                Ok(())
            } else {
                anyhow::bail!("refused")
            }
        })
        .unwrap();
        assert_eq!(status.unwrap().applied, Applied::ManagementOnly);
        let names: Vec<_> = chosen.rules.iter().map(|rule| rule.name.as_str()).collect();
        assert_eq!(
            names,
            ["ssh-from-lan"],
            "only the management accept survives"
        );
        assert_eq!(chosen.rules[0].limit, None);
        assert!(chosen.nat.destination.is_empty());
        assert_eq!(chosen.interfaces.len(), 2);
        assert!(chosen.services.ssh.enable);
    }

    #[test]
    fn a_management_accept_written_with_static_groups_survives_with_its_addresses() {
        let with_groups = format!(
            "{SAVED}{}",
            r#"
[firewall.group.address]
admins = ["192.0.2.50", "192.0.2.51/32"]
[firewall.group.port]
mgmt = [22]
[firewall.group.domain]
office = ["office.example"]
[[rule]]
name = "ssh-from-admins"
from = "lan"
proto = "tcp"
port_group = "mgmt"
source_group = "admins"
action = "accept"
[[rule]]
name = "ssh-from-office"
from = "lan"
proto = "tcp"
port = 22
source_group = "office"
action = "accept"
"#
        );
        let base = Appliance::from_toml(&with_groups).unwrap();
        let reduced = management_only(&base).unwrap();
        let kept: Vec<_> = reduced
            .rules
            .iter()
            .map(|rule| rule.name.as_str())
            .collect();
        assert_eq!(kept, ["ssh-from-lan", "ssh-from-admins"], "{kept:?}");
        let admins = reduced
            .rules
            .iter()
            .find(|rule| rule.name == "ssh-from-admins")
            .unwrap();
        assert_eq!(
            admins.resolved_sources(&reduced.firewall.group),
            [
                Some("192.0.2.50".to_string()),
                Some("192.0.2.51/32".to_string())
            ]
        );
        let compiled = crate::compile::compile(&reduced).to_toml().unwrap();
        assert!(
            compiled.contains("192.0.2.50"),
            "the group did not reach the data plane"
        );
        let status = status_for(
            "seed",
            Applied::ManagementOnly,
            "refused".into(),
            Some(&base),
        );
        assert_eq!(status.dropped, ["ssh-from-office"]);
        assert!(
            status.describe().contains("live lookup: ssh-from-office"),
            "{}",
            status.describe()
        );
    }

    #[test]
    fn an_unloadable_saved_configuration_still_boots_the_last_known_good() {
        let (chosen, status) = select_seed(
            Err(anyhow!(
                "TOML parse error at line 2\n2 | secret = \"x\"\n  | ^"
            )),
            Some(good()),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(chosen.system.hostname, "last-good");
        let status = status.unwrap();
        assert!(!status.reason.contains("secret ="), "{status:?}");
    }

    #[test]
    fn with_nothing_acceptable_the_box_boots_what_it_has_and_reports_it() {
        let (chosen, status) =
            select_seed(Ok(saved()), None, |_| anyhow::bail!("refused")).unwrap();
        assert_eq!(chosen.system.hostname, "fw");
        assert_eq!(status.unwrap().applied, Applied::Nothing);
        assert!(select_seed(Err(anyhow!("unreadable")), None, |_| Ok(())).is_err());
    }

    #[test]
    fn an_unprovisioned_data_plane_is_not_judged() {
        // checks.commit: a box with no zoned interface was judged "not ready",
        // fell back after 90s and stopped the agent the test expected running.
        let dir = std::env::temp_dir().join(format!("sentinel-selected-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let compiled = dir.join("velstra.toml");
        assert!(
            !dataplane_selected(&compiled),
            "a missing file selects nothing"
        );
        std::fs::write(&compiled, "interface = []\n").unwrap();
        assert!(!dataplane_selected(&compiled));
        std::fs::write(&compiled, "[[interface]]\nname = \"eth1\"\npolicy = 1\n").unwrap();
        assert!(dataplane_selected(&compiled));
        std::fs::write(&compiled, "not toml [").unwrap();
        assert!(
            dataplane_selected(&compiled),
            "malformed must be judged, not skipped"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_status_round_trips_through_its_file() {
        let dir = std::env::temp_dir().join(format!("sentinel-fallback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("status.json");
        let status = Status {
            stage: "seed".into(),
            applied: Applied::ManagementOnly,
            reason: "refused".into(),
            dropped: vec!["ssh-from-vpn-users".into()],
        };
        std::fs::write(&path, serde_json::to_string(&status).unwrap()).unwrap();
        assert_eq!(read_status_at(&path), Some(status));
        assert_eq!(read_status_at(&dir.join("missing.json")), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
