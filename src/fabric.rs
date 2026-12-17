//! Registration with a Velstra fabric controller as a fabric host (`AddHost`).
//!
//! `[fabric]` makes this appliance known to a fabric controller as a VTEP, so
//! controller-managed hosts can reach the MACs EVPN learns behind it: the
//! controller only programs a learned MAC whose VTEP is a host it knows,
//! because it borrows that host's underlay MAC as the next hop.
//!
//! What it does not do, on purpose: take configuration from the controller
//! (`WatchConfig`). This appliance reconciles to one declarative document;
//! intent pushed from a controller arrives through the fleet hook and its
//! commit-confirm engine, not through a second writer here. Nor does deleting
//! `[fabric]` remove the host from the controller (`RemoveHost` fails while
//! ports are bound, and the host belongs to the controller's operator).
//!
//! The commit path never touches the network. [`reconcile`] writes the intent
//! to `/run/sentinel/fabric.json` and starts or restarts
//! `sentinel-fabric.service`; that service ([`run`]) registers, retries with
//! backoff while the controller is unreachable, re-registers at an interval
//! (a controller without persistence forgets its hosts on restart) and at once
//! when what it would register changes (the underlay MAC of a re-enslaved
//! bond, say). `AddHost` replaces a host by id, so asking again is harmless.
use crate::{
    config::{Appliance, Fabric},
    net::ApplyMode,
    system,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
use velstra_proto::{Encap, HostSpec, velstra_orchestrator_client::VelstraOrchestratorClient};

/// The desired registration, written by every apply. World-readable: it holds
/// only addresses, names and file paths, and `show fabric` reads it without
/// privilege.
pub const INTENT: &str = "/run/sentinel/fabric.json";
/// What the registration service last did, written by it after each attempt.
pub const STATUS: &str = "/run/sentinel/fabric-status.json";
const UNIT: &str = "sentinel-fabric.service";
const SYSFS_NET: &str = "/sys/class/net";

/// One controller, or a Raft cluster's members.
const MAX_CONTROLLERS: usize = 8;
const DEFAULT_REASSERT_SECS: u32 = 600;
const MIN_REASSERT_SECS: u32 = 10;
const MAX_REASSERT_SECS: u32 = 86_400;
/// Backoff for a controller that cannot be reached: 5 s doubling to 300 s.
const RETRY_FIRST_SECS: u64 = 5;
const RETRY_MAX_SECS: u64 = 300;
/// A controller that refused the registration (wrong identity, a spec it
/// rejects) is asked again at this pace until either side is fixed.
const REFUSED_RETRY_SECS: u64 = 300;
/// How often the service looks at what it would register, so a changed MAC is
/// registered within seconds rather than at the next re-assertion.
const POLL: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The whole of one endpoint's attempt: connect, handshake and the call.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// A certificate or key file larger than this is not one.
const CREDENTIAL_LIMIT: u64 = 64 * 1024;
/// The longest controller message kept in the status.
const ERROR_LIMIT: usize = 200;

/// A VTEP that is a VRRP virtual address is held by whichever member is
/// active, but each member registers its own host id. A fabric controller
/// accepts both registrations, then holds two hosts on one VTEP and borrows the
/// underlay MAC of either one, regardless of which is active: overlay traffic
/// toward this VTEP would reach the standby. `protocols vrrp` is the same on
/// both members (config-sync carries it), so this member's list is the pair's.
fn refuse_shared_vtep(a: &Appliance) -> Result<()> {
    let Some(vtep) = a.evpn.vtep_ip.as_deref() else {
        return Ok(());
    };
    let Ok(vtep) = vtep.parse::<std::net::IpAddr>() else {
        return Ok(()); // evpn's own validation says what is wrong with it
    };
    let shared = a.protocols.vrrp.iter().find(|v| {
        v.virtual_address
            .iter()
            .filter_map(|addr| addr.split('/').next()?.parse::<std::net::IpAddr>().ok())
            .any(|addr| addr == vtep)
    });
    if let Some(v) = shared {
        bail!(
            "fabric: evpn vtep-ip {vtep} is a virtual address of protocols vrrp {:?}, which \
             moves between members; registering with a fabric controller needs a per-member \
             VTEP (an address of this member's own). A shared VTEP is not supported yet: see \
             \"Register with a fabric controller\" in the operator guide (operations/fabric.md)",
            v.name
        );
    }
    Ok(())
}

/// Refuse a `[fabric]` section this appliance cannot act on. Part of
/// `Appliance::validate` through `fieldcheck`, so a saved configuration that a
/// later image judges broken boots with registration switched off rather than
/// not at all.
pub fn validate(a: &Appliance) -> Result<()> {
    let Some(f) = &a.fabric else {
        return Ok(());
    };
    ensure!(
        !a.evpn.is_empty(),
        "fabric: registers this box as a VTEP, and the VTEP is configured under evpn — \
         set evpn vtep-ip and underlay-interface first"
    );
    ensure!(
        a.evpn.srv6_locator.is_none(),
        "fabric: an SRv6 evpn transport cannot be registered yet — a fabric controller derives \
         an SRv6 host's source address and SIDs from its locator, which does not match how \
         this box sends (srv6-source)"
    );
    refuse_shared_vtep(a)?;
    ensure!(
        !f.controller.is_empty() && f.controller.len() <= MAX_CONTROLLERS,
        "fabric controller: 1–{MAX_CONTROLLERS} endpoints"
    );
    for (i, url) in f.controller.iter().enumerate() {
        validate_endpoint(url)?;
        // Scheme and host are case-insensitive: the same controller twice
        // would only be asked twice.
        ensure!(
            !f.controller[..i]
                .iter()
                .any(|seen| seen.eq_ignore_ascii_case(url)),
            "fabric controller {url}: listed twice"
        );
    }
    ensure!(
        !f.host_id.is_empty()
            && f.host_id.len() <= 128
            && f.host_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "fabric host-id must contain 1–128 letters, digits, dots, underscores or hyphens"
    );
    for (field, path) in [
        ("ca-certificate", &f.ca_certificate),
        ("client-certificate", &f.client_certificate),
        ("client-key", &f.client_key),
    ] {
        ensure!(
            Path::new(path).is_absolute() && !path.chars().any(char::is_control),
            "fabric {field} must be an absolute file path"
        );
    }
    if let Some(name) = &f.server_name {
        crate::config::validate_domain_name(name)
            .with_context(|| format!("fabric server-name {name:?}"))?;
    }
    if let Some(secs) = f.reassert_interval {
        ensure!(
            (MIN_REASSERT_SECS..=MAX_REASSERT_SECS).contains(&secs),
            "fabric reassert-interval must be {MIN_REASSERT_SECS}–{MAX_REASSERT_SECS} seconds"
        );
    }
    Ok(())
}

/// An orchestrator endpoint: `https://host[:port]` and nothing else. TLS is
/// not optional — without it the controller cannot tell who is registering,
/// and anyone on path could register this box's VTEP as theirs.
fn validate_endpoint(url: &str) -> Result<()> {
    let uri: axum::http::Uri = url
        .parse()
        .with_context(|| format!("fabric controller {url:?}: not a URL"))?;
    let path_ok = matches!(uri.path(), "" | "/");
    ensure!(
        uri.scheme_str() == Some("https")
            && uri.authority().is_some_and(|a| !a.host().is_empty()
                && !a.as_str().contains('@')
                && a.port_u16() != Some(0))
            && path_ok
            && uri.query().is_none()
            && !url.contains('#'),
        "fabric controller {url:?}: must be https://host:port, without a path, user or query"
    );
    Ok(())
}

/// What the registration service needs, taken from the configuration at apply
/// time so the service never reads the (private) configuration itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Intent {
    pub fabric: Fabric,
    pub host: HostTemplate,
}

/// A `HostSpec` without the underlay MAC, which is read from the link at each
/// attempt (a bond's or a VLAN's MAC can change under a running box).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTemplate {
    pub vtep: String,
    pub underlay_interface: String,
    /// `vxlan` or `geneve`.
    pub encapsulation: String,
    /// 0 = the encapsulation's own port.
    pub udp_port: u16,
    /// 0 = the controller's default (1500).
    pub underlay_mtu: u16,
}

/// The intent an appliance stands for, or `None` when it does not register.
pub fn intent(a: &Appliance) -> Option<Intent> {
    let f = a.fabric.as_ref()?;
    let e = &a.evpn;
    Some(Intent {
        fabric: f.clone(),
        host: HostTemplate {
            vtep: e.vtep_ip.clone().unwrap_or_default(),
            underlay_interface: e.underlay_interface.clone().unwrap_or_default(),
            // As the data plane is compiled: unset means VXLAN.
            encapsulation: match e.encapsulation.as_deref() {
                Some("geneve") => "geneve",
                _ => "vxlan",
            }
            .into(),
            udp_port: e.udp_port.unwrap_or(0),
            underlay_mtu: e.mtu.unwrap_or(0),
        },
    })
}

impl HostTemplate {
    /// The wire registration for `host_id` with the underlay's current MAC.
    pub fn spec(&self, host_id: &str, underlay_mac: &str) -> HostSpec {
        HostSpec {
            id: host_id.into(),
            vtep: self.vtep.clone(),
            underlay_iface: self.underlay_interface.clone(),
            underlay_mac: underlay_mac.into(),
            encap: match self.encapsulation.as_str() {
                "geneve" => Encap::Geneve,
                _ => Encap::Vxlan,
            } as i32,
            udp_port: self.udp_port.into(),
            underlay_mtu: self.underlay_mtu.into(),
            srv6_locator: String::new(),
        }
    }
}

/// Pure desired-state rendering; no network operation is on the apply path.
pub fn reconcile(a: &Appliance, mode: ApplyMode) -> Result<()> {
    let intent_path = Path::new(INTENT);
    match intent(a) {
        Some(intent) => {
            let desired = serde_json::to_string(&intent)?;
            let changed = system::read_owned_file(intent_path)?.as_deref() != Some(&desired);
            if changed {
                system::install_file(intent_path, &desired)?;
            }
            if mode == ApplyMode::Live {
                // Not waited for: the boot apply runs inside a unit this one
                // is ordered after, and a synchronous start would deadlock.
                if changed {
                    system::service_restart_nowait(UNIT)?;
                } else {
                    system::service_start_nowait(UNIT)?;
                }
            }
        }
        None => {
            if mode == ApplyMode::Live {
                system::service_stop(UNIT)?;
            }
            system::remove_file(intent_path)?;
            system::remove_file(Path::new(STATUS))?;
        }
    }
    Ok(())
}

/// What one registration attempt came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The controller accepted it, at this endpoint.
    Registered(String),
    /// Nothing answered, or something answered that may yet change its mind
    /// (a Raft follower, an overloaded leader): back off and ask again.
    Transient(String),
    /// The controller said no to this identity or this spec; asking again soon
    /// will not change that.
    Refused(String),
}

/// Whether a gRPC answer is a refusal of the registration itself. A follower's
/// "not the leader" (`FAILED_PRECONDITION`) is not: the next endpoint is asked.
pub fn is_refusal(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::InvalidArgument | tonic::Code::PermissionDenied | tonic::Code::Unauthenticated
    )
}

/// Ask each endpoint in turn until one accepts. A refusal from any of them is
/// what the attempt reports; otherwise the last transport or transient error.
pub async fn register(
    endpoints: &[String],
    tls: Option<&ClientTlsConfig>,
    spec: &HostSpec,
) -> Outcome {
    let mut refused = None;
    let mut last = None;
    for endpoint in endpoints {
        match tokio::time::timeout(CALL_TIMEOUT, add_host(endpoint, tls, spec)).await {
            Ok(Ok(())) => return Outcome::Registered(endpoint.clone()),
            Ok(Err(Failure::Rpc(status))) => {
                let message = format!("{endpoint}: {}", clip(status.message()));
                if is_refusal(&status) {
                    refused.get_or_insert(format!("{message} ({:?})", status.code()));
                } else {
                    last = Some(message);
                }
            }
            Ok(Err(Failure::Transport(error))) => {
                last = Some(format!("{endpoint}: {}", clip(&format!("{error:#}"))))
            }
            Err(_) => last = Some(format!("{endpoint}: no answer within {CALL_TIMEOUT:?}")),
        }
    }
    match refused {
        Some(message) => Outcome::Refused(message),
        None => Outcome::Transient(last.unwrap_or_else(|| "no controller endpoints".into())),
    }
}

enum Failure {
    Transport(anyhow::Error),
    Rpc(Box<tonic::Status>),
}

async fn add_host(
    endpoint: &str,
    tls: Option<&ClientTlsConfig>,
    spec: &HostSpec,
) -> std::result::Result<(), Failure> {
    let transport = |e: anyhow::Error| Failure::Transport(e);
    let mut ep = Endpoint::from_shared(endpoint.to_string())
        .context("invalid endpoint")
        .map_err(transport)?
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(CALL_TIMEOUT);
    if let Some(tls) = tls {
        ep = ep
            .tls_config(tls.clone())
            .context("TLS configuration")
            .map_err(transport)?;
    }
    let channel = ep
        .connect()
        .await
        .map_err(|e| transport(anyhow::Error::new(e).context("connecting")))?;
    VelstraOrchestratorClient::new(channel)
        .add_host(spec.clone())
        .await
        .map(|_| ())
        .map_err(|status| Failure::Rpc(Box::new(status)))
}

/// One line of at most [`ERROR_LIMIT`] characters, safe to print.
fn clip(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(ERROR_LIMIT)
        .collect()
}

/// The mTLS client configuration, read fresh for every attempt so a rotated
/// certificate is used without a restart. The key must be private to this
/// process's user; nothing read here is ever put into an error.
pub fn tls_config(f: &Fabric) -> Result<ClientTlsConfig> {
    let ca = read_credential("ca-certificate", Path::new(&f.ca_certificate), false)?;
    let cert = read_credential(
        "client-certificate",
        Path::new(&f.client_certificate),
        false,
    )?;
    let key = read_credential("client-key", Path::new(&f.client_key), true)?;
    let mut config = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(cert, key));
    if let Some(name) = &f.server_name {
        config = config.domain_name(name.clone());
    }
    Ok(config)
}

fn read_credential(field: &str, path: &Path, private: bool) -> Result<Vec<u8>> {
    check_credential(field, path, private)?;
    std::fs::read(path).with_context(|| format!("reading fabric {field} {}", path.display()))
}

/// Whether the service could use this identity file, judged from its metadata
/// alone: the contents are never read here, so an error cannot carry them.
fn check_credential(field: &str, path: &Path, private: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta =
        std::fs::metadata(path).with_context(|| format!("fabric {field} {}", path.display()))?;
    ensure!(
        meta.is_file() && meta.len() <= CREDENTIAL_LIMIT,
        "fabric {field} {} must be a regular file of at most {CREDENTIAL_LIMIT} bytes",
        path.display()
    );
    if private {
        // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
        let euid = unsafe { libc::geteuid() };
        ensure!(
            meta.uid() == euid && meta.mode() & 0o077 == 0,
            "fabric {field} {} must be owned by this process's user and private (0600)",
            path.display()
        );
    }
    Ok(())
}

/// Commit-time advisories for identity files the registration service could
/// not use as they stand. Not refusals: the files may be provisioned after the
/// commit, and a boot must never depend on them. The service reports the same
/// error, naming the file, until it is fixed.
pub fn credential_warnings(a: &Appliance) -> Vec<String> {
    let Some(f) = &a.fabric else {
        return Vec::new();
    };
    [
        ("ca-certificate", &f.ca_certificate, false),
        ("client-certificate", &f.client_certificate, false),
        ("client-key", &f.client_key, true),
    ]
    .into_iter()
    .filter_map(|(field, path, private)| {
        check_credential(field, Path::new(path), private)
            .err()
            .map(|error| format!("{error:#}; the appliance cannot register with the fabric controller until it is fixed"))
    })
    .collect()
}

/// The link's current MAC, from sysfs.
fn underlay_mac(sysfs_net: &Path, interface: &str) -> Result<String> {
    ensure!(
        !interface.is_empty() && !interface.contains('/') && interface != "." && interface != "..",
        "fabric: no usable underlay interface"
    );
    let text = std::fs::read_to_string(sysfs_net.join(interface).join("address"))
        .with_context(|| format!("reading the MAC of underlay interface {interface}"))?;
    let mac = text.trim().to_ascii_lowercase();
    crate::config::validate_mac(&mac)
        .with_context(|| format!("underlay interface {interface} has no Ethernet MAC"))?;
    ensure!(
        mac != "00:00:00:00:00:00",
        "underlay interface {interface} has no MAC yet"
    );
    Ok(mac)
}

/// When to ask next. Pure, so the schedule is tested without a clock.
#[derive(Debug, Default)]
pub struct Schedule {
    /// Consecutive attempts that did not register.
    failures: u32,
    next_due: u64,
    /// What the last attempt sent; a different spec is sent at once.
    last_sent: Option<HostSpec>,
}

impl Schedule {
    pub fn due(&self, now: u64, spec: Option<&HostSpec>) -> bool {
        now >= self.next_due || spec.is_some_and(|s| self.last_sent.as_ref() != Some(s))
    }

    /// Record an attempt and return when the next one is due. `jitter` in
    /// `[0, 1)` spreads a fleet's retries so a recovering controller is not
    /// met by every host in the same second.
    pub fn record(
        &mut self,
        now: u64,
        sent: Option<HostSpec>,
        outcome: &Outcome,
        reassert: u64,
        jitter: f64,
    ) -> u64 {
        self.last_sent = sent;
        let delay = match outcome {
            Outcome::Registered(_) => {
                self.failures = 0;
                reassert
            }
            Outcome::Transient(_) => {
                self.failures = self.failures.saturating_add(1);
                retry_delay(self.failures, jitter)
            }
            Outcome::Refused(_) => {
                self.failures = self.failures.saturating_add(1);
                REFUSED_RETRY_SECS
            }
        };
        self.next_due = now + delay;
        self.next_due
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }
}

/// 5 s, 10 s, 20 s … capped at 300 s, each within ±20 %.
pub fn retry_delay(failures: u32, jitter: f64) -> u64 {
    let shift = failures.saturating_sub(1).min(16);
    let base = (RETRY_FIRST_SECS << shift).min(RETRY_MAX_SECS) as f64;
    let spread = 0.8 + 0.4 * jitter.clamp(0.0, 1.0);
    ((base * spread).round() as u64).max(1)
}

fn jitter() -> f64 {
    let mut bytes = [0u8; 4];
    match getrandom::getrandom(&mut bytes) {
        Ok(()) => f64::from(u32::from_ne_bytes(bytes)) / (f64::from(u32::MAX) + 1.0),
        Err(_) => 0.5,
    }
}

/// What `show fabric` reports, written by the service after each attempt.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    /// `registered`, `retrying` or `refused`.
    pub state: String,
    pub host_id: String,
    pub vtep: String,
    pub underlay_interface: String,
    pub underlay_mac: String,
    pub encapsulation: String,
    /// The endpoint that accepted the last successful registration.
    pub endpoint: Option<String>,
    pub last_attempt: Option<u64>,
    pub last_success: Option<u64>,
    /// Consecutive attempts that did not register.
    pub failures: u32,
    pub last_error: Option<String>,
    pub next_attempt: Option<u64>,
}

impl Status {
    fn after(
        previous: &Status,
        intent: &Intent,
        mac: &str,
        outcome: &Outcome,
        now: u64,
        failures: u32,
        next: u64,
    ) -> Status {
        let mut status = Status {
            host_id: intent.fabric.host_id.clone(),
            vtep: intent.host.vtep.clone(),
            underlay_interface: intent.host.underlay_interface.clone(),
            underlay_mac: mac.into(),
            encapsulation: intent.host.encapsulation.clone(),
            endpoint: previous.endpoint.clone(),
            last_attempt: Some(now),
            last_success: previous.last_success,
            failures,
            last_error: None,
            next_attempt: Some(next),
            state: String::new(),
        };
        match outcome {
            Outcome::Registered(endpoint) => {
                status.state = "registered".into();
                status.endpoint = Some(endpoint.clone());
                status.last_success = Some(now);
            }
            Outcome::Transient(error) => {
                status.state = "retrying".into();
                status.last_error = Some(clip(error));
            }
            Outcome::Refused(error) => {
                status.state = "refused".into();
                status.last_error = Some(clip(error));
            }
        }
        status
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// The registration service: register, then keep registered. Exits at once
/// (successfully) when nothing is to be registered. With `once`, makes one
/// attempt now and exits non-zero unless it registered.
pub async fn run(intent_path: &Path, status_path: &Path, once: bool) -> Result<()> {
    let Some(intent) = read_json::<Intent>(intent_path) else {
        if intent_path.exists() {
            bail!("{} is unreadable", intent_path.display());
        }
        // The service has nothing to do; a manual attempt was asked for one.
        ensure!(!once, "no fabric registration configured");
        return Ok(());
    };
    // tonic builds its rustls client from the process default provider.
    crate::api::install_crypto_provider();
    let mut schedule = Schedule::default();
    let mut status: Status = read_json(status_path)
        .filter(|s: &Status| s.host_id == intent.fabric.host_id)
        .unwrap_or_default();
    loop {
        let clock = crate::aaa::unix_now;
        let sysfs = Path::new(SYSFS_NET);
        if let Some((outcome, next)) = tick(
            &intent,
            sysfs,
            &mut schedule,
            &status,
            once,
            &clock,
            jitter(),
        )
        .await
        {
            status = next;
            log_outcome(&intent.fabric.host_id, &outcome);
            write_status(status_path, &status)?;
            if once {
                return match outcome {
                    Outcome::Registered(_) => Ok(()),
                    Outcome::Transient(e) | Outcome::Refused(e) => bail!("{e}"),
                };
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

/// One pass of the service loop: attempt a registration if one is due (or
/// `force`d) and account for it; `None` when nothing was due. `clock` is read
/// before the attempt, which is when it was made, and again after it: the
/// next attempt is timed from when this one ended. Timed from the start, an
/// attempt spent waiting out endpoints that never answer (10 s each) would
/// have used up its own backoff, and the controller would be asked again as
/// soon as it returned.
async fn tick(
    intent: &Intent,
    sysfs_net: &Path,
    schedule: &mut Schedule,
    previous: &Status,
    force: bool,
    clock: &dyn Fn() -> u64,
    jitter: f64,
) -> Option<(Outcome, Status)> {
    let started = clock();
    let mac = underlay_mac(sysfs_net, &intent.host.underlay_interface);
    let spec = mac
        .as_ref()
        .ok()
        .map(|mac| intent.host.spec(&intent.fabric.host_id, mac));
    if !force && !schedule.due(started, spec.as_ref()) {
        return None;
    }
    let outcome = match (&spec, tls_config(&intent.fabric)) {
        (Some(spec), Ok(tls)) => register(&intent.fabric.controller, Some(&tls), spec).await,
        (None, _) => Outcome::Transient(format!("{:#}", mac.as_ref().unwrap_err())),
        (_, Err(error)) => Outcome::Transient(format!("{error:#}")),
    };
    let next = schedule.record(
        clock(),
        spec,
        &outcome,
        reassert_secs(&intent.fabric),
        jitter,
    );
    let status = Status::after(
        previous,
        intent,
        mac.as_deref().unwrap_or(""),
        &outcome,
        started,
        schedule.failures(),
        next,
    );
    Some((outcome, status))
}

fn reassert_secs(f: &Fabric) -> u64 {
    u64::from(f.reassert_interval.unwrap_or(DEFAULT_REASSERT_SECS))
}

fn log_outcome(host_id: &str, outcome: &Outcome) {
    match outcome {
        Outcome::Registered(endpoint) => {
            println!("fabric host {host_id}: registered with {endpoint}")
        }
        Outcome::Transient(error) => {
            eprintln!("fabric host {host_id}: not registered, will retry: {error}")
        }
        Outcome::Refused(error) => {
            eprintln!("fabric host {host_id}: the controller refused the registration: {error}")
        }
    }
}

fn write_status(path: &Path, status: &Status) -> Result<()> {
    let body = serde_json::to_string(status)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // Per process: a manual `fabric-register --once` and the service must not
    // write the same staging file.
    let staged = PathBuf::from(format!("{}.{}.tmp", path.display(), std::process::id()));
    std::fs::write(&staged, body).with_context(|| format!("writing {}", staged.display()))?;
    std::fs::rename(&staged, path).with_context(|| format!("installing {}", path.display()))
}

/// `show fabric`.
pub fn show() -> String {
    render(
        read_json(Path::new(INTENT)).as_ref(),
        read_json(Path::new(STATUS)).as_ref(),
        crate::aaa::unix_now(),
    )
}

fn render(intent: Option<&Intent>, status: Option<&Status>, now: u64) -> String {
    let Some(intent) = intent else {
        return "(no fabric registration configured)\n".into();
    };
    let when = |at: u64| {
        let ago = now.saturating_sub(at);
        format!("{} ({ago} s ago)", crate::archive::fmt_utc(at as i64))
    };
    let mut out = format!(
        "host-id:      {}\ncontroller:   {}\n",
        intent.fabric.host_id,
        intent.fabric.controller.join(", ")
    );
    let Some(status) = status.filter(|s| s.host_id == intent.fabric.host_id) else {
        out.push_str("state:        starting (no attempt yet)\n");
        return out;
    };
    out.push_str(&format!("state:        {}\n", status.state));
    out.push_str(&format!(
        "registers:    vtep {}, underlay {} ({}), {}\n",
        status.vtep,
        status.underlay_interface,
        if status.underlay_mac.is_empty() {
            "MAC unknown"
        } else {
            &status.underlay_mac
        },
        status.encapsulation
    ));
    if let Some(endpoint) = &status.endpoint {
        out.push_str(&format!("accepted by:  {endpoint}\n"));
    }
    if let Some(at) = status.last_success {
        out.push_str(&format!("last success: {}\n", when(at)));
    }
    if let Some(at) = status.last_attempt {
        out.push_str(&format!("last attempt: {}\n", when(at)));
    }
    if status.failures > 0 {
        out.push_str(&format!("failures:     {} in a row\n", status.failures));
    }
    if let Some(error) = &status.last_error {
        out.push_str(&format!("last error:   {error}\n"));
    }
    if let Some(at) = status.next_attempt {
        out.push_str(&format!("next attempt: in {} s\n", at.saturating_sub(now)));
    }
    out
}

#[cfg(test)]
mod tests;
