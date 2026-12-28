//! Intrusion detection (roadmap C11): Suricata watching the wire.
//!
//! ## Why AF_PACKET works here at all
//!
//! Velstra's data plane runs the firewall in XDP, and an XDP program that
//! forwarded packets itself would make them invisible to everything above it. It
//! does not: an allowed packet ends on `XDP_PASS` and the kernel routes it
//! normally, so it still traverses the stack where AF_PACKET taps it. The
//! detector therefore sees exactly the traffic the firewall admitted — which is
//! the interesting set, since what the firewall dropped needs no second opinion.
//!
//! ## Detection, not prevention — deliberately
//!
//! Suricata can drop, but only in an IPS mode that needs either NFQUEUE or an
//! inline AF_PACKET pair. Both would put a second verdict stage behind the eBPF
//! firewall, and then a packet could disappear for a reason `show firewall`
//! cannot explain. Two places to look for "why did this not arrive" is the sort
//! of thing that costs an hour at 3am. Blocking stays with the data plane that
//! owns the policy; a rule's `drop` action is refused at commit rather than
//! accepted and quietly ignored.
//!
//! ## Alerts go to the journal
//!
//! EVE JSON is emitted through syslog, which journald receives and attributes to
//! the unit. That gets rotation for free, makes `show ids alerts` a journal
//! query, and means alerts reach a SIEM through the remote-syslog forwarding
//! that is already configured — instead of a second log file with its own
//! rotation policy and its own way of filling a disk. The unit disables
//! journald's rate limit for exactly this reason: an alert storm is when the
//! records matter most, and it is precisely what the default limit would
//! discard.
//!
//! (Not stdout, which would be the obvious way to reach the journal: systemd
//! hands a unit a socket there, and Suricata opens its output by path — so
//! `/dev/stdout` fails with ENXIO and the whole eve-log output silently does not
//! start.)

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};

use crate::{
    config::{Appliance, Ids},
    system,
};

/// The rendered detector config. Under `/run` because it is derived from the
/// appliance config on every commit and has no reason to survive a boot.
pub const SURICATA_CONF: &str = "/run/sentinel/suricata.yaml";
/// The rendered rule file holding the rules written in the configuration.
pub const SURICATA_RULES: &str = "/run/sentinel/suricata.rules";
/// The unit the image defines; Sentinel starts and stops it with the config.
pub const SURICATA_UNIT: &str = "sentinel-ids.service";
/// The unit that turns alerts into data-plane blocks. Started only while
/// `block-on-alert` is set — see [`watch`].
pub const WATCH_UNIT: &str = "sentinel-ids-watch.service";
/// What the watcher reads.
///
/// Rendered here rather than read from the saved appliance config, because the
/// two are not the same thing at the same time: a `commit` applies before a
/// `save` writes, and `commit` without `save` never writes at all. A watcher
/// reading the saved file would enforce the *previous* `never-block` — the guard
/// being wrong is exactly the case that must not happen.
pub const WATCH_CONF: &str = "/run/sentinel/ids-watch.toml";
/// Suricata insists on a writable log directory even when every output it is
/// given goes elsewhere. systemd creates and owns this one (`LogsDirectory=` on
/// the unit), so nothing here has to mkdir as root. EVE output does not land
/// here — see the module note.
const SURICATA_LOG_DIR: &str = "/var/log/suricata";

/// Where the classification and reference files ship. Suricata refuses to load a
/// rule whose `classtype:` it cannot resolve, and every published ruleset uses
/// them, so these are not optional. The image pins the path.
fn suricata_share() -> String {
    std::env::var("SENTINEL_SURICATA_SHARE")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/etc/suricata".to_string())
}

/// The rule file Sentinel renders, or `None` when detection is off.
///
/// Only the rules written in the configuration land here; an operator's own
/// ruleset files are referenced by path instead, because a ruleset is megabytes
/// and copying it would make the config file the second copy that goes stale.
/// Where the signature ids of generated SNI rules start.
///
/// High enough to be out of the way of both the shipped rulesets and anything
/// an operator writes by hand, and contiguous so the watcher can recognise one
/// by a range check rather than by re-parsing the rule it came from.
pub const SNI_SID_BASE: u64 = 9_100_000;

/// Escape a server name for use inside a Suricata `content:` string.
///
/// A name is not free text here: it lands inside a quoted rule option, and a
/// quote or a semicolon in it would end the option and start another. Rather
/// than escape, refuse — a server name containing either is not a name.
fn sni_pattern(name: &str) -> Option<String> {
    let name = name.trim().trim_start_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return None;
    }
    Some(name)
}

/// The Suricata rules for this configuration: what the operator wrote, then one
/// per `sni-block` entry.
///
/// The generated rules `alert` rather than `drop`, like everything else here:
/// blocking happens in the eBPF data plane, and a second enforcement point that
/// could disagree with the first is the thing this design avoids.
pub fn rules_body(ids: &Ids) -> Option<String> {
    if ids.is_empty() {
        return None;
    }
    let mut body = String::from("# rendered by sentinel — rules from the configuration\n");
    for rule in &ids.rules {
        body.push_str(rule.trim());
        body.push('\n');
    }
    for (i, name) in ids.sni_block.iter().enumerate() {
        let Some(pattern) = sni_pattern(name) else {
            continue;
        };
        // `endswith` is what makes `example.com` also refuse `www.example.com`
        // without also refusing `notexample.com`: the SNI is matched at its end,
        // and a leading dot in the pattern is what an operator writes to mean
        // "and everything under it" — which is the same match either way, so it
        // is accepted and stripped rather than given a second meaning.
        body.push_str(&format!(
            "alert tls any any -> any any (msg:\"sentinel sni-block {pattern}\"; \
             tls.sni; content:\"{pattern}\"; nocase; endswith; \
             priority:1; sid:{}; rev:1;)\n",
            SNI_SID_BASE + i as u64
        ));
    }
    Some(body)
}

/// The Suricata config, or `None` when no interface is watched.
///
/// Hand-rolled rather than derived from the packaged `suricata.yaml`: that file
/// is two thousand lines of defaults, and an appliance should ship the settings
/// it actually means. Everything interpolated here is validated — interface
/// names, CIDRs and ruleset paths — so nothing can break out into YAML.
pub fn suricata_yaml_body(ids: &Ids) -> Option<String> {
    if ids.is_empty() {
        return None;
    }
    let share = suricata_share();
    let home_net = ids.home_net().join(",");
    let mut body = String::from("%YAML 1.1\n---\n# rendered by sentinel — do not edit\n");

    body.push_str("vars:\n  address-groups:\n");
    body.push_str(&format!("    HOME_NET: \"[{home_net}]\"\n"));
    body.push_str("    EXTERNAL_NET: \"!$HOME_NET\"\n");
    // Published rules reference these by name. Pointing them all at $HOME_NET is
    // what the upstream default does; a rule that names a server group the
    // operator never declared then still matches the inside of the network
    // rather than nothing at all.
    for group in [
        "HTTP_SERVERS",
        "SMTP_SERVERS",
        "SQL_SERVERS",
        "DNS_SERVERS",
        "TELNET_SERVERS",
        "AIM_SERVERS",
        "DNP3_SERVER",
        "DNP3_CLIENT",
        "MODBUS_CLIENT",
        "MODBUS_SERVER",
        "ENIP_CLIENT",
        "ENIP_SERVER",
    ] {
        body.push_str(&format!("    {group}: \"$HOME_NET\"\n"));
    }
    body.push_str("  port-groups:\n");
    for (name, ports) in [
        ("HTTP_PORTS", "80"),
        ("SHELLCODE_PORTS", "!80"),
        ("ORACLE_PORTS", "1521"),
        ("SSH_PORTS", "22"),
        ("DNP3_PORTS", "20000"),
        ("MODBUS_PORTS", "502"),
        ("FILE_DATA_PORTS", "[$HTTP_PORTS,110,143]"),
        ("FTP_PORTS", "21"),
        ("GENEVE_PORTS", "6081"),
        ("VXLAN_PORTS", "4789"),
        ("TEREDO_PORTS", "3544"),
    ] {
        body.push_str(&format!("    {name}: \"{ports}\"\n"));
    }

    body.push_str(&format!("\ndefault-log-dir: {SURICATA_LOG_DIR}\n"));

    // EVE through syslog: journald receives it and attributes it to the unit.
    // See the module note on why this beats both a log file and stdout.
    body.push_str("\noutputs:\n");
    body.push_str("  - eve-log:\n");
    body.push_str("      enabled: yes\n");
    body.push_str("      filetype: syslog\n");
    body.push_str("      types:\n");
    body.push_str("        - alert:\n");
    body.push_str("            payload: no\n");
    body.push_str("            metadata: yes\n");
    body.push_str("        - stats:\n");
    body.push_str("            totals: yes\n");
    body.push_str("            threads: no\n");
    // Flow/HTTP/DNS records would multiply the volume by orders of magnitude and
    // are a flow-export job, not a detection one. Alerts and totals only.

    body.push_str("\nlogging:\n");
    body.push_str("  default-log-level: notice\n");
    body.push_str("  outputs:\n");
    body.push_str("    - console:\n        enabled: yes\n");

    body.push_str("\naf-packet:\n");
    for (i, iface) in ids.interfaces.iter().enumerate() {
        body.push_str(&format!("  - interface: {iface}\n"));
        // A distinct cluster id per interface: sharing one would make the kernel
        // load-balance packets from different links into the same fanout group,
        // and Suricata would reassemble flows that never belonged together.
        body.push_str(&format!("    cluster-id: {}\n", 99 - i));
        body.push_str("    cluster-type: cluster_flow\n");
        body.push_str("    defrag: yes\n");
        // The detector must never influence forwarding, and `copy-mode` is what
        // would make it do so. Left unset on purpose.
        body.push_str("    use-mmap: yes\n");
        body.push_str("    tpacket-v3: yes\n");
    }

    body.push_str("\ndefault-rule-path: /run/sentinel\n");
    body.push_str("rule-files:\n");
    if !ids.rules.is_empty() {
        body.push_str("  - suricata.rules\n");
    }
    for path in &ids.rulesets {
        // A named-but-absent ruleset is skipped with a warning rather than left
        // in to abort the load: partial coverage from the rules that do exist
        // beats a detector that will not start at all. `show ids` reports the
        // gap so it is loud rather than silent.
        if Path::new(path).exists() {
            body.push_str(&format!("  - {path}\n"));
        } else {
            eprintln!(
                "warning: services ids ruleset {path}: no such file — skipping it; \
                 the detector will run without those rules"
            );
        }
    }

    body.push_str(&format!(
        "\nclassification-file: {share}/classification.config\n"
    ));
    body.push_str(&format!(
        "reference-config-file: {share}/reference.config\n"
    ));
    // Named explicitly: left out, Suricata looks for a compiled-in /etc path that
    // does not exist in a Nix image, and says so on every start.
    body.push_str(&format!("threshold-file: {share}/threshold.config\n"));

    // Bounded, appliance-sized engine settings. The upstream defaults assume a
    // dedicated sensor; a firewall shares its box with the data plane and the
    // routing daemon, and a detector that starves them is a worse outage than
    // the one it was watching for.
    body.push_str("\napp-layer:\n  protocols:\n    tls:\n      enabled: yes\n");
    body.push_str("    http:\n      enabled: yes\n");
    body.push_str("    dns:\n      enabled: yes\n");
    body.push_str("\nstream:\n  memcap: 64mb\n  reassembly:\n    memcap: 128mb\n");
    body.push_str("\nflow:\n  memcap: 64mb\n");
    body.push_str("\nhost-mode: router\n");
    Some(body)
}

/// Reconcile the detector to the configuration: render both files and start or
/// stop the unit.
pub fn apply(appliance: &Appliance) -> Result<()> {
    let ids = &appliance.services.ids;
    let conf = Path::new(SURICATA_CONF);
    let rules = Path::new(SURICATA_RULES);
    match suricata_yaml_body(ids) {
        Some(yaml) => {
            let rules_body = rules_body(ids).unwrap_or_default();
            let watch_conf = watch_conf_body(appliance);
            let changed = crate::net::file_changed(conf, &yaml)
                || crate::net::file_changed(rules, &rules_body);
            // Rules first: the config names the rule file, so writing them the
            // other way round leaves a window where a restart reads the new
            // config against the old rules.
            system::install_file(rules, &rules_body)?;
            system::install_file(conf, &yaml)?;
            if changed && let Err(e) = system::service_restart(SURICATA_UNIT) {
                eprintln!(
                    "warning: (re)starting {SURICATA_UNIT} failed \
                         (applies on next start): {e}"
                );
            }
            // The watcher reads only its own file on start, and everything that
            // matters to it — `never-block` and the configured peers above all —
            // is rendered into that file, so its change is what restarts it. Not
            // every apply: each `commit` is one, and five restarts in ten seconds
            // trip systemd's start limit and leave the watcher failed until the
            // next commit, with blocking off in the meantime.
            let watch_changed = match &watch_conf {
                Some(body) => crate::net::file_changed(Path::new(WATCH_CONF), body),
                None => Path::new(WATCH_CONF).exists(),
            };
            match watch_conf {
                Some(body) => system::install_file(Path::new(WATCH_CONF), &body)?,
                None => {
                    if Path::new(WATCH_CONF).exists() {
                        system::remove_file(Path::new(WATCH_CONF))?;
                    }
                }
            }
            if ids.blocks_on_alert() {
                if watch_needs_restart(watch_changed, changed, system::unit_active(WATCH_UNIT))
                    && let Err(e) = system::service_restart(WATCH_UNIT)
                {
                    eprintln!("warning: (re)starting {WATCH_UNIT} failed: {e}");
                }
            } else if system::unit_active(WATCH_UNIT)
                && let Err(e) = system::service_stop(WATCH_UNIT)
            {
                eprintln!("warning: stopping {WATCH_UNIT}: {e}");
            }
        }
        None => {
            if conf.exists() {
                if let Err(e) = system::service_stop(SURICATA_UNIT) {
                    eprintln!("warning: stopping {SURICATA_UNIT}: {e}");
                }
                if system::unit_active(WATCH_UNIT)
                    && let Err(e) = system::service_stop(WATCH_UNIT)
                {
                    eprintln!("warning: stopping {WATCH_UNIT}: {e}");
                }
                system::remove_file(conf)?;
                system::remove_file(rules)?;
                if Path::new(WATCH_CONF).exists() {
                    system::remove_file(Path::new(WATCH_CONF))?;
                }
            }
        }
    }
    Ok(())
}

/// Whether an apply restarts the alert watcher: when its file changed, when the
/// detector was restarted under it, or when it is not running (first enable, or
/// it died). Anything else leaves a running watcher alone.
fn watch_needs_restart(watch_changed: bool, detector_changed: bool, running: bool) -> bool {
    watch_changed || detector_changed || !running
}

/// What the watcher needs, split out of the appliance config so it can be
/// rendered at apply time. See [`WATCH_CONF`] for why that matters.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct WatchConfig {
    pub severity: u8,
    pub seconds: u64,
    #[serde(default)]
    pub never_block: Vec<String>,
    /// The hosts the configuration itself depends on ([`configured_peers`]),
    /// protected whether or not the operator listed them in `never-block`.
    #[serde(default)]
    pub protected: Vec<String>,
}

impl WatchConfig {
    /// Whether `addr` is protected. Same prefix matching as the config type —
    /// see `Ids::is_never_blocked`, which this mirrors deliberately so the guard
    /// behaves identically wherever it is asked.
    fn is_never_blocked(&self, addr: &str) -> bool {
        let ids = Ids {
            never_block: self.never_block.clone(),
            ..Default::default()
        };
        ids.is_never_blocked(addr)
    }

    /// Whether `addr` is one of the configuration's own peers.
    fn is_protected_peer(&self, addr: &str) -> bool {
        let ids = Ids {
            never_block: self.protected.clone(),
            ..Default::default()
        };
        ids.is_never_blocked(addr)
    }
}

/// Keys whose values name a host this appliance itself depends on or is: its
/// own addresses, gateways and next hops, DNS and NTP upstreams, routing, HA,
/// config-sync and conntrack-sync peers, AAA, syslog and mail servers, tunnel
/// endpoints, health-check targets. Compared with `_` read as `-`, because not
/// every struct in the model serialises kebab-case.
const PEER_KEYS: &[&str] = &[
    "address",
    "address6",
    "local",
    "remote",
    "via",
    "gateway",
    "server",
    "server6",
    "peer",
    "upstream",
    "secure-upstream",
    "host",
    "relay",
    "endpoint",
    "targets",
    "witness",
    "heartbeat-peer",
    "heartbeat-listen",
    "member",
    "management-endpoint",
    "srv6-peer",
    "rp-address",
    "virtual-address",
    "local-address",
    "listen",
    "listen-address",
    "state-listen",
    "controller-url",
    "update-source",
    "default-router",
    "dns",
];

/// Top-level sections that hold policy about *other* hosts — rules, groups,
/// NAT, route policy, certificates — not peers of this box. An address there is
/// something the operator matches on, and protecting it would exempt exactly
/// the hosts a rule was written about.
const POLICY_SECTIONS: &[&str] = &[
    "firewall",
    "rule",
    "nat",
    "zone",
    "policy",
    "load-balancer",
    "pki",
    "update",
];

/// Keys under which addresses are clients, pools or matches, never peers.
const CLIENT_KEYS: &[&str] = &[
    "static-mapping",
    "user",
    "never-block",
    "home-net",
    "allowed-ips",
    "pool",
    "routes",
    "local-subnet",
    "remote-subnet",
    "allow",
    "allow-from",
    "dont-query",
    "blocklist",
    "host-override",
    "serve-on",
];

/// The single hosts this configuration names as its own peers or addresses,
/// as host prefixes (audit 2026-11-27 §4.4).
///
/// An alert's source address is whatever the packet says, so one alert with a
/// forged source can name any address — and an automatic block of the default
/// gateway, a DNS upstream, a BGP or HA peer or the box itself is an outage the
/// attacker chose. These are protected without the operator listing each one
/// in `never-block`. Hosts only, never networks: an interface's `10.0.0.1/24`
/// protects 10.0.0.1, not the LAN, so a compromised LAN host still blocks.
/// Names that are not literal addresses are not resolved here.
pub fn configured_peers(appliance: &Appliance) -> Vec<String> {
    fn walk(value: &serde_json::Value, top: bool, out: &mut std::collections::BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, v) in map {
                    let key = key.replace('_', "-");
                    if (top && POLICY_SECTIONS.contains(&key.as_str()))
                        || CLIENT_KEYS.contains(&key.as_str())
                    {
                        continue;
                    }
                    if PEER_KEYS.contains(&key.as_str()) {
                        let strings: Vec<&str> = match v {
                            serde_json::Value::String(s) => vec![s.as_str()],
                            serde_json::Value::Array(items) => {
                                items.iter().filter_map(|i| i.as_str()).collect()
                            }
                            _ => Vec::new(),
                        };
                        out.extend(strings.into_iter().filter_map(host_of));
                    }
                    walk(v, false, out);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, false, out)),
            _ => {}
        }
    }
    let mut out = std::collections::BTreeSet::new();
    if let Ok(value) = serde_json::to_value(appliance) {
        walk(&value, true, &mut out);
    }
    out.into_iter().collect()
}

/// The one host a peer value names, as a host prefix: a bare address, an
/// interface address `ip/len` (its host part), `ip:port`, `[v6]:port`, a
/// `proto:ip:port` listener, or a URL with a literal address. `None` for a
/// name, `dhcp`, or the unspecified address.
fn host_of(value: &str) -> Option<String> {
    use std::net::IpAddr;
    let value = value.trim();
    let value = value.split_once("://").map_or(value, |(_, rest)| rest);
    let value = value.split('/').next().unwrap_or(value);
    let value = ["udp:", "tcp:", "udp6:", "tcp6:"]
        .iter()
        .find_map(|p| value.strip_prefix(p))
        .unwrap_or(value);
    let ip = value
        .parse::<IpAddr>()
        .ok()
        .or_else(|| value.parse::<std::net::SocketAddr>().ok().map(|s| s.ip()))
        .or_else(|| {
            value
                .rsplit_once(':')
                .filter(|(host, port)| !host.contains(':') && port.parse::<u16>().is_ok())
                .and_then(|(host, _)| host.parse::<IpAddr>().ok())
        })?;
    if ip.is_unspecified() {
        return None;
    }
    Some(match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    })
}

/// The next hops of every default route the kernel holds right now, in any
/// table, from `ip -j route show` (`routes`) and `ip -j addr show` (`addrs`).
///
/// [`configured_peers`] protects the gateways the configuration names, but on a
/// DHCP or PPPoE uplink the gateway is in no configuration: it is learned at
/// run time and lives only in the routing table. A gateway is a route's
/// `gateway`, each of its ECMP `nexthops`, or its `via` host. A default with no
/// gateway at all is a point-to-point link (PPPoE): its next hop is the peer
/// address of that device.
fn default_next_hops(routes: &str, addrs: &str) -> Result<Vec<std::net::IpAddr>> {
    use serde_json::Value;
    let routes: Vec<Value> = serde_json::from_str(routes).context("parsing the routes")?;
    let addrs: Vec<Value> = serde_json::from_str(addrs).context("parsing the addresses")?;
    let peer_of = |dev: &str| -> Vec<&str> {
        addrs
            .iter()
            .filter(|link| link["ifname"].as_str() == Some(dev))
            .flat_map(|link| link["addr_info"].as_array().into_iter().flatten())
            .filter(|a| a["address"].is_string() && a["address"] != a["local"])
            .filter_map(|a| a["address"].as_str())
            .collect()
    };
    let mut hops = std::collections::BTreeSet::new();
    for route in routes
        .iter()
        .filter(|r| r["dst"].as_str() == Some("default"))
    {
        let mut found: Vec<&str> = std::iter::once(route)
            .chain(route["nexthops"].as_array().into_iter().flatten())
            .flat_map(|hop| [hop["gateway"].as_str(), hop["via"]["host"].as_str()])
            .flatten()
            .collect();
        if found.is_empty()
            && let Some(dev) = route["dev"].as_str()
        {
            found = peer_of(dev);
        }
        hops.extend(
            found
                .into_iter()
                .filter_map(|a| a.parse::<std::net::IpAddr>().ok()),
        );
    }
    Ok(hops.into_iter().collect())
}

/// How long one read of the default routes is trusted. The watcher reads at
/// most once per this period however many alerts arrive, so a flood of them
/// cannot become a flood of `ip` processes; a DHCP or PPPoE gateway change is
/// picked up within it.
const NEXT_HOP_TTL: std::time::Duration = std::time::Duration::from_secs(10);

/// How long one `ip` invocation may take before it is killed. The read runs
/// in the alert loop, and a hung one must not stop the watcher.
const IP_READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The most `ip` output read: far above a busy box's address list, and a
/// bound on what a misbehaving one can make the watcher hold.
const IP_OUTPUT_LIMIT: u64 = 8 << 20;

/// Run `command` and return its stdout, killing it if it has not exited
/// within `limit`. stdout is drained by a thread meanwhile, so a large answer
/// cannot fill the pipe and stall the child.
pub(crate) fn output_within(mut command: Command, limit: std::time::Duration) -> Result<String> {
    use std::io::Read;
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("spawning")?;
    let stdout = child.stdout.take().context("no stdout")?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(IP_OUTPUT_LIMIT)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let deadline = std::time::Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().context("waiting")? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            anyhow::bail!("timed out after {limit:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let bytes = reader
        .join()
        .map_err(|_| anyhow::anyhow!("reading the output panicked"))?
        .context("reading the output")?;
    anyhow::ensure!(status.success(), "exited with {status}");
    String::from_utf8(bytes).context("non-UTF-8 output")
}

/// [`default_next_hops`] as the kernel has them now, both families.
fn live_default_next_hops() -> Result<Vec<std::net::IpAddr>> {
    let ip = system::bin("ip");
    let read = |args: &[&str]| -> Result<String> {
        let mut command = Command::new(&ip);
        command.args(args);
        output_within(command, IP_READ_LIMIT).with_context(|| format!("ip {}", args.join(" ")))
    };
    let addrs = read(&["-j", "addr", "show"])?;
    let mut hops = Vec::new();
    for family in ["-4", "-6"] {
        let routes = read(&["-j", family, "route", "show", "table", "all", "default"])?;
        hops.extend(default_next_hops(&routes, &addrs)?);
    }
    Ok(hops)
}

/// The watcher's settings, or `None` when alerts should not block.
pub fn watch_conf_body(appliance: &Appliance) -> Option<String> {
    let ids = &appliance.services.ids;
    if ids.is_empty() || !ids.blocks_on_alert() {
        return None;
    }
    let conf = WatchConfig {
        severity: ids.block_severity(),
        seconds: ids.block_duration(),
        never_block: ids.never_block.clone(),
        protected: configured_peers(appliance),
    };
    toml::to_string_pretty(&conf).ok()
}

/// Follow the detector's alerts and block what they name, until killed.
///
/// This is the whole of the "prevention" half, and it deliberately does not live
/// in Suricata. Suricata's own IPS modes would make it a second verdict stage in
/// the forwarding path; instead an alert becomes a **source block in the eBPF
/// data plane** — the one place that already decides what passes. There is
/// still exactly one thing dropping packets, and `show firewall` still explains
/// every drop.
///
/// Every block it asks for carries a deadline, and the agent forgets all of them
/// when it restarts. A detector acting on a pattern match will sometimes be
/// wrong, so the question is not whether it produces a false positive but what a
/// false positive costs: here it costs one address an hour, not an outage
/// somebody has to find and undo.
pub fn watch() -> Result<()> {
    let raw = std::fs::read_to_string(WATCH_CONF)
        .with_context(|| format!("reading {WATCH_CONF} — is block-on-alert set?"))?;
    let ids: WatchConfig = toml::from_str(&raw).with_context(|| format!("parsing {WATCH_CONF}"))?;
    let ceiling = u64::from(ids.severity);
    let seconds = ids.seconds;
    eprintln!(
        "watching {SURICATA_UNIT} for alerts at severity <= {ceiling}; \
         blocking sources for {seconds}s"
    );
    // `--since now`: on start, act on what happens from here rather than
    // replaying every alert the journal still holds. Restarting the watcher must
    // not re-block yesterday's traffic.
    let mut child = Command::new(system::bin("journalctl"))
        .args(["-u", SURICATA_UNIT, "-f", "-o", "cat", "--since", "now"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .context("following the journal")?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("journalctl produced no output stream"))?;
    let reader = std::io::BufReader::new(stdout);
    let mut gate = BlockGate::new(ids).with_next_hops(Box::new(live_default_next_hops));
    // Read the routes before the first alert, so the gate knows the uplink's
    // gateway from the start (until it does, it does not block at all).
    gate.refresh_next_hops(std::time::Instant::now());
    for line in std::io::BufRead::lines(reader) {
        let line = line.context("reading the alert stream")?;
        let Some(alert) = parse_alert(&line) else {
            continue;
        };
        let target = match gate.decide(&alert, std::time::Instant::now()) {
            Verdict::Block(target) => target,
            Verdict::Skip(Some(reason)) => {
                eprintln!("not blocking after {:?}: {reason}", alert.signature);
                continue;
            }
            Verdict::Skip(None) => continue,
        };
        match crate::velstra::query(&format!("block {target} {seconds}")) {
            Ok(reply) => eprintln!(
                "blocked {} after {:?}: {}",
                target,
                alert.signature,
                reply.trim()
            ),
            Err(e) => {
                eprintln!("could not block {target}: {e:#}");
                // Forgotten, so the next alert from the same source tries again —
                // an agent that was briefly away must not mean that source goes
                // unblocked for the rest of the period.
                gate.forget(&target);
            }
        }
    }
    let _ = child.wait();
    anyhow::bail!("the alert stream ended")
}

/// How many new blocks the watcher asks for in any one minute. A real attack
/// comes from few sources; a flood that names a new one per packet is a forged
/// one, and every block it got would be an address the attacker chose.
const MAX_NEW_BLOCKS_PER_MINUTE: usize = 30;

/// What the watcher does with one alert.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Ask the data plane to block this address.
    Block(String),
    /// Leave it, saying why when the reason is worth a journal line.
    Skip(Option<String>),
}

/// The watcher's decision, apart from the journal it reads and the agent it
/// asks, so what it decides is what the tests decide.
struct BlockGate {
    conf: WatchConfig,
    /// What has already been asked for, and until when. A noisy signature fires
    /// many times a second, and re-asking would turn one attack into a second
    /// load problem on the box meant to be handling it.
    ///
    /// It **expires with the block itself** rather than being remembered
    /// forever. Otherwise a source an operator deliberately unblocked could
    /// never be blocked again while the watcher ran — and nothing would show
    /// why. A manual `clear ids block` is therefore a reprieve for the rest of
    /// the period, not a permanent exemption; `never-block` is how you make one
    /// permanent.
    asked: BTreeMap<String, std::time::Instant>,
    /// When each block of the last minute was asked for: the
    /// [`MAX_NEW_BLOCKS_PER_MINUTE`] ceiling.
    recent: std::collections::VecDeque<std::time::Instant>,
    /// Reads the live default-route next hops ([`default_next_hops`]), at
    /// most once per [`NEXT_HOP_TTL`], because a DHCP lease or a PPPoE redial
    /// moves the gateway while the watcher runs.
    next_hops: NextHopReader,
    /// The next hops of the last read that worked; `None` until one has. A
    /// read that fails keeps them: a moment without `ip` must not unprotect
    /// the uplink.
    gateways: Option<Vec<std::net::IpAddr>>,
    /// When the routes were last read, successfully or not.
    read_at: Option<std::time::Instant>,
}

type NextHopReader = Box<dyn FnMut() -> Result<Vec<std::net::IpAddr>>>;

impl BlockGate {
    fn new(conf: WatchConfig) -> Self {
        Self {
            conf,
            asked: BTreeMap::new(),
            recent: std::collections::VecDeque::new(),
            next_hops: Box::new(|| Ok(Vec::new())),
            gateways: None,
            read_at: None,
        }
    }

    /// Protect the default-route next hops `read` returns as well.
    fn with_next_hops(mut self, read: NextHopReader) -> Self {
        self.next_hops = read;
        self
    }

    /// Read the default-route next hops again, unless the last attempt (good
    /// or failed) is younger than [`NEXT_HOP_TTL`]. A failed read keeps what
    /// the last good one found.
    fn refresh_next_hops(&mut self, now: std::time::Instant) {
        if self
            .read_at
            .is_some_and(|at| now.saturating_duration_since(at) < NEXT_HOP_TTL)
        {
            return;
        }
        self.read_at = Some(now);
        match (self.next_hops)() {
            Ok(hops) => self.gateways = Some(hops),
            Err(e) => eprintln!("reading the default routes: {e:#}; keeping the last known"),
        }
    }

    fn decide(&mut self, alert: &IdsAlert, now: std::time::Instant) -> Verdict {
        let ceiling = u64::from(self.conf.severity);
        if alert.severity > ceiling || alert.severity == 0 {
            // Silently dropping an alert makes "the detector fired but nothing
            // happened" impossible to diagnose from the outside — which is
            // exactly the position this was in before the line existed.
            return Verdict::Skip(Some(format!(
                "severity {} is outside the ceiling of {ceiling}",
                alert.severity
            )));
        }
        // Which end to block is the whole difference between an intrusion and a
        // refused destination. An attack comes *from* a source; a forbidden
        // server name is something a client asked *for*, and the client did
        // nothing wrong. Blocking the server as a source is what stops it: its
        // answers never come back, so the connection cannot proceed and the next
        // attempt fails at the handshake.
        let target = if alert.sid >= SNI_SID_BASE {
            &alert.dest_ip
        } else {
            &alert.src_ip
        };
        if target.is_empty() {
            return Verdict::Skip(None);
        }
        if self.conf.is_never_blocked(target) {
            return Verdict::Skip(Some(format!("{target} is in never-block")));
        }
        // The source of an alert is whatever the packet claims. A peer the
        // configuration names is never blocked on that claim (§4.4).
        if self.conf.is_protected_peer(target) {
            return Verdict::Skip(Some(format!(
                "{target} is a peer or address of this appliance's own configuration"
            )));
        }
        self.asked.retain(|_, until| *until > now);
        if self.asked.contains_key(target) {
            return Verdict::Skip(None);
        }
        // A forged-source flood names a new address with every packet; a
        // ceiling on new blocks keeps it from filling the blocklist with
        // addresses the attacker chose. Not remembered as asked, so the same
        // source blocks once the minute has passed.
        let minute = std::time::Duration::from_secs(60);
        while self
            .recent
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= minute)
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= MAX_NEW_BLOCKS_PER_MINUTE {
            return Verdict::Skip(Some(format!(
                "{target}: {MAX_NEW_BLOCKS_PER_MINUTE} new blocks in the last minute already \
                 (a flood of forged sources must not fill the blocklist)"
            )));
        }
        // Only an address that would really be blocked gets this far, so the
        // routes are read for candidates alone, and at most once per TTL.
        // The gateway a DHCP or PPPoE uplink learned is in no configuration.
        self.refresh_next_hops(now);
        let until = now + std::time::Duration::from_secs(self.conf.seconds);
        let Some(gateways) = &self.gateways else {
            return Verdict::Skip(Some(format!(
                "{target}: the default routes could not be read yet, and a block could \
                 cut the uplink's own gateway"
            )));
        };
        if target
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| gateways.contains(&ip))
        {
            // Remembered like a block, so the same forged source costs
            // nothing more for the rest of the period.
            self.asked.insert(target.clone(), until);
            return Verdict::Skip(Some(format!(
                "{target} is a default-route next hop of this appliance"
            )));
        }
        self.recent.push_back(now);
        self.asked.insert(target.clone(), until);
        Verdict::Block(target.clone())
    }

    /// Forget a block the agent did not take, so the next alert tries again.
    fn forget(&mut self, target: &str) {
        self.asked.remove(target);
    }
}

/// One decoded EVE alert, reduced to what an operator reads in a list.
pub struct IdsAlert {
    pub timestamp: String,
    pub signature: String,
    pub severity: u64,
    pub src: String,
    pub dst: String,
    pub proto: String,
    /// The source address alone. Kept apart from the rendered `src` because a
    /// block takes an address, and re-splitting a display string to get one back
    /// is how a port ends up in a blocklist entry.
    pub src_ip: String,
    /// The destination address alone. An SNI refusal blocks *this* rather than
    /// the source: the client did nothing wrong, the server it asked for is what
    /// must not answer.
    pub dest_ip: String,
    /// The signature id, which is how a refusal made from `sni-block` is told
    /// apart from every other alert. Rules an operator wrote are their own; only
    /// ours occupy [`SNI_SID_BASE`] upward.
    pub sid: u64,
}

/// The most recent alerts, newest last, read back out of the journal.
///
/// Suricata's own status lines share the stream, so only well-formed EVE alert
/// objects are kept — a line that does not parse is skipped rather than shown as
/// a broken alert.
pub fn recent_alerts(limit: usize) -> Result<Vec<IdsAlert>> {
    // Ask for more lines than alerts wanted: the stream carries stats records and
    // Suricata's startup chatter too, so a 1:1 request would return almost none.
    let lines = (limit * 20).clamp(200, 20_000);
    let out = Command::new(system::bin("journalctl"))
        .args([
            "-u",
            SURICATA_UNIT,
            "-n",
            &lines.to_string(),
            "--no-pager",
            "-o",
            "cat",
        ])
        .output()
        .context("running journalctl")?;
    if !out.status.success() {
        anyhow::bail!(
            "journalctl exited {}: {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut alerts: Vec<IdsAlert> = text.lines().filter_map(parse_alert).collect();
    if alerts.len() > limit {
        alerts.drain(..alerts.len() - limit);
    }
    Ok(alerts)
}

/// Decode one EVE line into an alert, or `None` when it is not one.
fn parse_alert(line: &str) -> Option<IdsAlert> {
    let line = line.trim();
    if !line.starts_with('{') {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    if v.get("event_type")?.as_str()? != "alert" {
        return None;
    }
    let alert = v.get("alert")?;
    Some(IdsAlert {
        timestamp: v
            .get("timestamp")
            .and_then(|t| t.as_str())
            .unwrap_or("-")
            .to_string(),
        signature: alert
            .get("signature")
            .and_then(|s| s.as_str())
            .unwrap_or("(unnamed)")
            .to_string(),
        severity: alert.get("severity").and_then(|s| s.as_u64()).unwrap_or(0),
        src: endpoint(&v, "src_ip", "src_port"),
        dst: endpoint(&v, "dest_ip", "dest_port"),
        dest_ip: v
            .get("dest_ip")
            .and_then(|a| a.as_str())
            .unwrap_or("")
            .to_string(),
        sid: alert
            .get("signature_id")
            .and_then(|s| s.as_u64())
            .unwrap_or(0),
        src_ip: v
            .get("src_ip")
            .and_then(|a| a.as_str())
            .unwrap_or_default()
            .to_string(),
        proto: v
            .get("proto")
            .and_then(|p| p.as_str())
            .unwrap_or("-")
            .to_string(),
    })
}

/// `addr:port`, or the bare address for a protocol that has no ports.
fn endpoint(v: &serde_json::Value, addr_key: &str, port_key: &str) -> String {
    let addr = v.get(addr_key).and_then(|a| a.as_str()).unwrap_or("-");
    match v.get(port_key).and_then(|p| p.as_u64()) {
        Some(port) => format!("{addr}:{port}"),
        None => addr.to_string(),
    }
}

#[cfg(test)]
mod tests {

    /// A server name lands inside a quoted Suricata option. A quote or a
    /// semicolon in it would end that option and start another, so a name
    /// containing either is refused rather than escaped — it is not a name.
    #[test]
    fn a_server_name_cannot_break_out_of_the_rule() {
        assert!(sni_pattern("evil.example\"; sid:1; content:\"x").is_none());
        assert!(sni_pattern("a;b").is_none());
        assert!(sni_pattern("").is_none());
        assert_eq!(sni_pattern("Example.COM").as_deref(), Some("example.com"));
        // A leading dot is how an operator writes "and everything under it",
        // which `endswith` already means — accepted and stripped rather than
        // given a second meaning.
        assert_eq!(sni_pattern(".example.com").as_deref(), Some("example.com"));
    }

    /// Generated rules must occupy their own signature range: the watcher tells
    /// an SNI refusal from every other alert by that range alone, and a
    /// collision with a hand-written rule would make it block the wrong end.
    #[test]
    fn generated_rules_are_alerts_in_their_own_sid_range() {
        let ids = Ids {
            interfaces: vec!["eth0".into()],
            rules: vec!["alert tcp any any -> any any (msg:\"mine\"; sid:1000;)".into()],
            sni_block: vec!["example.com".into(), "cdn.example.net".into()],
            ..Default::default()
        };
        let body = rules_body(&ids).expect("no rules rendered");

        assert!(
            body.contains("sid:1000;"),
            "the operator's rule was dropped"
        );
        for (i, name) in ["example.com", "cdn.example.net"].iter().enumerate() {
            let sid = SNI_SID_BASE + i as u64;
            assert!(body.contains(&format!("sid:{sid};")), "{body}");
            assert!(body.contains(&format!("content:\"{name}\"")), "{body}");
        }
        // Alert, never drop: blocking is the data plane's job, and a second
        // enforcement point is what this design exists to avoid.
        assert!(!body.contains("drop tls"), "{body}");
        assert!(body.contains("tls.sni; content:"), "{body}");
        assert!(
            body.contains("endswith"),
            "a suffix match is what was meant"
        );
    }

    /// Which end gets blocked is the whole difference between an intrusion and
    /// a refused destination — the client asking for a forbidden name did
    /// nothing wrong.
    #[test]
    fn an_sni_alert_names_the_server_not_the_client() {
        let line = format!(
            r#"{{"event_type":"alert","timestamp":"t","src_ip":"10.0.0.5",
               "dest_ip":"203.0.113.9","proto":"TCP",
               "alert":{{"signature":"sentinel sni-block x","severity":1,
               "signature_id":{}}}}}"#,
            SNI_SID_BASE
        );
        let a = parse_alert(&line.replace('\n', " ")).expect("did not parse");
        assert_eq!(a.sid, SNI_SID_BASE);
        assert_eq!(a.dest_ip, "203.0.113.9");
        assert_eq!(a.src_ip, "10.0.0.5");
        assert!(a.sid >= SNI_SID_BASE, "not recognised as an SNI refusal");
    }
    use super::*;

    fn ids(rules: &[&str]) -> Ids {
        Ids {
            interfaces: vec!["eth1".into()],
            rules: rules.iter().map(|r| r.to_string()).collect(),
            ..Default::default()
        }
    }

    const RULE: &str =
        r#"alert icmp any any -> any any (msg:"test ping"; itype:8; sid:1000001; rev:1;)"#;

    /// A commit that touches nothing the watcher reads leaves it running: five
    /// restarts in ten seconds trip systemd's start limit and leave it failed.
    #[test]
    fn an_unrelated_commit_does_not_restart_a_running_watcher() {
        assert!(!watch_needs_restart(false, false, true));
        assert!(watch_needs_restart(true, false, true), "its file changed");
        assert!(
            watch_needs_restart(false, true, true),
            "the detector restarted"
        );
        assert!(
            watch_needs_restart(false, false, false),
            "it is not running"
        );
    }

    /// Nothing is rendered until an interface is watched: a config file for a
    /// detector with nothing to look at would start a unit that reads no packets.
    #[test]
    fn nothing_renders_until_an_interface_is_watched() {
        assert!(suricata_yaml_body(&Ids::default()).is_none());
        assert!(rules_body(&Ids::default()).is_none());
    }

    /// The default HOME_NET must reach the rendered config. Almost every rule is
    /// written as external → home, so an empty HOME_NET silently matches nothing
    /// and the whole ruleset goes quiet.
    #[test]
    fn home_net_defaults_to_the_private_ranges() {
        let body = suricata_yaml_body(&ids(&[RULE])).expect("configured");
        assert!(body.contains("10.0.0.0/8"), "got:\n{body}");
        assert!(body.contains("192.168.0.0/16"), "got:\n{body}");
        assert!(body.contains("100.64.0.0/10"), "got:\n{body}");
        assert!(
            body.contains(r#"EXTERNAL_NET: "!$HOME_NET""#),
            "got:\n{body}"
        );

        let mut custom = ids(&[RULE]);
        custom.home_net = vec!["203.0.113.0/24".into()];
        let body = suricata_yaml_body(&custom).expect("configured");
        assert!(
            body.contains(r#"HOME_NET: "[203.0.113.0/24]""#),
            "got:\n{body}"
        );
        // The default must not be merged in alongside an explicit one.
        assert!(!body.contains("10.0.0.0/8"), "got:\n{body}");
    }

    /// Alerts must land in the journal rather than a private log file — that is
    /// what gets them rotation and remote forwarding for free.
    #[test]
    fn eve_output_goes_to_syslog() {
        let body = suricata_yaml_body(&ids(&[RULE])).expect("configured");
        assert!(body.contains("filetype: syslog"), "got:\n{body}");
        assert!(body.contains("- alert:"), "got:\n{body}");
        // Not stdout: systemd gives a unit a socket there and Suricata opens its
        // output by path, so the whole eve-log output would fail to start.
        assert!(!body.contains("/dev/stdout"), "got:\n{body}");
    }

    /// Each watched interface needs its own fanout cluster: one shared id makes
    /// the kernel mix packets from different links into the same group, and the
    /// detector then reassembles flows that never belonged together.
    #[test]
    fn each_interface_gets_its_own_cluster() {
        let mut two = ids(&[RULE]);
        two.interfaces = vec!["eth1".into(), "eth2".into()];
        let body = suricata_yaml_body(&two).expect("configured");
        assert!(body.contains("- interface: eth1"), "got:\n{body}");
        assert!(body.contains("- interface: eth2"), "got:\n{body}");
        assert!(body.contains("cluster-id: 99"), "got:\n{body}");
        assert!(body.contains("cluster-id: 98"), "got:\n{body}");
        // No copy-mode anywhere: that is what would put the detector in the
        // forwarding path.
        assert!(!body.contains("copy-mode"), "got:\n{body}");
    }

    /// The rule file is referenced only when there is one, and the classification
    /// file always — a rule with a `classtype:` fails to load without it, which
    /// takes down the entire ruleset.
    #[test]
    fn rule_files_and_classification_are_wired() {
        let body = suricata_yaml_body(&ids(&[RULE])).expect("configured");
        assert!(body.contains("- suricata.rules"), "got:\n{body}");
        assert!(body.contains("classification-file:"), "got:\n{body}");
        assert!(body.contains("reference-config-file:"), "got:\n{body}");

        let mut only_sets = ids(&[]);
        only_sets.rulesets = vec!["/does/not/exist.rules".into()];
        let body = suricata_yaml_body(&only_sets).expect("configured");
        // No inline rules ⇒ the rendered file is not listed, and the missing
        // ruleset is skipped rather than left in to abort the load.
        assert!(!body.contains("- suricata.rules"), "got:\n{body}");
        assert!(!body.contains("/does/not/exist.rules"), "got:\n{body}");

        let rules = rules_body(&ids(&[RULE])).expect("configured");
        assert!(rules.contains("sid:1000001"), "got:\n{rules}");
    }

    /// `never-block` is the lockout guard, so it has to match as a prefix — an
    /// operator writes their management network, not every host in it. Getting
    /// this wrong is how a detector takes away the way in to fix it.
    #[test]
    fn never_block_protects_a_whole_prefix() {
        let mut guarded = ids(&[RULE]);
        guarded.block_on_alert = Some(true);
        guarded.never_block = vec!["10.9.0.0/16".into(), "203.0.113.7".into()];
        assert!(guarded.is_never_blocked("10.9.4.11"), "inside the prefix");
        assert!(guarded.is_never_blocked("10.9.0.0"), "the network address");
        assert!(
            guarded.is_never_blocked("203.0.113.7"),
            "a bare address is a /32"
        );
        assert!(
            !guarded.is_never_blocked("10.10.4.11"),
            "outside the prefix"
        );
        assert!(
            !guarded.is_never_blocked("203.0.113.8"),
            "a neighbour is not it"
        );

        // Something that is not an address at all must not reach the data plane
        // as a block: it cannot be matched against the guard either way.
        assert!(guarded.is_never_blocked("not-an-address"));

        // With nothing declared, nothing is protected — that is the state the
        // commit warns about rather than silently inventing a safe default.
        assert!(!ids(&[RULE]).is_never_blocked("10.9.4.11"));
    }

    /// The watcher's settings are rendered, not read from the saved config: a
    /// `commit` applies before a `save` writes, and `commit` without `save` never
    /// writes at all — so a watcher reading the saved file would enforce the
    /// *previous* never-block. That is the one setting that must never lag.
    #[test]
    fn the_watcher_config_is_rendered_from_what_was_applied() {
        // Nothing rendered while alerts only detect.
        let mut appliance = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        appliance.services.ids = ids(&[RULE]);
        assert!(watch_conf_body(&appliance).is_none());

        let mut blocking = ids(&[RULE]);
        blocking.block_on_alert = Some(true);
        blocking.never_block = vec!["10.9.0.0/16".into()];
        appliance.services.ids = blocking;
        let body = watch_conf_body(&appliance).expect("blocking");
        let parsed: WatchConfig = toml::from_str(&body).expect("round-trips");
        assert_eq!(parsed.severity, 1);
        assert_eq!(parsed.seconds, 3600);
        // The guard must survive the round trip intact and keep matching as a
        // prefix on the other side.
        assert!(parsed.is_never_blocked("10.9.4.11"));
        assert!(!parsed.is_never_blocked("10.10.4.11"));
    }

    /// The numbers that decide what an automatic block costs. Severity counts
    /// **down** in Suricata, so the default has to be the most severe only.
    #[test]
    fn automatic_blocking_defaults_to_the_narrowest_useful_setting() {
        let plain = ids(&[RULE]);
        assert!(!plain.blocks_on_alert(), "acting on alerts is opt-in");
        assert_eq!(
            plain.block_severity(),
            1,
            "only what the ruleset calls critical"
        );
        assert_eq!(plain.block_duration(), 3600);
    }

    /// An EVE alert is decoded; Suricata's own status lines and its stats records
    /// share the stream and must not appear as alerts.
    #[test]
    fn only_eve_alert_records_are_decoded() {
        let alert = r#"{"timestamp":"2026-07-26T10:00:00.000000+0000","event_type":"alert","src_ip":"198.51.100.7","src_port":1234,"dest_ip":"10.0.0.5","dest_port":80,"proto":"TCP","alert":{"signature":"test ping","severity":2}}"#;
        let decoded = parse_alert(alert).expect("an alert");
        assert_eq!(decoded.signature, "test ping");
        assert_eq!(decoded.severity, 2);
        assert_eq!(decoded.src, "198.51.100.7:1234");
        assert_eq!(decoded.dst, "10.0.0.5:80");

        assert!(parse_alert(r#"{"event_type":"stats","stats":{}}"#).is_none());
        assert!(parse_alert("26/7/2026 -- 10:00:00 - <Notice> - Suricata 8.0.3").is_none());
        assert!(parse_alert("{not json").is_none());

        // ICMP has no ports; the endpoint must degrade to the bare address rather
        // than printing a port that was never there.
        let icmp = r#"{"timestamp":"t","event_type":"alert","src_ip":"10.0.0.1","dest_ip":"10.0.0.2","proto":"ICMP","alert":{"signature":"ping","severity":3}}"#;
        let decoded = parse_alert(icmp).expect("an alert");
        assert_eq!(decoded.src, "10.0.0.1");
        assert_eq!(decoded.dst, "10.0.0.2");
    }

    /// An alert whose source address is a forged one.
    fn alert_from(src: &str) -> IdsAlert {
        IdsAlert {
            timestamp: "t".into(),
            signature: "forged".into(),
            severity: 1,
            src: src.into(),
            dst: "10.0.0.5".into(),
            proto: "UDP".into(),
            src_ip: src.into(),
            dest_ip: "10.0.0.5".into(),
            sid: 1,
        }
    }

    /// The gate the watcher runs, built from the configuration file apply
    /// renders for it — the path that ships.
    fn rendered_gate(appliance: &Appliance) -> BlockGate {
        let body = watch_conf_body(appliance).expect("blocking is on");
        BlockGate::new(toml::from_str(&body).expect("round-trips"))
    }

    /// Audit 2026-11-27 §4.4: an alert's source address is whatever the packet
    /// says, so an attacker who can get one alert through can name any address
    /// as its source. Blocking a configured peer — the default gateway, a DNS
    /// upstream, a BGP neighbour, the HA pair, an AAA server, the box itself —
    /// is an outage the attacker chose. Those are protected without anybody
    /// having to list them in never-block; everything else still blocks.
    #[test]
    fn an_alert_cannot_block_a_peer_the_configuration_names() {
        let appliance = Appliance::from_toml(
            r#"
[system]
hostname = "fw"
[system.config-sync]
peer = ["10.0.0.2"]
secret = "67d0a04c9e6010954873106342dc89c03a00430a29f5eb5295e33894d03ab07d"
[[system.aaa.radius]]
server = "10.0.0.9"
secret = "radius-secret"
[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[[interface]]
name = "eth1"
zone = "wan"
address = "198.51.100.2/24"
[zone.lan]
[zone.wan]
[[protocols.static]]
prefix = "0.0.0.0/0"
via = "198.51.100.1"
[protocols.bgp]
local-as = 65001
router-id = "10.0.0.1"
[[protocols.bgp.neighbor]]
address = "192.0.2.9"
remote-as = 65002
[services.dns]
upstream = ["9.9.9.9", "2620:fe::fe"]
[services.ids]
interface = ["eth1"]
rule = ["alert ip any any -> any any (msg:\"x\"; sid:1; rev:1;)"]
block-on-alert = true
never-block = ["10.9.0.0/16"]
"#,
        )
        .expect("the configuration parses");
        let mut gate = rendered_gate(&appliance);
        let now = std::time::Instant::now();
        for peer in [
            "198.51.100.1", // the default gateway
            "9.9.9.9",      // a DNS upstream
            "2620:fe::fe",
            "192.0.2.9", // a BGP neighbour
            "10.0.0.2",  // the config-sync peer
            "10.0.0.9",  // the RADIUS server
            "10.0.0.1",  // the box itself
            "198.51.100.2",
            "10.9.4.4", // and never-block still holds
        ] {
            assert!(
                matches!(gate.decide(&alert_from(peer), now), Verdict::Skip(_)),
                "{peer} was blocked"
            );
        }
        // A protected peer is a host, never its network.
        for outsider in ["198.51.100.77", "203.0.113.50", "10.0.0.77"] {
            assert_eq!(
                gate.decide(&alert_from(outsider), now),
                Verdict::Block(outsider.into())
            );
        }
    }

    /// A forged-source flood names a new address with every packet. Without a
    /// ceiling every one becomes a block, and the blocklist fills with
    /// addresses the attacker picked. The watcher takes a bounded number of new
    /// blocks a minute and says when it stops.
    #[test]
    fn a_forged_source_flood_cannot_fill_the_blocklist() {
        let mut appliance = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        appliance.services.ids = ids(&[RULE]);
        appliance.services.ids.block_on_alert = Some(true);
        let mut gate = rendered_gate(&appliance);
        let start = std::time::Instant::now();
        let blocked = (0..200u32)
            .filter(|n| {
                let src = format!("203.0.{}.{}", n / 250, n % 250 + 1);
                matches!(gate.decide(&alert_from(&src), start), Verdict::Block(_))
            })
            .count();
        assert_eq!(blocked, MAX_NEW_BLOCKS_PER_MINUTE);
        // The ceiling is a rate, not a lifetime cap.
        let later = start + std::time::Duration::from_secs(61);
        assert_eq!(
            gate.decide(&alert_from("198.51.100.200"), later),
            Verdict::Block("198.51.100.200".into())
        );
    }

    /// The routes the kernel holds, as `ip -j route show` prints them: a DHCP
    /// gateway, an ECMP pair, IPv4 via an IPv6 next hop, and a PPPoE default
    /// with no gateway at all.
    #[test]
    fn default_next_hops_come_from_the_live_routes() {
        let routes = r#"[
            {"dst":"default","gateway":"192.0.2.1","dev":"eth1","protocol":"dhcp"},
            {"dst":"default","table":"wan2","nexthops":[
                {"gateway":"198.51.100.1","dev":"eth2"},{"gateway":"198.51.100.9","dev":"eth3"}]},
            {"dst":"default","via":{"family":"inet6","host":"fe80::1"},"dev":"eth4"},
            {"dst":"default","dev":"ppp0","scope":"link"},
            {"dst":"default","dev":"wg0","scope":"link"}
        ]"#;
        let addrs = r#"[
            {"ifname":"ppp0","addr_info":[{"family":"inet","local":"100.64.7.2","address":"100.64.0.1","prefixlen":32}]},
            {"ifname":"wg0","addr_info":[{"family":"inet","local":"10.8.0.1","prefixlen":24}]},
            {"ifname":"eth9","addr_info":[{"family":"inet","local":"10.0.0.1","address":"10.0.0.2","prefixlen":32}]}
        ]"#;
        let hops: Vec<String> = default_next_hops(routes, addrs)
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            hops,
            [
                "100.64.0.1",
                "192.0.2.1",
                "198.51.100.1",
                "198.51.100.9",
                "fe80::1"
            ]
        );
        assert!(default_next_hops("not json", "[]").is_err());
        assert!(default_next_hops("[]", "[]").unwrap().is_empty());
    }

    /// A gate whose next-hop reader answers from `answers` in turn (then
    /// keeps failing), and a counter of how often it was asked.
    fn gate_with_reads(
        answers: Vec<Result<Vec<std::net::IpAddr>>>,
    ) -> (BlockGate, std::rc::Rc<std::cell::Cell<usize>>) {
        let mut appliance = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        appliance.services.ids = ids(&[RULE]);
        appliance.services.ids.block_on_alert = Some(true);
        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let counter = reads.clone();
        let mut answers = std::collections::VecDeque::from(answers);
        let gate = rendered_gate(&appliance).with_next_hops(Box::new(move || {
            counter.set(counter.get() + 1);
            answers
                .pop_front()
                .unwrap_or_else(|| Err(anyhow::anyhow!("ip failed")))
        }));
        (gate, reads)
    }

    fn gateway() -> Vec<std::net::IpAddr> {
        vec!["203.0.113.1".parse().unwrap()]
    }

    /// Audit of 1.0.4, P2-3: on a DHCP or PPPoE uplink the default gateway is
    /// in no configuration, only in the routing table, so a forged alert could
    /// blackhole the uplink for an hour. The live next hops are protected, and
    /// the skip is remembered like a block, so the same forged source does
    /// not cost another read.
    #[test]
    fn an_alert_cannot_block_a_live_default_gateway() {
        let (mut gate, reads) = gate_with_reads(vec![Ok(gateway())]);
        let now = std::time::Instant::now();
        assert!(matches!(
            gate.decide(&alert_from("203.0.113.1"), now),
            Verdict::Skip(Some(reason)) if reason.contains("default-route next hop")
        ));
        assert_eq!(
            gate.decide(&alert_from("203.0.113.1"), now),
            Verdict::Skip(None)
        );
        assert_eq!(
            gate.decide(&alert_from("203.0.113.7"), now),
            Verdict::Block("203.0.113.7".into())
        );
        assert_eq!(reads.get(), 1);
    }

    /// A flood of alerts must not become a flood of `ip` processes: the next
    /// hops are read at most once per [`NEXT_HOP_TTL`], only for an address
    /// that would really be blocked, and a failed read keeps the last good one.
    #[test]
    fn a_flood_of_alerts_reads_the_routes_once_per_ttl() {
        let (mut gate, reads) = gate_with_reads(vec![Ok(gateway())]);
        let start = std::time::Instant::now();
        for n in 0..500u32 {
            let src = format!("198.18.{}.{}", n / 250, n % 250 + 1);
            gate.decide(&alert_from(&src), start);
            gate.decide(&alert_from("203.0.113.1"), start);
        }
        assert_eq!(reads.get(), 1, "one read for the whole flood");
        // Past the TTL the next candidate block reads again; this read fails,
        // and the gateway read before stays protected.
        // (After the gateway's remembered skip has expired, so it is asked again.)
        let later = start + std::time::Duration::from_secs(gate.conf.seconds) + NEXT_HOP_TTL;
        assert!(matches!(
            gate.decide(&alert_from("203.0.113.1"), later),
            Verdict::Skip(Some(reason)) if reason.contains("default-route next hop")
        ));
        assert_eq!(reads.get(), 2);
    }

    /// Never read successfully, the gate knows no gateway, and blocking then
    /// could cut the uplink: it refuses to block until a read works, and it
    /// retries at most once per TTL.
    #[test]
    fn no_block_before_the_routes_were_ever_read() {
        let (mut gate, reads) =
            gate_with_reads(vec![Err(anyhow::anyhow!("ip failed")), Ok(gateway())]);
        let now = std::time::Instant::now();
        for src in ["198.18.0.1", "198.18.0.2", "203.0.113.1"] {
            assert!(matches!(
                gate.decide(&alert_from(src), now),
                Verdict::Skip(Some(reason)) if reason.contains("could not be read")
            ));
        }
        assert_eq!(reads.get(), 1);
        let later = now + NEXT_HOP_TTL;
        assert_eq!(
            gate.decide(&alert_from("198.18.0.1"), later),
            Verdict::Block("198.18.0.1".into())
        );
        assert_eq!(reads.get(), 2);
    }

    /// The watcher primes the next hops before it reads its first alert.
    #[test]
    fn the_watcher_primes_the_next_hops_before_the_first_alert() {
        let (mut gate, reads) = gate_with_reads(vec![Ok(gateway())]);
        let now = std::time::Instant::now();
        gate.refresh_next_hops(now);
        assert_eq!(reads.get(), 1);
        assert_eq!(
            gate.decide(&alert_from("198.18.0.9"), now),
            Verdict::Block("198.18.0.9".into())
        );
        assert_eq!(reads.get(), 1);
    }

    /// A hung `ip` must not hang the alert loop: the read is killed and
    /// reported after its limit.
    #[test]
    fn a_route_read_that_hangs_is_cut_off() {
        let started = std::time::Instant::now();
        let mut command = Command::new("sleep");
        command.arg("30");
        let error = output_within(command, std::time::Duration::from_millis(200)).unwrap_err();
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let mut command = Command::new("echo");
        command.arg("[]");
        assert_eq!(
            output_within(command, std::time::Duration::from_secs(5)).unwrap(),
            "[]\n"
        );
    }
}
