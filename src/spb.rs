//! Shortest Path Bridging (`protocols spb`, IEEE 802.1aq / RFC 6329): the
//! checks a configuration has to pass before it reaches the routing daemon.
//!
//! The daemon validates its `[spb]` table at load and refuses the whole file
//! when one rule is broken — and a refused file at reload is a routing daemon
//! that keeps running the old configuration, or one that does not start at
//! boot. So every rule the daemon applies is applied here first, with the CLI
//! path in the message instead of the daemon's TOML key. The rules mirror
//! `wren-config`'s `Spb::resolve` and `Config::spb_settings` one for one. This
//! crate cannot link the daemon's parser, so the unit tests pin the rendered
//! text, and the `spb` VM check runs `wren check` (and the agent's `velstra
//! validate`) on the tables every bridge was given.
//!
//! One rule is the appliance's own: the System ID. The daemon requires it; the
//! appliance derives it, when it is not set, from the SPB port whose name
//! sorts first — its `mac` if one is configured, else its `hw-id`, the NIC's
//! own address. Both are part of the configuration, so the derived value is
//! the same at commit, at boot and in every rendering, and it does not move
//! when the kernel names the NICs in a different order.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::config::{Appliance, AutoOr, Spb};

/// The largest configurable SPB link metric: `2^24 - 1` means "do not use this
/// link" (RFC 6329 §15.1) and is reserved for that.
pub(crate) const MAX_METRIC: u32 = 0x00ff_fffe;
/// The default SPB link metric of a port.
pub(crate) const DEFAULT_METRIC: u32 = 10;
/// The default bridge priority (IEEE 802.1Q).
pub(crate) const DEFAULT_BRIDGE_PRIORITY: u16 = 0x8000;
/// The default Hello interval, seconds.
pub(crate) const DEFAULT_HELLO_INTERVAL: u16 = 10;
/// The default Holding Time multiplier.
pub(crate) const DEFAULT_HELLO_MULTIPLIER: u16 = 3;
/// The default bound on LSPs from other bridges.
pub(crate) const DEFAULT_MAX_LSPS: u32 = 4096;
/// The range `max-lsps` may be set in.
const MAX_LSPS: std::ops::RangeInclusive<u32> = 64..=32768;
/// The most VIDs one SPB instance carries: its SPB-Inst sub-TLV cannot be split.
const MAX_BVIDS: usize = 29;
/// The most ports: a port's circuit ID is one byte and zero is not used.
const MAX_INTERFACES: usize = 254;
/// The longest Linux interface name.
const MAX_IFNAME: usize = 15;
/// The I-SID reserved for SPBM control traffic (RFC 6329 §4.4, erratum 3503).
const RESERVED_ISID: u32 = 0x0000_00ff;
/// The largest I-SID (24 bits).
const MAX_ISID: u32 = 0x00ff_ffff;
/// The largest SPSourceID (20 bits).
const MAX_SP_SOURCE_ID: u32 = 0x000f_ffff;
/// The highest ECT algorithm index (`00-80-C2-10`).
const MAX_ECT: u8 = 16;
/// The longest text password: it travels in one TLV.
const MAX_TEXT_KEY: usize = 254;
/// The authentication schemes the daemon knows.
pub(crate) const AUTH_TYPES: [&str; 4] = ["none", "text", "hmac-md5", "hmac-sha256"];
/// The two kinds of VID.
pub(crate) const MODES: [&str; 2] = ["spbm", "spbv"];

/// What is missing when neither `system-id` nor the first port names one.
pub(crate) const NO_SYSTEM_ID: &str = "protocols spb: the bridge needs a System ID (its nodal \
     B-MAC) — set `protocols spb system-id <mac>`, or give the first SPB interface a `hw-id` (its \
     NIC's MAC) to derive it from";

/// Parse a MAC the way the daemon does: twelve hex digits once every `:`, `-`
/// and `.` is dropped, so `02:00:5e:00:00:01`, `02-00-…` and `0200.5e00.0001`
/// are one address.
pub(crate) fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let hex: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, byte) in mac.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(mac)
}

/// Whether `text` is an area address the daemon parses: 1–13 bytes of hex,
/// dots ignored.
fn area_ok(text: &str) -> bool {
    let hex: String = text.chars().filter(|c| *c != '.').collect();
    !hex.is_empty()
        && hex.len() <= 26
        && hex.len().is_multiple_of(2)
        && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// The System ID the daemon is given, as written: `system-id` if set, else the
/// `mac`, else the `hw-id`, of the SPB port whose name sorts first. `None`
/// when none of the three is there — [`validate`] says what to set.
///
/// By name rather than by position, so the identity does not move when the
/// ports are listed in another order; [`warnings`] says that it still moves
/// with that port, and how to pin it.
pub(crate) fn system_id(a: &Appliance) -> Option<String> {
    let spb = a.protocols.spb.as_ref()?;
    if let Some(id) = &spb.system_id {
        return Some(id.clone());
    }
    let link = identity_port(a, spb)?;
    link.mac.clone().or_else(|| link.hw_id.clone())
}

/// The SPB port a derived System ID comes from.
fn identity_port<'a>(a: &'a Appliance, spb: &Spb) -> Option<&'a crate::config::Interface> {
    let first = spb.interfaces.iter().map(|p| p.name.as_str()).min()?;
    a.interfaces.iter().find(|i| i.name == first)
}

/// A derived System ID is this bridge's identity in the region, and it
/// changes with the port it comes from: deleting that port, renaming it or
/// giving it another address makes every other bridge see a new one. Said at
/// every commit until it is pinned.
///
/// Then what [`crate::spb_region::warnings`] has to say about the SPVIDs.
pub(crate) fn warnings(a: &Appliance) -> Vec<String> {
    let Some(spb) = &a.protocols.spb else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if spb.system_id.is_none()
        && let (Some(id), Some(port)) = (system_id(a), identity_port(a, spb))
    {
        out.push(format!(
            "protocols spb: the System ID {id} is derived from {}'s address and changes with that \
             port — the region would then see a new bridge; `set protocols spb system-id {id}` \
             pins it",
            port.name
        ));
    }
    out.extend(crate::spb_region::warnings(
        spb,
        daemon_features().as_deref(),
    ));
    out
}

/// Refuse a `protocols spb` the routing daemon would refuse, and the few
/// combinations the appliance cannot run. Part of `Appliance::validate`
/// through `fieldcheck`, so a saved configuration a later image judges broken
/// boots with SPB off rather than not at all.
pub(crate) fn validate(a: &Appliance) -> Result<()> {
    let Some(spb) = &a.protocols.spb else {
        return Ok(());
    };
    let daemon = daemon_features();
    refuse_unsupported(daemon.as_deref())?;
    crate::spb_region::refuse_unsupported(spb, daemon.as_deref())?;
    refuse_shared_identity(a)?;
    let system_id = check_system_id(a, spb)?;
    check_globals(spb)?;
    check_auth(spb)?;
    check_interfaces(a, spb)?;
    let modes = check_bvids(spb)?;
    if modes.values().any(|m| *m == "spbm") {
        let derived = (u32::from(system_id[3] & 0x0f) << 16)
            | (u32::from(system_id[4]) << 8)
            | u32::from(system_id[5]);
        if spb.sp_source_id.is_none() && derived == 0 {
            bail!(
                "protocols spb: an SPBM B-VID needs a non-zero sp-source-id, and the low 20 bits \
                 of the system-id are zero — set `protocols spb sp-source-id <1-1048575|auto>`"
            );
        }
    }
    crate::spb_region::validate(spb)?;
    check_services(spb, &modes)?;
    check_spbv_macs(spb, &modes)?;
    crate::spb_dataplane::validate(a, spb)
}

/// What the image's wrapper says the routing daemon it ships supports, as
/// space-separated words (`routing spb spb-region`). The appliance image sets
/// it from the pinned daemon's source; off the appliance it is unset.
const DAEMON_FEATURES: &str = "SENTINEL_WREN_FEATURES";

/// A feature list: the one compiled in, else the wrapper's, else none.
///
/// The image's build compiles the pinned daemon's and agent's lists into the
/// binary (`SENTINEL_BUILD_*_FEATURES`), so a sentinel started without its
/// wrapper — by hand, from the unwrapped store path — still refuses what the
/// image cannot run. The wrapper sets the same lists at run time, for a build
/// that did not compile them in. With neither (a developer build, the unit
/// tests, the console harness) nothing is known and nothing is refused: that
/// is the build that runs against a stand-in daemon and agent, and refusing
/// there would refuse the very sections it exists to exercise.
pub(crate) fn features(compiled: Option<&'static str>, wrapper: &str) -> Option<String> {
    compiled
        .map(str::to_owned)
        .or_else(|| std::env::var(wrapper).ok())
}

/// The feature list of the routing daemon this image ships.
fn daemon_features() -> Option<String> {
    features(option_env!("SENTINEL_BUILD_WREN_FEATURES"), DAEMON_FEATURES)
}

/// Refuse SPB when the routing daemon this image ships does not know `[spb]`.
///
/// The daemon refuses a table it does not know, and refuses the whole file
/// with it: an SPB line committed on such an image would take every routing
/// protocol down at the next reload. `features` is the wrapper's list; `None`
/// (no wrapper: an off-box build, a test) knows nothing and refuses nothing,
/// the same stance the data plane's validator takes off the appliance.
fn refuse_unsupported(features: Option<&str>) -> Result<()> {
    match features {
        Some(list) if !list.split_whitespace().any(|w| w == "spb") => bail!(
            "protocols spb: the routing daemon in this image does not support shortest path \
             bridging yet; an image with a newer wren is needed"
        ),
        _ => Ok(()),
    }
}

/// A bridge is known to its region by its System ID, and two bridges with one
/// System ID corrupt each other's database. An HA pair and config-sync peers
/// receive this member's `protocols` as written — an explicit `system-id`, or
/// the interface whose address it is derived from — so neither may carry SPB
/// until per-member SPB identity exists.
fn refuse_shared_identity(a: &Appliance) -> Result<()> {
    if a.system.ha.as_ref().is_some_and(|h| h.enabled) {
        bail!(
            "protocols spb: not supported on an HA pair yet — both members would announce the \
             same bridge System ID, and an SPB region cannot hold two bridges with one identity"
        );
    }
    if !a.system.config_sync.peers.is_empty() {
        bail!(
            "protocols spb: not supported with config-sync peers yet — every peer would receive \
             this bridge's System ID, and an SPB region cannot hold two bridges with one identity"
        );
    }
    Ok(())
}

fn check_system_id(a: &Appliance, spb: &Spb) -> Result<[u8; 6]> {
    let Some(text) = system_id(a) else {
        bail!("{NO_SYSTEM_ID}");
    };
    let what = if spb.system_id.is_some() {
        "protocols spb system-id".to_string()
    } else {
        format!(
            "the system-id derived from interface {:?}",
            spb.interfaces.first().map_or("", |i| i.name.as_str())
        )
    };
    let Some(mac) = parse_mac(&text) else {
        bail!("{what} {text:?}: must be 12 hex digits, e.g. 0200.5e00.0001");
    };
    if mac == [0; 6] {
        bail!("{what} {text:?}: must not be zero");
    }
    if mac[0] & 0x01 != 0 {
        bail!("{what} {text:?}: is a group MAC; a bridge's nodal B-MAC must be unicast");
    }
    Ok(mac)
}

fn check_globals(spb: &Spb) -> Result<()> {
    if let Some(AutoOr::Value(id)) = spb.sp_source_id {
        if id == 0 {
            bail!(
                "protocols spb sp-source-id 0 means \"not yet allocated\" (RFC 6329 §4.4); \
                 use 1–1048575"
            );
        }
        if id > MAX_SP_SOURCE_ID {
            bail!("protocols spb sp-source-id {id} does not fit 20 bits (1–1048575)");
        }
    }
    let mt_id = spb.mt_id.unwrap_or(0);
    if mt_id > 0x0fff {
        bail!("protocols spb mt-id {mt_id} is out of range (0–4095)");
    }
    if (1..=4).contains(&mt_id) || mt_id == 0x0fff {
        bail!(
            "protocols spb mt-id {mt_id} is reserved (1–4 are the IP topologies, 4095 is \
             reserved; RFC 5120)"
        );
    }
    let priority = spb.bridge_priority.unwrap_or(DEFAULT_BRIDGE_PRIORITY);
    if priority & 0x0fff != 0 {
        bail!(
            "protocols spb bridge-priority {priority} must be a multiple of 4096 (IEEE 802.1Q: \
             the low 12 bits belong to the system ID extension)"
        );
    }
    let max_lsps = spb.max_lsps.unwrap_or(DEFAULT_MAX_LSPS);
    if !MAX_LSPS.contains(&max_lsps) {
        bail!(
            "protocols spb max-lsps {max_lsps} is out of range ({}–{})",
            MAX_LSPS.start(),
            MAX_LSPS.end()
        );
    }
    if let Some(area) = &spb.area
        && !area_ok(area)
    {
        bail!("protocols spb area {area:?}: 1 to 13 bytes of hex, e.g. 00 or 49.0001");
    }
    let interval = spb.hello_interval.unwrap_or(DEFAULT_HELLO_INTERVAL);
    let multiplier = spb.hello_multiplier.unwrap_or(DEFAULT_HELLO_MULTIPLIER);
    if interval == 0 {
        bail!("protocols spb hello-interval must be at least 1 second");
    }
    if !(2..=100).contains(&multiplier) {
        bail!("protocols spb hello-multiplier {multiplier} is out of range (2–100)");
    }
    if u32::from(interval) * u32::from(multiplier) > u32::from(u16::MAX) {
        bail!(
            "protocols spb hello-interval {interval} × hello-multiplier {multiplier} exceeds \
             the 16-bit holding time"
        );
    }
    Ok(())
}

fn check_auth(spb: &Spb) -> Result<()> {
    let key = spb.auth_key.as_deref().unwrap_or("");
    match spb.auth_type.as_deref() {
        None | Some("none") => {
            if spb.auth_key.is_some() {
                bail!(
                    "protocols spb auth-key is set but auth-type is not — set `protocols spb \
                     auth-type hmac-sha256` (or text, hmac-md5)"
                );
            }
        }
        Some(kind @ ("text" | "hmac-md5" | "hmac-sha256")) => {
            if key.is_empty() {
                bail!("protocols spb auth-type {kind} requires a non-empty auth-key");
            }
            if kind == "text" && key.len() > MAX_TEXT_KEY {
                bail!("protocols spb auth-key: a text password is at most {MAX_TEXT_KEY} bytes");
            }
        }
        Some(other) => bail!(
            "protocols spb auth-type {other:?}: expected one of {}",
            AUTH_TYPES.join(", ")
        ),
    }
    Ok(())
}

fn check_interfaces(a: &Appliance, spb: &Spb) -> Result<()> {
    if spb.interfaces.is_empty() {
        bail!("protocols spb: no interface — add `protocols spb interface <if>`");
    }
    if spb.interfaces.len() > MAX_INTERFACES {
        bail!("protocols spb: at most {MAX_INTERFACES} interfaces");
    }
    let isis: BTreeSet<&str> = a
        .protocols
        .isis
        .iter()
        .flat_map(|i| i.interfaces.iter().map(String::as_str))
        .collect();
    let mut names = BTreeSet::new();
    let mut port_numbers: BTreeMap<u16, &str> = BTreeMap::new();
    for (position, port) in spb.interfaces.iter().enumerate() {
        let name = port.name.as_str();
        if name.is_empty() || name.len() > MAX_IFNAME {
            bail!("protocols spb interface {name:?}: a name of 1–{MAX_IFNAME} characters");
        }
        if !names.insert(name) {
            bail!("protocols spb interface {name:?} is listed twice");
        }
        if !a.interfaces.iter().any(|i| i.name == name) {
            bail!(
                "protocols spb interface {name:?}: not a declared interface — add `interface \
                 {name}` first"
            );
        }
        if isis.contains(name) {
            bail!(
                "protocols spb interface {name:?} is also a protocols isis interface; SPB needs \
                 ports of its own (both instances would read each other's PDUs)"
            );
        }
        let metric = port.metric.unwrap_or(DEFAULT_METRIC);
        if !(1..=MAX_METRIC).contains(&metric) {
            bail!(
                "protocols spb interface {name} metric {metric} is out of range (1–{MAX_METRIC}; \
                 16777215 is reserved for \"do not use\")"
            );
        }
        let port_id = port.port_id.unwrap_or(0x8000 | (position as u16 + 1));
        let number = port_id & 0x0fff;
        if number == 0 {
            bail!(
                "protocols spb interface {name} port-id {port_id}: the port number (its low 12 \
                 bits) must not be 0"
            );
        }
        if let Some(other) = port_numbers.insert(number, name) {
            bail!(
                "protocols spb interfaces {other} and {name} share port number {number} (the low \
                 12 bits of port-id)"
            );
        }
    }
    Ok(())
}

/// Check the VIDs; returns each configured VID's mode.
fn check_bvids(spb: &Spb) -> Result<BTreeMap<u16, &'static str>> {
    if spb.bvids.is_empty() {
        bail!("protocols spb: no VID — add `protocols spb bvid <1-4094> mode spbm` (or spbv)");
    }
    if spb.bvids.len() > MAX_BVIDS {
        bail!("protocols spb: at most {MAX_BVIDS} VIDs in one SPB instance");
    }
    let mut used: BTreeMap<u16, String> = BTreeMap::new();
    let mut claim = |vid: u16, what: String| -> Result<()> {
        if let Some(previous) = used.insert(vid, what.clone()) {
            bail!("protocols spb: VID {vid} is used twice, by {previous} and by {what}");
        }
        Ok(())
    };
    let mut modes = BTreeMap::new();
    for b in &spb.bvids {
        let vid = b.vid;
        if !(1..=4094).contains(&vid) {
            bail!("protocols spb bvid {vid}: not a usable VID (1–4094)");
        }
        if modes.contains_key(&vid) {
            bail!("protocols spb bvid {vid} is listed twice");
        }
        claim(vid, format!("bvid {vid}"))?;
        let mode = match b.mode.as_deref() {
            Some("spbm") => "spbm",
            Some("spbv") => "spbv",
            Some(other) => bail!("protocols spb bvid {vid} mode {other:?}: expected spbm or spbv"),
            None => bail!("protocols spb bvid {vid}: mode is required (spbm or spbv)"),
        };
        let ect = b.ect.unwrap_or(1);
        if !(1..=MAX_ECT).contains(&ect) {
            bail!(
                "protocols spb bvid {vid} ect {ect} is out of range (1–16, ECT algorithm \
                 00-80-C2-01 to 00-80-C2-10)"
            );
        }
        match (mode, b.spvid) {
            ("spbm", Some(_)) => {
                bail!("protocols spb bvid {vid}: spvid is only for mode spbv")
            }
            ("spbv", None) => bail!(
                "protocols spb bvid {vid}: mode spbv needs this bridge's spvid (a VID, or auto)"
            ),
            ("spbv", Some(AutoOr::Value(spvid))) => {
                if !(1..=4094).contains(&spvid) {
                    bail!("protocols spb bvid {vid} spvid {spvid}: not a usable VID (1–4094)");
                }
                claim(spvid, format!("the spvid of bvid {vid}"))?;
            }
            _ => {}
        }
        modes.insert(vid, mode);
    }
    Ok(modes)
}

fn check_services(spb: &Spb, modes: &BTreeMap<u16, &'static str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for s in &spb.services {
        let isid = s.isid;
        if isid == 0 || isid > MAX_ISID {
            bail!("protocols spb service {isid}: an I-SID is 1–16777215");
        }
        if isid == RESERVED_ISID {
            bail!(
                "protocols spb service {isid}: I-SID 255 (0x0000ff) is reserved for SPBM control \
                 traffic (RFC 6329 §4.4, erratum 3503)"
            );
        }
        if !seen.insert(isid) {
            bail!("protocols spb service {isid} is listed twice");
        }
        let Some(bvid) = s.bvid else {
            bail!(
                "protocols spb service {isid}: bvid is required — the SPBM B-VID the I-SID is \
                 carried on"
            );
        };
        match modes.get(&bvid) {
            Some(&"spbm") => {}
            Some(_) => bail!(
                "protocols spb service {isid} bvid {bvid}: an SPBV Base VID, not an SPBM B-VID"
            ),
            None => bail!(
                "protocols spb service {isid} bvid {bvid}: not a configured `protocols spb bvid`"
            ),
        }
    }
    Ok(())
}

fn check_spbv_macs(spb: &Spb, modes: &BTreeMap<u16, &'static str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for m in &spb.spbv_macs {
        let Some(mac) = parse_mac(&m.mac) else {
            bail!(
                "protocols spb spbv-mac {:?}: not a MAC address, e.g. 01:00:5e:00:00:01",
                m.mac
            );
        };
        if mac == [0; 6] || mac == [0xff; 6] {
            bail!(
                "protocols spb spbv-mac {}: the all-zero and broadcast addresses cannot be \
                 advertised",
                m.mac
            );
        }
        if !seen.insert(mac) {
            bail!("protocols spb spbv-mac {} is listed twice", m.mac);
        }
        let Some(vid) = m.vid else {
            bail!(
                "protocols spb spbv-mac {}: vid is required — the SPBV Base VID it belongs to",
                m.mac
            );
        };
        match modes.get(&vid) {
            Some(&"spbv") => {}
            Some(_) => bail!(
                "protocols spb spbv-mac {} vid {vid}: an SPBM B-VID, not an SPBV Base VID",
                m.mac
            ),
            None => bail!(
                "protocols spb spbv-mac {} vid {vid}: not a configured `protocols spb bvid`",
                m.mac
            ),
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "spb_tests.rs"]
mod tests;
