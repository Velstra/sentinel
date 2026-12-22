//! The SPT Region of `protocols spb` (IEEE 802.1Q-2022 §13.8, §27, §28): the
//! settings that must be the same on every bridge, and what a neighbour that
//! disagrees is held to.
//!
//! ```text
//! set protocols spb mcid-name "Campus North"        # the MCID: name,
//! set protocols spb mcid-revision 1                 # revision,
//! set protocols spb spvid-pool 101-199              # and SPVID pool
//! set protocols spb mcid-check ignore               # during a rolling upgrade
//! set protocols spb digest-convention loop-free-mcast-only
//! set protocols spb sp-source-id auto               # allocated by the daemon
//! set protocols spb bvid 100 spvid auto             # allocated from the pool
//! ```
//!
//! The rules mirror the daemon's `Spb::resolve_region`, as [`crate::spb`]
//! mirrors the rest of the table.

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use crate::config::{AutoOr, Spb};

/// How a neighbour's MCID is judged.
pub(crate) const MCID_CHECKS: [&str; 2] = ["strict", "ignore"];
/// Which forwarding waits for a neighbour to agree on the topology.
pub(crate) const DIGEST_CONVENTIONS: [&str; 3] = ["loop-free-both", "loop-free-mcast-only", "off"];
/// The longest MCID Configuration Name, in bytes (§13.8 b).
const MAX_MCID_NAME: usize = 32;
/// The pool the daemon uses when SPBV is configured and no pool is: the VIDs
/// of the §13.8 SPB default configuration, less any configured VID.
const DEFAULT_POOL: std::ops::RangeInclusive<u16> = 3600..=3999;
/// The daemon feature that covers every option of this module.
const FEATURE: &str = "spb-region";

/// Check an MCID name: the daemon's length limit, and that the CLI, which
/// shows a value unquoted and splits a line at spaces, gives it back byte for
/// byte. The name is compared that way between bridges.
pub(crate) fn check_mcid_name(name: &str) -> Result<()> {
    if name.len() > MAX_MCID_NAME {
        bail!(
            "protocols spb mcid-name {name:?} is {} bytes; at most {MAX_MCID_NAME} (IEEE 802.1Q \
             §13.8)",
            name.len()
        );
    }
    if name.chars().any(crate::textcheck::is_forbidden) {
        bail!("protocols spb mcid-name {name:?}: must not contain a control character");
    }
    let words = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if words != name || name.contains(['"', '#', '{', '}', '\\']) {
        bail!(
            "protocols spb mcid-name {name:?}: words separated by single spaces, without \
             \" # {{ }} or \\"
        );
    }
    Ok(())
}

/// Parse an SPVID pool as the daemon does: comma-separated VIDs and `lo-hi`
/// ranges, each within 1–4094; an empty text is the empty pool.
pub(crate) fn parse_pool(text: &str) -> Result<BTreeSet<u16>> {
    let vid = |t: &str| -> Result<u16> {
        let t = t.trim();
        match t.parse::<u16>() {
            Ok(v) if (1..=4094).contains(&v) => Ok(v),
            Ok(v) => bail!("protocols spb spvid-pool {text:?}: {v} is not a usable VID (1–4094)"),
            Err(_) => bail!("protocols spb spvid-pool {text:?}: {t:?} is not a VID"),
        }
    };
    let mut pool = BTreeSet::new();
    if text.trim().is_empty() {
        return Ok(pool);
    }
    for item in text.split(',').map(str::trim) {
        if item.is_empty() {
            bail!("protocols spb spvid-pool {text:?}: an empty item between commas");
        }
        let (lo, hi) = match item.split_once('-') {
            Some((lo, hi)) => (vid(lo)?, vid(hi)?),
            None => (vid(item)?, vid(item)?),
        };
        if lo > hi {
            bail!("protocols spb spvid-pool {text:?}: range {lo}-{hi} runs backwards");
        }
        pool.extend(lo..=hi);
    }
    Ok(pool)
}

/// Refuse a value that is not one of the option's words.
pub(crate) fn check_mcid_check(v: &str) -> Result<()> {
    if !MCID_CHECKS.contains(&v) {
        bail!("protocols spb mcid-check {v:?}: expected strict or ignore");
    }
    Ok(())
}

/// Refuse a value that is not one of the option's words.
pub(crate) fn check_digest_convention(v: &str) -> Result<()> {
    if !DIGEST_CONVENTIONS.contains(&v) {
        bail!(
            "protocols spb digest-convention {v:?}: expected one of {}",
            DIGEST_CONVENTIONS.join(", ")
        );
    }
    Ok(())
}

/// Refuse region settings the daemon would refuse. The VIDs themselves have
/// been checked.
pub(crate) fn validate(spb: &Spb) -> Result<()> {
    spb.mcid_name.as_deref().map_or(Ok(()), check_mcid_name)?;
    spb.mcid_check.as_deref().map_or(Ok(()), check_mcid_check)?;
    spb.digest_convention
        .as_deref()
        .map_or(Ok(()), check_digest_convention)?;
    let Some(text) = spb.spvid_pool.as_deref() else {
        // The default pool holds 400 VIDs, more than one instance can take.
        return Ok(());
    };
    let pool = parse_pool(text)?;
    for b in &spb.bvids {
        let vid = b.vid;
        if pool.contains(&vid) {
            bail!(
                "protocols spb spvid-pool {text} contains {vid}, a configured bvid: a VID is a \
                 B-VID, a Base VID or a pool VID, never two (IEEE 802.1Q §27.11)"
            );
        }
        match b.spvid {
            Some(AutoOr::Value(spvid)) if !pool.contains(&spvid) => bail!(
                "protocols spb bvid {vid}: spvid {spvid} is not in spvid-pool {text:?} (IEEE \
                 802.1Q §12.25.4.1.2: every SPVID comes from the pool)"
            ),
            Some(AutoOr::Auto) if pool.is_empty() => bail!(
                "protocols spb bvid {vid}: spvid auto needs a VID to allocate, and spvid-pool is \
                 empty (IEEE 802.1Q §27.10)"
            ),
            _ => {}
        }
    }
    Ok(())
}

/// The first option set that a daemon without the region support would refuse.
fn first_option(spb: &Spb) -> Option<String> {
    let globals = [
        ("sp-source-id auto", spb.sp_source_id == Some(AutoOr::Auto)),
        ("mcid-name", spb.mcid_name.is_some()),
        ("mcid-revision", spb.mcid_revision.is_some()),
        ("mcid-check", spb.mcid_check.is_some()),
        ("spvid-pool", spb.spvid_pool.is_some()),
        ("digest-convention", spb.digest_convention.is_some()),
    ];
    globals
        .iter()
        .find(|(_, set)| *set)
        .map(|(name, _)| (*name).to_string())
        .or_else(|| {
            spb.bvids
                .iter()
                .find(|b| b.spvid == Some(AutoOr::Auto))
                .map(|b| format!("bvid {} spvid auto", b.vid))
        })
}

/// Whether the daemon knows the region options; unknown is taken as yes, as
/// in [`crate::spb::features`].
fn supported(features: Option<&str>) -> bool {
    features.is_none_or(|list| list.split_whitespace().any(|w| w == FEATURE))
}

/// Refuse a region option on an image whose routing daemon knows `[spb]` but
/// not these keys: it would refuse the whole file for one of them.
pub(crate) fn refuse_unsupported(spb: &Spb, features: Option<&str>) -> Result<()> {
    match first_option(spb) {
        Some(option) if !supported(features) => bail!(
            "protocols spb {option}: the routing daemon in this image does not support it yet; an \
             image with a newer wren is needed"
        ),
        _ => Ok(()),
    }
}

/// A configured SPVID outside the default pool. Accepted, so that a
/// configuration from before the pool existed keeps loading, but the standard
/// wants every SPVID in the pool.
pub(crate) fn warnings(spb: &Spb, features: Option<&str>) -> Vec<String> {
    if spb.spvid_pool.is_some() || !supported(features) {
        return Vec::new();
    }
    spb.bvids
        .iter()
        .filter_map(|b| match b.spvid {
            Some(AutoOr::Value(spvid)) if !DEFAULT_POOL.contains(&spvid) => Some(format!(
                "protocols spb bvid {}: spvid {spvid} is outside the default SPVID pool {}-{} — \
                 `set protocols spb spvid-pool <ranges>` with a pool that contains every bridge's \
                 SPVID, the same on all bridges of the region at once",
                b.vid,
                DEFAULT_POOL.start(),
                DEFAULT_POOL.end()
            )),
            _ => None,
        })
        .collect()
}
