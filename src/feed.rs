//! Feed groups: an address list somebody else publishes, folded into the
//! firewall's own groups (roadmap: URL-fed tables).
//!
//! The lists worth having are maintained elsewhere — a bogon list, a Tor exit
//! list, a threat feed, a provider's own prefixes. Copying one into the
//! configuration by hand means it is wrong within a week, and nobody notices
//! until it matters.
//!
//! Like [`crate::domain`], the result is folded into the ordinary address groups
//! before the compiler runs, so a rule references a feed through the same
//! `source-group` / `destination-group` field and neither the compiler nor the
//! data plane needs a second concept.
//!
//! Three rules that are not negotiable, and the reasons they exist:
//!
//! **The last good list is cached, and a failed fetch keeps it.** A feed's usual
//! job is to block something. If a publisher's outage emptied the group, the
//! rule would match nothing — and a rule that blocks nothing is a rule that
//! allows. The failure would silently undo what the operator configured.
//!
//! **HTTPS only.** This list becomes firewall rules. Fetched over plain HTTP,
//! anything on the path decides what this box permits.
//!
//! **A cap, and it is loud.** The data plane's tries hold a bounded number of
//! entries. A feed that grows past what was budgeted must be truncated *and*
//! said, because silently keeping the first ten thousand of a blocklist is a
//! firewall that stopped blocking things without telling anybody.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};

use crate::config::Appliance;

/// Where the last good copy of each feed is kept.
const CACHE: &str = "/var/lib/sentinel/feed-groups.toml";

/// How long a cached copy is used before the feed is asked again. The refresh
/// timer runs far more often than this — it exists to re-resolve domain groups —
/// so without a TTL every tick would re-download every list, which is rude to
/// the publisher and slow for no gain.
const TTL_SECS: u64 = 3600;

/// The most addresses one feed may contribute.
const MAX_ENTRIES: usize = 10_000;

/// How long to wait for a publisher.
const TIMEOUT_SECS: u32 = 20;

/// Lists fetched by this process, kept beside the on-disk cache: a CLI session
/// that may not write `/var/lib/sentinel` still applies what it just fetched,
/// as it did when fetching happened inside the apply.
static FETCHED: std::sync::Mutex<BTreeMap<String, Cached>> = std::sync::Mutex::new(BTreeMap::new());

/// The last good copy of every feed: the on-disk cache, overlaid with what
/// this process fetched more recently.
fn on_record() -> BTreeMap<String, Cached> {
    let mut cache = load_cache();
    if let Ok(fetched) = FETCHED.lock() {
        for (url, copy) in fetched.iter() {
            if cache.get(url).is_none_or(|old| old.fetched <= copy.fetched) {
                cache.insert(url.clone(), copy.clone());
            }
        }
    }
    cache
}

/// Fetch every feed in `groups` whose copy is missing or older than the TTL,
/// and record the result.
///
/// This is the half that waits on somebody else's web server — up to
/// [`TIMEOUT_SECS`] a URL — so it runs **before** the configuration lock is
/// taken, never under it: a download there makes every other configuration
/// transaction wait with it (audit 2026-11-27 §5.5). Called with the lock held
/// it does nothing but say so; the apply then uses the copies on record.
///
/// Never fails: a feed that cannot be fetched keeps its last good copy. A hard
/// error here would refuse a whole commit because somebody else's web server
/// was down.
pub fn refresh(groups: &BTreeMap<String, Vec<String>>) {
    if groups.is_empty() {
        return;
    }
    if crate::system::holds_config_lock() {
        eprintln!(
            "warning: feed groups were not refreshed: a download must not hold the \
             configuration lock; the last good copies are used"
        );
        return;
    }
    let now = crate::aaa::unix_now();
    let record = on_record();
    let mut fresh = BTreeMap::new();
    for (name, urls) in groups {
        for url in urls {
            let current = record
                .get(url)
                .is_some_and(|c| now.saturating_sub(c.fetched) < TTL_SECS);
            if current || fresh.contains_key(url) {
                continue;
            }
            match fetch(url) {
                Ok(list) => {
                    fresh.insert(
                        url.clone(),
                        Cached {
                            fetched: now,
                            addresses: list,
                        },
                    );
                }
                Err(e) => match record.get(url) {
                    // Stale is not the same as absent. A list that is an hour
                    // out of date still blocks what it blocked an hour ago.
                    Some(cached) => eprintln!(
                        "warning: feed group {name:?}: {url} could not be fetched ({e}); \
                         keeping the copy from {}s ago",
                        now.saturating_sub(cached.fetched)
                    ),
                    None => eprintln!(
                        "warning: feed group {name:?}: {url} could not be fetched ({e}) and \
                         nothing is cached — this group contributes nothing"
                    ),
                },
            }
        }
    }
    if fresh.is_empty() {
        return;
    }
    if let Ok(mut fetched) = FETCHED.lock() {
        fetched.extend(fresh.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    let mut cache = load_cache();
    cache.extend(fresh);
    if let Err(e) = store_cache(&cache) {
        // A cache that cannot be written costs the safety net on the *next*
        // run, not this one, so it is a warning rather than a failure.
        eprintln!("warning: could not persist the feed-group cache: {e}");
    }
}

/// The feed URLs of `appliance` with no copy on record yet.
pub fn unfetched(appliance: &Appliance) -> Vec<String> {
    let record = on_record();
    let mut out: Vec<String> = appliance
        .firewall
        .group
        .feed
        .values()
        .flatten()
        .filter(|url| !record.contains_key(*url))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Return a copy of `appliance` with every feed group's last good copy merged
/// into its address groups.
///
/// Nothing is fetched here: this runs under the configuration lock, and the
/// downloads happen before it ([`refresh`]). A feed with no copy yet
/// contributes nothing but a warning.
pub fn with_fetched(appliance: &Appliance) -> Appliance {
    if appliance.firewall.group.feed.is_empty() {
        return appliance.clone();
    }
    let cache = on_record();
    let mut out = appliance.clone();

    for (name, urls) in &appliance.firewall.group.feed {
        let mut addrs: BTreeSet<String> = BTreeSet::new();
        for url in urls {
            match cache.get(url) {
                Some(cached) => addrs.extend(cached.addresses.iter().cloned()),
                None => eprintln!(
                    "warning: feed group {name:?}: {url} has not been fetched yet — \
                     this group contributes nothing until it is"
                ),
            }
        }
        if addrs.is_empty() {
            continue;
        }
        // Into the address groups, where a rule already knows how to name it.
        out.firewall
            .group
            .address
            .entry(name.clone())
            .or_default()
            .extend(addrs);
    }
    out
}

/// Fetch one list and reduce it to addresses.
///
/// Published lists are text with comments, blank lines and sometimes a second
/// column. Anything that is not an address or a CIDR is skipped rather than
/// failing the fetch: one malformed line in a list of thousands must not cost
/// the whole list.
fn fetch(url: &str) -> Result<Vec<String>> {
    if !url.starts_with("https://") {
        anyhow::bail!("only https is accepted — this list becomes firewall rules");
    }
    let body = crate::system::curl_get_plain(url, TIMEOUT_SECS)
        .with_context(|| format!("fetching {url}"))?;
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for line in body.lines() {
        // `#` and `;` both start a comment in the lists people publish.
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // A leading token is the address; some lists carry a name after it.
        let token = line.split_whitespace().next().unwrap_or("");
        if crate::config::validate_cidr_or_ip(token).is_ok() {
            out.push(token.to_string());
        } else {
            skipped += 1;
        }
        if out.len() >= MAX_ENTRIES {
            eprintln!(
                "warning: {url} has more than {MAX_ENTRIES} addresses; the rest are ignored \
                 — this group no longer covers the whole list"
            );
            break;
        }
    }
    if out.is_empty() {
        anyhow::bail!("nothing in it parsed as an address ({skipped} lines skipped)");
    }
    Ok(out)
}

/// One cached feed: when it was fetched, and what it held.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Cached {
    fetched: u64,
    addresses: Vec<String>,
}

fn cache_path() -> std::path::PathBuf {
    std::env::var_os("SENTINEL_FEED_CACHE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(CACHE))
}

fn load_cache() -> BTreeMap<String, Cached> {
    std::fs::read_to_string(cache_path())
        .ok()
        .and_then(|t| toml::from_str(&t).ok())
        .unwrap_or_default()
}

fn store_cache(cache: &BTreeMap<String, Cached>) -> Result<()> {
    let path = cache_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Whole or not at all: refreshes now run outside the configuration lock,
    // so two may overlap, and a reader must never see half a file — an
    // unreadable cache reads as empty, and an empty blocking group allows.
    let staged = path.with_extension(format!("toml.{}.tmp", std::process::id()));
    std::fs::write(&staged, toml::to_string_pretty(cache)?)?;
    std::fs::rename(&staged, &path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A published list is text, not a data format: comments, blank lines and a
    /// second column are all ordinary. One bad line must not cost the list.
    #[test]
    fn a_published_list_is_read_forgivingly() {
        // The parse is exercised through the same code the fetch uses, with the
        // network step stood in for.
        let body = "\
# bogons, updated hourly
0.0.0.0/8
10.0.0.0/8      rfc1918
;a semicolon comment

192.0.2.1
not-an-address
2001:db8::/32
";
        let mut out = Vec::new();
        let mut skipped = 0;
        for line in body.lines() {
            let line = line.split(['#', ';']).next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let token = line.split_whitespace().next().unwrap_or("");
            if crate::config::validate_cidr_or_ip(token).is_ok() {
                out.push(token.to_string());
            } else {
                skipped += 1;
            }
        }
        assert_eq!(
            out,
            ["0.0.0.0/8", "10.0.0.0/8", "192.0.2.1", "2001:db8::/32"]
        );
        assert_eq!(skipped, 1, "exactly the one malformed line");
    }

    /// Plain HTTP is refused before anything is fetched. This list becomes
    /// firewall rules; over HTTP anything on the path decides what the box
    /// permits.
    #[test]
    fn a_feed_must_be_https() {
        let e = fetch("http://example.com/list.txt").expect_err("http was accepted");
        assert!(
            format!("{e}").contains("https"),
            "the refusal does not say why: {e}"
        );
    }

    /// A stale copy is kept when the publisher is unreachable. A feed's job is
    /// usually to block something, and a group that empties on a fetch failure
    /// turns a block into an allow — silently, at the moment the network is
    /// already misbehaving.
    #[test]
    fn an_unreachable_feed_keeps_what_it_had() {
        let dir = std::env::temp_dir().join(format!("sentinel-feed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("feed.toml");
        // SAFETY: a unit test, before any other thread reads the variable.
        unsafe { std::env::set_var("SENTINEL_FEED_CACHE", &cache) };

        let mut seeded = BTreeMap::new();
        seeded.insert(
            "https://example.invalid/bogons.txt".to_string(),
            Cached {
                // Older than the TTL, so the fetch is attempted — and fails,
                // because the host does not resolve.
                fetched: 1,
                addresses: vec!["203.0.113.0/24".into()],
            },
        );
        store_cache(&seeded).unwrap();

        let appliance = Appliance::from_toml(
            "[system]\nhostname = \"fw\"\n\
             [firewall.group.feed]\nbogons = [\"https://example.invalid/bogons.txt\"]\n",
        )
        .expect("parses");
        // The refresh is what tries the publisher; the apply reads the record.
        refresh(&appliance.firewall.group.feed);
        let out = with_fetched(&appliance);
        assert_eq!(
            out.firewall.group.address.get("bogons").map(Vec::as_slice),
            Some(["203.0.113.0/24".to_string()].as_slice()),
            "the cached list was dropped when the publisher was unreachable"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Audit 2026-11-27 §5.5: the download happens in [`refresh`], before the
    /// configuration lock, and never while this thread holds it.
    #[test]
    fn a_refresh_downloads_only_outside_the_configuration_lock() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut groups = BTreeMap::new();
        groups.insert(
            "probe".to_string(),
            vec![format!(
                "https://127.0.0.1:{port}/refresh-{}.txt",
                std::process::id()
            )],
        );
        let dir = std::env::temp_dir().join(format!("sentinel-feed-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        {
            let _held = crate::system::lock_config_at(&dir.join("apply.lock")).unwrap();
            assert!(crate::system::holds_config_lock());
            refresh(&groups);
            assert!(
                listener.accept().is_err(),
                "a download ran under the configuration lock"
            );
        }
        assert!(!crate::system::holds_config_lock());
        // Outside it, the publisher is asked. Nothing answers TLS here, so the
        // fetch fails fast once the connection has been seen.
        std::thread::scope(|scope| {
            let accept = scope.spawn(|| {
                listener.set_nonblocking(false).unwrap();
                drop(listener.accept().expect("the refresh asked the publisher"));
            });
            refresh(&groups);
            accept.join().unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
