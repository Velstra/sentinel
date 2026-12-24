//! Configured static routes that are not in use after a commit.
//!
//! The routing daemon applies a configuration also when the kernel refuses a static route:
//! it cannot tell a mistyped next hop from an uplink without a link. The commit is kept,
//! and tells the operator which routes are missing and why.

use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::config::Appliance;
use crate::{journal, system};

/// How long routes may take to follow the addresses a commit has just configured.
const SETTLE: Duration = Duration::from_secs(2);
/// How long one answer of the routing daemon may take.
const ANSWER: Duration = Duration::from_secs(5);
/// The most routes named one by one.
const MOST_NAMED: usize = 8;

/// What to tell whoever applied `appliance`. The journal gets it too: some of those who
/// apply a configuration show no answer.
pub(crate) fn report(appliance: &Appliance) -> Vec<String> {
    let warnings = warnings(appliance);
    for warning in &warnings {
        journal::note(journal::Severity::Warning, "sentinel-commit", warning);
    }
    warnings
}

fn warnings(appliance: &Appliance) -> Vec<String> {
    if !crate::wren::has_static_routes(appliance) {
        return Vec::new();
    }
    match settled(ask, SETTLE) {
        Ok(listing) => describe(&listing),
        Err(error) => vec![format!(
            "whether every static route is in use could not be checked: {error:#}"
        )],
    }
}

/// The daemon's list of static routes, once it misses none or `window` has passed.
fn settled(mut ask: impl FnMut() -> Result<String>, window: Duration) -> Result<String> {
    let deadline = Instant::now() + window;
    loop {
        let listing = ask()?;
        if missing(&listing).next().is_none() || Instant::now() >= deadline {
            return Ok(listing);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn ask() -> Result<String> {
    let wren = system::bin("wren");
    // The daemon's socket is open to root only.
    let mut command = if system::is_root() {
        Command::new(wren)
    } else {
        let mut command = Command::new("sudo");
        command.args(["-n", &wren]);
        command
    };
    command.args([
        "--socket",
        crate::net::WREN_SOCKET,
        "show",
        "routes",
        "static",
    ]);
    crate::ids::output_within(command, ANSWER).context("asking the routing daemon")
}

/// The routes of `listing` without a path in the kernel, each with the reason. A line ends
/// with `pending` for such a route, and with the reason in brackets if there is one.
fn missing(listing: &str) -> impl Iterator<Item = (&str, &str)> {
    listing.lines().filter_map(|line| {
        let (route, rest) = line.split_once(" proto static ")?;
        let (_, reason) = rest.split_once(" pending")?;
        Some((route, reason.trim()))
    })
}

fn describe(listing: &str) -> Vec<String> {
    let missing: Vec<_> = missing(listing).collect();
    let mut lines: Vec<String> = missing
        .iter()
        .take(MOST_NAMED)
        .map(|(route, reason)| {
            let reason = if reason.is_empty() {
                String::new()
            } else {
                format!(" {reason}")
            };
            format!(
                "static route {route} is not in use{reason}; it is added once its next hop can be reached"
            )
        })
        .collect();
    if let Some(more) = missing.len().checked_sub(MOST_NAMED + 1) {
        lines.push(format!("{} more static routes are not in use", more + 1));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "\
10.1.0.0/16 via 192.0.2.1 dev lan proto static metric 0
203.0.113.0/24 via 198.51.100.1 proto static metric 0 pending (route interface is absent)
2001:db8:9::/48 via 2001:db8::1 table 100 proto static metric 5 pending
10.2.0.0/16 via 192.0.2.1 , via 192.0.2.9 proto static metric 0 installed 1/2 (Network is down)
";

    #[test]
    fn a_route_without_a_path_is_named_with_the_reason() {
        assert_eq!(
            describe(LISTING),
            [
                "static route 203.0.113.0/24 via 198.51.100.1 is not in use (route interface is \
                 absent); it is added once its next hop can be reached",
                "static route 2001:db8:9::/48 via 2001:db8::1 table 100 is not in use; it is added \
                 once its next hop can be reached",
            ]
        );
        assert!(describe("no static routes\n").is_empty());
    }

    #[test]
    fn many_routes_are_counted() {
        let listing = |routes: usize| {
            let line = |i| format!("10.{i}.0.0/16 via 192.0.2.1 proto static metric 0 pending\n");
            (0..routes).map(line).collect::<String>()
        };
        assert_eq!(describe(&listing(8)).len(), 8);
        let warnings = describe(&listing(11));
        assert_eq!(warnings.len(), 9);
        assert_eq!(warnings[8], "3 more static routes are not in use");
    }

    #[test]
    fn a_route_may_follow_the_address_it_needs() {
        let mut answers = [LISTING, "no static routes\n"].into_iter();
        let ask = || {
            Ok(answers
                .next()
                .expect("asked until nothing is missing")
                .into())
        };
        assert_eq!(settled(ask, SETTLE).unwrap(), "no static routes\n");
        assert_eq!(
            settled(|| Ok(LISTING.into()), Duration::ZERO).unwrap(),
            LISTING
        );
        assert!(settled(|| anyhow::bail!("no answer"), SETTLE).is_err());
    }
}
