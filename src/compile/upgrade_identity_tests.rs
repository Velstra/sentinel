//! Upgrading from 1.0.0 changes nothing a 1.0.0 configuration compiled to.
//!
//! `tests/fixtures/compile-corpus.json` holds every configuration found in the
//! 1.0.0 tree (282f2e3) that its own boot loaded — examples, docs, NixOS test
//! configurations and the unit-test fixtures — with the SHA-256 of the data-plane
//! policy 1.0.0 compiled from it (`compile_with(Schedules::All).to_toml()`).
//! The agent's HA policy fingerprint (fabric `policy_fingerprint`, the digest a
//! standby compares before it imports a peer's connection state) is a function
//! of that document, so byte-identical output is what keeps an HA upgrade warm.
//!
//! Two promises are pinned, for every entry:
//! * **the boot path** (`saved_lenient`, what `sentinel-boot` runs) still loads
//!   it and compiles it byte-identically — so no configuration loses
//!   connectivity it had and none gains an exposure it did not have, the rules
//!   this version refuses included (audit 2026-11-27, P0-2);
//! * **a configuration that is still valid** compiles byte-identically.
//!
//! One deliberate difference: 1.0.1 leases witness-mode HA for 1000 ms with a
//! 250 ms exchange (1.0.0: 250/80), which moves the data-plane guard's
//! `role_fresh_ms`. That field is not part of the HA policy fingerprint (fabric
//! hashes the guard's cluster, interfaces and WireGuard fields only), so it does
//! not cool an upgrade. A witness-mode configuration that leaves the timing at
//! its default must compile byte-identically once pinned to 1.0.0's 250/80, and
//! nothing else may differ.
//!
//! The other one: since 1.1.0 the firewall filters the links of VPN clients and
//! PPPoE subscribers ([`crate::session_links`]), which adds their names, and
//! nothing else for a server without a zone. In 1.0 the zone had no effect.
//!
//! Regenerate the fixture only from a 1.0.0 tree:
//! `SENTINEL_RECORD_CORPUS=<candidates.json>:<out.json> cargo test --bin sentinel upgrade_identity`.

use crate::compile::{Schedules, compile_with};
use crate::config::Appliance;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
struct Entry {
    source: String,
    toml: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compiled: Option<String>,
}

fn sha256(text: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What the boot path compiles `toml` to, or why it does not load.
fn booted(toml: &str) -> Result<String, String> {
    booted_with(toml, false)
}

fn booted_with(toml: &str, pin: bool) -> Result<String, String> {
    let mut appliance = boot(toml)?;
    if pin {
        pin_1_0_0_witness_timing(&mut appliance);
    }
    digest(&appliance)
}

fn boot(toml: &str) -> Result<Appliance, String> {
    let path = std::path::Path::new("appliance.toml");
    Appliance::saved_lenient(path, toml).map_err(|e| format!("{e:#}"))
}

/// A difference is only the links of sessions when the configuration without
/// their server compiles as before.
fn only_session_links(appliance: &Appliance, want: &str) -> bool {
    let mut without = appliance.clone();
    without_session_servers(&mut without) && digest(&without).as_deref() == Ok(want)
}

/// The same configuration without the servers whose sessions are links. Returns
/// whether there was one.
fn without_session_servers(appliance: &mut Appliance) -> bool {
    let had_one = !crate::session_links::filtered(appliance).is_empty()
        || !crate::session_links::server_addresses(appliance).is_empty();
    appliance.vpn.openconnect = None;
    appliance.services.pppoe_server = Default::default();
    had_one
}

/// A difference is only the list of underlays, which every configuration with
/// EVPN compiles to, when the rest is as before.
fn only_underlays(appliance: &Appliance, want: &str) -> bool {
    let Ok(toml) = compile_with(appliance, Schedules::All).to_toml() else {
        return false;
    };
    without_underlays(&toml).is_some_and(|rest| sha256(&rest) == want)
}

/// `toml` without the list, which takes several lines from two names on.
fn without_underlays(toml: &str) -> Option<String> {
    let start = toml.find("underlay_ifaces = [")?;
    let end = start + toml[start..].find("]\n")? + 2;
    Some(format!("{}{}", &toml[..start], &toml[end..]))
}

#[test]
fn the_list_of_underlays_is_found_on_one_line_and_on_several() {
    for list in ["[\"eth0\"]", "[\n    \"eth0\",\n    \"eth1\",\n]"] {
        let toml = format!("log = false\nunderlay_ifaces = {list}\n\n[conntrack]\n");
        let rest = without_underlays(&toml);
        assert_eq!(rest.as_deref(), Some("log = false\n\n[conntrack]\n"));
    }
    assert_eq!(without_underlays("log = false\n"), None);
}

fn digest(appliance: &Appliance) -> Result<String, String> {
    compile_with(appliance, Schedules::All)
        .to_toml()
        .map(|t| sha256(&t))
        .map_err(|e| format!("{e:#}"))
}

/// 1.0.0's witness-mode defaults written out, where the configuration leaves
/// them unset. Returns whether anything was pinned.
fn pin_1_0_0_witness_timing(appliance: &mut Appliance) -> bool {
    match appliance.system.ha.as_mut() {
        Some(ha)
            if ha.mode == crate::config::HaMode::Witness
                && (ha.lease_ms.is_none() || ha.io_timeout_ms.is_none()) =>
        {
            ha.lease_ms.get_or_insert(250);
            ha.io_timeout_ms.get_or_insert(80);
            true
        }
        _ => false,
    }
}

/// A difference is the deliberate witness-timing one when the configuration
/// left that timing unset and pinning 1.0.0's values restores the digest.
fn only_witness_timing(appliance: &Appliance, want: &str) -> bool {
    let mut pinned = appliance.clone();
    pin_1_0_0_witness_timing(&mut pinned) && digest(&pinned).as_deref() == Ok(want)
}

#[test]
fn every_1_0_0_configuration_compiles_byte_identically() {
    if let Ok(spec) = std::env::var("SENTINEL_RECORD_CORPUS") {
        let (input, output) = spec.split_once(':').expect("<candidates>:<out>");
        let candidates: Vec<Entry> =
            serde_json::from_str(&std::fs::read_to_string(input).unwrap()).unwrap();
        let recorded: Vec<Entry> = candidates
            .into_iter()
            .filter_map(|e| {
                let compiled = booted(&e.toml).ok()?;
                Some(Entry {
                    compiled: Some(compiled),
                    ..e
                })
            })
            .collect();
        std::fs::write(output, serde_json::to_string_pretty(&recorded).unwrap()).unwrap();
        eprintln!("recorded {} configurations", recorded.len());
        return;
    }
    let corpus: Vec<Entry> =
        serde_json::from_str(include_str!("../../tests/fixtures/compile-corpus.json")).unwrap();
    assert!(corpus.len() > 100, "the corpus shrank to {}", corpus.len());
    let mut problems = Vec::new();
    let mut refused = Vec::new();
    let mut timing = Vec::new();
    let mut sessions = Vec::new();
    let mut underlays = Vec::new();
    for entry in &corpus {
        let want = entry.compiled.as_deref().unwrap();
        match booted(&entry.toml) {
            Ok(got) if got == want => {}
            Ok(_) if booted_with(&entry.toml, true).as_deref() == Ok(want) => {
                timing.push(entry.source.clone())
            }
            Ok(_) if boot(&entry.toml).is_ok_and(|a| only_session_links(&a, want)) => {
                sessions.push(entry.source.clone())
            }
            Ok(_) if boot(&entry.toml).is_ok_and(|a| only_underlays(&a, want)) => {
                underlays.push(entry.source.clone())
            }
            Ok(_) => problems.push(format!(
                "{}: the boot compiles it differently",
                entry.source
            )),
            Err(e) => problems.push(format!("{}: no longer boots: {e}", entry.source)),
        }
        match Appliance::from_toml(&entry.toml) {
            Ok(strict) => {
                let got = sha256(&compile_with(&strict, Schedules::All).to_toml().unwrap());
                if got != want
                    && !only_witness_timing(&strict, want)
                    && !only_session_links(&strict, want)
                    && !only_underlays(&strict, want)
                {
                    problems.push(format!(
                        "{}: still valid, compiles differently",
                        entry.source
                    ));
                }
            }
            Err(e) => refused.push(format!("{}: {e:#}", entry.source)),
        }
    }
    eprintln!(
        "{} configurations, {} now refused by commit:\n{}",
        corpus.len(),
        refused.len(),
        refused.join("\n")
    );
    eprintln!(
        "{} differ only by the 1.0.1 witness lease defaults:\n{}",
        timing.len(),
        timing.join("\n")
    );
    eprintln!(
        "{} differ only by the links of sessions:\n{}",
        sessions.len(),
        sessions.join("\n")
    );
    eprintln!(
        "{} differ only by the list of underlays:\n{}",
        underlays.len(),
        underlays.join("\n")
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
