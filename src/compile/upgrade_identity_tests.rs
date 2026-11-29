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
    let path = std::path::Path::new("appliance.toml");
    let appliance = Appliance::saved_lenient(path, toml).map_err(|e| format!("{e:#}"))?;
    compile_with(&appliance, Schedules::All)
        .to_toml()
        .map(|t| sha256(&t))
        .map_err(|e| format!("{e:#}"))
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
    for entry in &corpus {
        let want = entry.compiled.as_deref().unwrap();
        match booted(&entry.toml) {
            Ok(got) if got == want => {}
            Ok(_) => problems.push(format!(
                "{}: the boot compiles it differently",
                entry.source
            )),
            Err(e) => problems.push(format!("{}: no longer boots: {e}", entry.source)),
        }
        match Appliance::from_toml(&entry.toml) {
            Ok(strict) => {
                let got = sha256(&compile_with(&strict, Schedules::All).to_toml().unwrap());
                if got != want {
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
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
