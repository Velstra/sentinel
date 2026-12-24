//! A saved configuration this version would refuse at commit still boots
//! ([`Appliance::load_lenient`]). Until the first commit after that boot, every
//! service of the box has to be able to read it as well, and an update is not
//! undone because of it.

use std::path::{Path, PathBuf};

use crate::config::Appliance;
use crate::repl::Apply;

/// A log level and a kernel parameter this version refuses, a broad accept with
/// a destination, and a BFD key that cannot be used.
const REFUSED: &str = r#"
[system]
hostname = "edge"
[system.sysctl]
"net.ipv4.ip_forward\nkernel.panic" = "1"
[services.ssh]
loglevel = "CHATTY"
[[interface]]
name = "eth0"
zone = "wan"
address = "192.0.2.1/24"
[[rule]]
name = "wide"
from = "wan"
source = "198.51.100.0/24"
action = "accept"
[protocols]
router-id = "192.0.2.1"
[protocols.bfd]
auth-key = "too long for a simple password"
auth-type = "simple"
"#;

struct Saved(PathBuf);

impl Saved {
    fn new(text: &str) -> Self {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        let name = format!("sentinel-tolerance-{:x}", u64::from_ne_bytes(nonce));
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("appliance.toml"), text).unwrap();
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.join("appliance.toml")
    }

    fn running(&self) -> PathBuf {
        self.0.join("running.toml")
    }
}

impl Drop for Saved {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(appliance: &Appliance) -> String {
    appliance.to_toml().unwrap()
}

#[test]
fn a_service_reads_the_saved_file_as_the_boot_applied_it() {
    let saved = Saved::new(REFUSED);
    let path = saved.path();
    Appliance::load(&path).expect_err("a person who asks is told");
    let booted = text(&Appliance::load_lenient(&path).unwrap());
    let in_force = crate::intent_in_force(&path, &saved.running()).unwrap();
    let active = Appliance::load_active_at(&path, &saved.running()).unwrap();
    assert_eq!(text(&in_force), booted);
    assert_eq!(text(&active), booted);
}

#[test]
fn a_running_configuration_is_never_read_that_way() {
    let saved = Saved::new("[system]\nhostname = \"saved\"\n");
    std::fs::write(saved.running(), REFUSED).unwrap();
    crate::intent_in_force(&saved.path(), &saved.running()).expect_err("strict");
    Appliance::load_active_at(&saved.path(), &saved.running()).expect_err("strict");
}

#[test]
fn an_update_is_kept_with_values_a_commit_refuses_and_each_is_reported() {
    let saved = Saved::new(REFUSED);
    let (booted, notes) = Appliance::load_for_verdict(&saved.path()).unwrap();
    assert_eq!(
        text(&booted),
        text(&Appliance::load_lenient(&saved.path()).unwrap())
    );
    let said: Vec<&str> = notes.iter().map(|n| n.message.as_str()).collect();
    for part in ["CHATTY", "wide", "protocols bfd", "predates this"] {
        assert!(said.iter().any(|m| m.contains(part)), "{part}: {said:?}");
    }
    let shown = crate::boot_fallback::describe_legacy(&notes).unwrap();
    for part in [
        "SAVED RULES",
        "SAVED BFD KEYS",
        "SAVED VALUES THIS VERSION REFUSES",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    // What goes into the alert, the console and a world-readable file.
    let published = format!("{shown}{}", serde_json::to_string(&notes).unwrap());
    assert!(!published.contains("too long for a simple"), "{published}");
}

#[test]
fn an_unknown_setting_fails_the_verdict_until_the_file_is_saved_without_it() {
    let newer = REFUSED.replace("hostname = \"edge\"", "hostname = \"edge\"\nlater = 1");
    let saved = Saved::new(&newer);
    let error = Appliance::load_for_verdict(&saved.path()).unwrap_err();
    let said = format!("{error:#}");
    assert!(said.contains("unknown field `system.later`"), "{said}");
    // The phrase nix/boot-health.py looks for.
    assert!(said.contains("not a setting this version of Sentinel knows"));

    // It boots, and says so where an operator looks.
    let (booted, notes) = Appliance::load_lenient_noted(&saved.path()).unwrap();
    let shown = crate::boot_fallback::describe_legacy(&notes).unwrap();
    assert!(shown.contains("DOES NOT KNOW: \"system.later\""), "{shown}");

    // Saved anew on this image, or with the key taken out: the way is free.
    std::fs::write(saved.path(), text(&booted)).unwrap();
    Appliance::load_for_verdict(&saved.path()).unwrap();
    std::fs::write(saved.path(), REFUSED).unwrap();
    Appliance::load_for_verdict(&saved.path()).unwrap();
}

#[test]
fn a_file_that_does_not_load_fails_the_verdict() {
    for broken in [
        "[system\n",
        "[system]\nhostname = 3\n",
        "[system]\nhostname = \"\"\n",
    ] {
        Appliance::load_for_verdict(Saved::new(broken).path().as_path()).expect_err(broken);
    }
}

#[test]
fn a_session_can_be_discarded_on_such_a_file() {
    let saved = Saved::new(REFUSED);
    let mut session = crate::session::Session::load(&saved.path()).unwrap();
    session.discard().unwrap();
}

/// The repair arrives over the API: the baseline it replaces is the file the
/// box booted with, and going back to that has to work too.
#[test]
fn a_repair_with_confirmation_starts_from_such_a_file_and_returns_to_it() {
    let next = Appliance::from_toml("[system]\nhostname = \"repaired\"\n").unwrap();
    let off = Apply::off();
    let id = |path: &Path| {
        let begun = crate::safe_apply::begin(path, &next, &off, 60).unwrap();
        begun["pending"]["id"].as_str().unwrap().to_string()
    };

    let kept = Saved::new(REFUSED);
    let transaction = id(&kept.path());
    crate::safe_apply::confirm(&kept.path(), &transaction, &off).unwrap();
    assert_eq!(text(&Appliance::load(&kept.path()).unwrap()), text(&next));

    let reverted = Saved::new(REFUSED);
    let transaction = id(&reverted.path());
    crate::safe_apply::revert(&reverted.path(), &transaction, &off).unwrap();
    assert_eq!(std::fs::read_to_string(reverted.path()).unwrap(), REFUSED);
}
