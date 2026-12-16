//! Turning collected answers into configuration, shared by every front end
//! that sets a box up from questions: the installer (full-screen and
//! line-by-line) and the first-boot console setup.
//!
//! None of them builds a document by hand. Each answer becomes a `set …` line,
//! and the lines are replayed through the real command parser and the same
//! `validate()` an operator's own `configure` session goes through, so what a
//! wizard produces is judged by exactly the grammar everything else is.

use anyhow::{Context, Result};

use crate::config::Appliance;
use crate::{installer_tui, repl, session};

/// The permission group the first account is put in. Without one the account
/// can log in and can do nothing in the web console — it is refused with "no
/// management access".
pub(crate) const ADMIN_GROUP: &str = "operators";

/// The shortest password any front end accepts for the first account.
pub(crate) const MIN_PASSWORD_LEN: usize = 8;

/// Why `password` (typed twice, as `again`) cannot be the first account's
/// password, if it cannot. The same rule for every front end.
pub(crate) fn password_problem(password: &str, again: &str) -> Option<&'static str> {
    if password.len() < MIN_PASSWORD_LEN {
        return Some("the password must be at least 8 characters");
    }
    if password != again {
        return Some("the two passwords do not match");
    }
    None
}

/// Preserve a collected value as exactly one word in the real CLI lexer.
pub(crate) fn word(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| !c.is_whitespace() && !matches!(c, '"' | '\\' | '#'))
    {
        value.to_string()
    } else {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// A generated line as it may be shown back: never with the password.
pub(crate) fn review_line(line: &str) -> String {
    match line.split_once(" password ") {
        Some((head, _)) => format!("{head} password ********"),
        None => line.to_string(),
    }
}

/// The first account: a password, an optional SSH key, the read-write group,
/// and SSH that accepts what was collected.
pub(crate) fn account_lines(username: &str, password: &str, ssh_key: &str) -> Vec<String> {
    let user = word(username);
    let mut out = vec![format!(
        "set system login {user} password {}",
        word(password)
    )];
    if !ssh_key.is_empty() {
        out.push(format!("set system login {user} ssh-key {}", word(ssh_key)));
    }
    // The wizard creates the box's only account; leaving it unable to manage
    // the box is not a decision anyone made on purpose.
    out.push(format!(
        "set system group {ADMIN_GROUP} permission read-write"
    ));
    out.push(format!("set system login {user} group {ADMIN_GROUP}"));
    out.push("set services ssh port 22".into());
    // The appliance is key-only by design, which is right — but the wizards
    // ask for a password and at most *offer* a key. An operator who has no key
    // to paste at a console (the common case: they are standing at the machine)
    // would get a box that refuses the very password it just made them choose,
    // and no way in but the console. So: a key was given, keep key-only; no
    // key, the password has to work or the account is decorative.
    if ssh_key.is_empty() {
        out.push("set services ssh password-authentication true".into());
    }
    out
}

/// One interface: its zone, its address and, for a static address, the
/// default route through `gateway` (empty: none).
pub(crate) fn interface_lines(name: &str, zone: &str, address: &str, gateway: &str) -> Vec<String> {
    let name = word(name);
    let mut out = vec![
        format!("set interface {name} zone {}", word(zone)),
        format!("set interface {name} address {}", word(address)),
    ];
    if address != "dhcp" && !gateway.is_empty() {
        out.push(format!(
            "set protocols static 0.0.0.0/0 via {}",
            word(gateway)
        ));
    }
    out
}

/// The settings collected by both installer front ends, replayed through the
/// real CLI grammar and configuration validation rather than a second schema.
pub(crate) fn lines_from(a: &installer_tui::Answers) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    out.push(format!("set system keyboard {}", word(&a.keyboard)));
    out.push(format!("set system locale {}", word(&a.locale)));
    out.push(format!("set system timezone {}", word(&a.timezone)));
    out.push(format!("set system hostname {}", word(&a.hostname)));
    out.extend(account_lines(&a.username, &a.password, &a.ssh_key));

    // The network step is optional. Left alone, the installer writes no
    // interface at all and the box is set up from the console.
    let configured: Vec<&installer_tui::NicPlan> = a.nics.iter().filter(|n| n.configure).collect();
    for nic in &configured {
        out.extend(interface_lines(
            &nic.name,
            &nic.zone,
            &nic.address,
            &nic.gateway,
        ));
    }

    // The installer sets no firewall policy — that is the operator's to decide,
    // and a firewall appliance that ships wide open because of its own installer
    // would be the worst possible default. The one exception is asked for
    // explicitly: the appliance denies inbound by default, so an address
    // configured above would otherwise leave the box installed and unreachable.
    // One rule, one port, one zone.
    if a.permit_ssh {
        let mut zones: Vec<&str> = configured.iter().map(|n| n.zone.as_str()).collect();
        zones.sort_unstable();
        zones.dedup();
        for zone in zones {
            let rule = format!("install-ssh-{zone}");
            let rule = word(&rule);
            let zone = word(zone);
            out.push(format!("set firewall rule {rule} from {zone}"));
            out.push(format!("set firewall rule {rule} proto tcp"));
            out.push(format!("set firewall rule {rule} port 22"));
            out.push(format!("set firewall rule {rule} action accept"));
        }
    }
    out
}

/// Turn the collected lines into a validated appliance document.
pub(crate) fn config(lines: &[String]) -> Result<String> {
    config_over(None, lines)
}

/// [`config`], with the lines applied over `base` instead of an empty
/// document: what they make of a configuration that already exists.
pub(crate) fn config_over(base: Option<&Appliance>, lines: &[String]) -> Result<String> {
    // A fresh in-memory draft cannot inherit a stale or attacker-prepared
    // PID-named temporary config. The interactive REPL prints command errors
    // and returns only an exit flag: it is not a transactional parser result.
    let mut session = session::Session::empty();
    if let Some(base) = base {
        session.replace_candidate(base.clone());
    }
    for (index, line) in lines.iter().enumerate() {
        // Never include the generated line in an error: it may carry a password.
        let words = repl::split_line(line)
            .with_context(|| format!("invalid installer command at step {}", index + 1))?;
        let args: Vec<&str> = words.iter().map(String::as_str).collect();
        anyhow::ensure!(
            args.first() == Some(&"set"),
            "invalid installer command at step {}",
            index + 1
        );
        session.set(&args[1..]).with_context(|| {
            // Never include the generated line: it may carry a password.
            format!("invalid installer configuration at step {}", index + 1)
        })?;
    }
    // `commit` is what runs `validate()`. A wizard that wrote an invalid
    // document would produce a box that will not boot into its own config.
    let appliance = session.commit()?;
    appliance.to_toml()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, install, passwd};

    fn wizard_answers() -> installer_tui::Answers {
        installer_tui::Answers {
            raid: install::Raid::None,
            picks: vec![0],
            keyboard: "us".into(),
            locale: "en_US.UTF-8".into(),
            timezone: "UTC".into(),
            hostname: "wizard-regression".into(),
            username: "admin".into(),
            password: "installer-test-password".into(),
            ssh_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc qa@example".into(),
            encrypt: false,
            passphrase: String::new(),
            nics: vec![installer_tui::NicPlan {
                name: "eth0".into(),
                configure: true,
                zone: "wan".into(),
                address: "dhcp".into(),
                gateway: String::new(),
            }],
            permit_ssh: true,
        }
    }

    /// What the installer generated before the account and interface lines
    /// became shared: the split must not change a single line or its order.
    #[test]
    fn the_installer_lines_are_unchanged_by_the_shared_builders() {
        let mut answers = wizard_answers();
        answers.ssh_key.clear();
        answers.nics[0].address = "192.0.2.10/24".into();
        answers.nics[0].gateway = "192.0.2.1".into();
        assert_eq!(
            lines_from(&answers),
            [
                "set system keyboard us",
                "set system locale en_US.UTF-8",
                "set system timezone UTC",
                "set system hostname wizard-regression",
                "set system login admin password installer-test-password",
                "set system group operators permission read-write",
                "set system login admin group operators",
                "set services ssh port 22",
                "set services ssh password-authentication true",
                "set interface eth0 zone wan",
                "set interface eth0 address 192.0.2.10/24",
                "set protocols static 0.0.0.0/0 via 192.0.2.1",
                "set firewall rule install-ssh-wan from wan",
                "set firewall rule install-ssh-wan proto tcp",
                "set firewall rule install-ssh-wan port 22",
                "set firewall rule install-ssh-wan action accept",
            ]
        );
    }

    #[test]
    fn one_password_rule_for_every_front_end() {
        assert_eq!(
            password_problem("short", "short"),
            Some("the password must be at least 8 characters")
        );
        assert_eq!(
            password_problem("long enough", "long enougH"),
            Some("the two passwords do not match")
        );
        assert_eq!(password_problem("long enough", "long enough"), None);
    }

    #[test]
    fn wizard_preserves_the_supplied_ssh_key_and_keeps_key_only_authentication() {
        let answers = wizard_answers();
        let lines = lines_from(&answers);
        let document = config(&lines).unwrap();
        let appliance = config::Appliance::from_toml(&document).unwrap();
        assert_eq!(appliance.system.logins[0].ssh_keys, [answers.ssh_key]);
        assert!(!appliance.services.ssh.password_authentication);
    }

    #[test]
    fn wizard_without_a_key_permits_the_password_it_collected() {
        let mut answers = wizard_answers();
        answers.ssh_key.clear();
        let document = config(&lines_from(&answers)).unwrap();
        let appliance = config::Appliance::from_toml(&document).unwrap();
        assert!(appliance.system.logins[0].ssh_keys.is_empty());
        assert!(appliance.services.ssh.password_authentication);
        assert!(
            passwd::verify(
                &answers.password,
                appliance.system.logins[0]
                    .hashed_password
                    .as_deref()
                    .unwrap()
            )
            .unwrap()
        );
    }

    #[test]
    fn wizard_rejects_an_unknown_generated_path_instead_of_printing_and_continuing() {
        let lines = vec![
            "set system hostname wizard-regression".into(),
            "set system login admin public-key wrong-old-generator-path".into(),
        ];
        assert!(config(&lines).is_err());
    }

    #[test]
    fn wizard_preserves_password_spaces_quotes_hash_and_backslash_exactly() {
        let mut answers = wizard_answers();
        answers.ssh_key.clear();
        answers.password = "#with  repeated spaces \"quoted\" \\ tail".into();
        let document = config(&lines_from(&answers)).unwrap();
        let appliance = config::Appliance::from_toml(&document).unwrap();
        assert!(
            passwd::verify(
                &answers.password,
                appliance.system.logins[0]
                    .hashed_password
                    .as_deref()
                    .unwrap()
            )
            .unwrap()
        );
    }

    #[test]
    fn wizard_words_round_trip_through_the_real_cli_lexer() {
        for value in [
            "",
            "simple",
            "two  spaces",
            "#comment",
            "a\\b",
            "\"quoted\"",
            "wide 文字",
        ] {
            assert_eq!(repl::split_line(&word(value)).unwrap(), [value]);
        }
        // No value may hold a control character (audit 8b6181, CTRL-08), so a
        // tab collected by the installer is refused rather than smuggled.
        assert!(repl::split_line(&word("tab\t")).is_err());
    }

    #[test]
    fn wizard_review_never_reveals_a_partial_multiword_password() {
        for secret in [
            "simple-secret",
            "secret first last",
            "#first  \"middle\" \\last",
        ] {
            let line = format!("set system login admin password {}", word(secret));
            assert_eq!(
                review_line(&line),
                "set system login admin password ********"
            );
        }
        let public = "set system hostname wizard-regression";
        assert_eq!(review_line(public), public);
    }

    #[test]
    fn wizard_rejects_operational_or_non_set_lines() {
        assert!(config(&["show".into()]).is_err());
        assert!(config(&["exit".into()]).is_err());
    }
}
