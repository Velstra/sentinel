//! Why a first-boot configuration was refused, where an operator can read it.
//!
//! A seed document the validation refuses leaves the box on its factory
//! default: no account and no address. The reason went to the journal only,
//! which nobody can read on such a box. The boot seed now leaves it beside the
//! saved configuration ([`record`]), and the first-boot setup on the console,
//! the login prompt (`/run/issue.d`) and `show system` repeat it ([`current`]).
//!
//! **How long.** The import runs on the first boot only, so the reason must
//! outlive a reboot. It carries the digest of the factory default it was left
//! with, and holds only while that is still the saved configuration and
//! nothing has been committed since the boot. No writer of a configuration has
//! to remember to clear it.
//!
//! **No secrets.** A seed carries password hashes, VPN and routing keys, and
//! the readers here include whoever stands at the console. [`explain`] is the
//! only way an error about a document becomes text: it never quotes the
//! document line a TOML error points at, only its position, never quotes the
//! value serde rejected, and replaces every value under a secret-looking
//! setting, the credentials inside URLs included.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::UnknownSettings;
use crate::redact::{REDACTED, SECRET_FIELDS, SECRET_LISTS};

/// Where the login prompt picks the notice up: every getty of the image reads
/// `/run/issue.d/*.issue` (nix/velstra-service.nix refreshes it before each).
pub(crate) const ISSUE: &str = "/run/issue.d/50-sentinel-seed.issue";
/// The most of a reason that is kept; a console shows it on a dozen lines.
const MAX_REASON: usize = 1000;
/// Bounds what a damaged record can make a reader load.
const MAX_RECORD_BYTES: u64 = 64 * 1024;
const NOTICE_WIDTH: usize = 76;
/// A secret at least this long is replaced wherever it stands, a shorter one
/// only as a word of its own: the PIN `1` must not blank out every number.
const ANYWHERE_MIN_LEN: usize = 8;

/// The tables a secret is set in, list positions left out. A name nobody knows
/// there may be the secret itself, typed on the wrong side of the `=`.
const SECRET_TABLES: &[&str] = &[
    "fleet",
    "interface",
    "interface.pppoe",
    "interface.wireless",
    "interface.wireless.wpa",
    "interface.wwan",
    "pki",
    "pki.ca",
    "pki.certificate",
    "protocols.bfd",
    "protocols.bgp.neighbor",
    "protocols.isis",
    "protocols.ospf",
    "protocols.spb",
    "services.alerts",
    "services.alerts.mail",
    "services.dyndns",
    "services.portal",
    "services.pppoe-server.user",
    "services.snmp",
    "system.aaa.ldap",
    "system.aaa.radius",
    "system.aaa.tacacs",
    "system.config-sync",
    "system.ha-witness",
    "system.login",
    "update",
    "update.channels",
    "vpn.ipsec",
    "vpn.openconnect",
    "vpn.openconnect.user",
    "vpn.wireguard",
    "vpn.wireguard.peer",
];

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    /// Where the document came from and why it was refused.
    reason: String,
    /// SHA-256 of the factory default the box was left with.
    factory_sha256: String,
}

// ── the record ──────────────────────────────────────────────────────────────

fn record_path(config: &Path) -> PathBuf {
    config.with_file_name("seed-refused.json")
}

fn digest(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Leave `reason` for a box about to start from `factory`. World-readable:
/// `reason` carries no secret ([`explain`]).
pub(crate) fn record(config: &Path, factory: &[u8], reason: &str) -> Result<()> {
    let record = Record {
        reason: one_line(reason),
        factory_sha256: digest(factory),
    };
    let path = record_path(config);
    crate::factory_seed::install_seed(&path, &serde_json::to_vec(&record)?, 0o644, None)
        .with_context(|| format!("recording the refused seed in {}", path.display()))
}

/// Drop the record of an earlier first boot.
pub(crate) fn forget(config: &Path) {
    let path = record_path(config);
    if let Err(error) = std::fs::remove_file(&path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("warning: removing {}: {error}", path.display());
    }
}

/// Why this box's seed was refused, while that still explains its state: the
/// saved configuration is the factory default the refusal left, and nothing
/// was committed since the boot (`running` is absent until then).
pub(crate) fn current(config: &Path, running: &Path) -> Option<String> {
    use std::io::Read;
    let committed = std::fs::symlink_metadata(running)
        .err()
        .is_none_or(|error| error.kind() != std::io::ErrorKind::NotFound);
    if committed {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(record_path(config))
        .ok()?
        .take(MAX_RECORD_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    let record: Record = serde_json::from_str(&text).ok()?;
    let saved = std::fs::read(config).ok()?;
    (digest(&saved) == record.factory_sha256).then(|| one_line(&record.reason))
}

// ── what is said ────────────────────────────────────────────────────────────

/// `error`, met while checking `document`, as one line that quotes no secret
/// of the document.
pub(crate) fn explain(document: &str, error: &anyhow::Error) -> String {
    let toml_error = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<toml::de::Error>());
    let text = match toml_error {
        // Its Display quotes the whole line the error is on.
        Some(error) => {
            let message = without_value(error.message());
            match error.span() {
                Some(span) => {
                    let (line, column) = position(document, span.start);
                    format!("line {line}, column {column}: {message}")
                }
                None => message,
            }
        }
        None => match error.downcast_ref::<UnknownSettings>() {
            Some(UnknownSettings(paths)) => unknown_settings(document, paths),
            None => format!("{error:#}"),
        },
    };
    let mut secrets = document_secrets(document);
    secrets.extend(unknown_names_beside_secrets(document));
    one_line(&scrub(&text, &secrets))
}

/// Where a setting stands: the tables and list positions above it, its own
/// name, and the byte offset of that name.
struct Place {
    tables: Vec<String>,
    name: String,
    at: usize,
}

impl Place {
    fn beside_secrets(&self) -> bool {
        let table: Vec<&str> = self
            .tables
            .iter()
            .map(String::as_str)
            .filter(|part| part.parse::<usize>().is_err())
            .collect();
        SECRET_TABLES.contains(&table.join(".").as_str())
    }
}

/// Find the setting `serde_ignored` calls `path`. Its spelling is ambiguous (a
/// name may hold a dot), so the document decides, not the dots.
fn place_of(document: &str, path: &str) -> Option<Place> {
    fn in_table(
        table: &toml::de::DeTable<'_>,
        path: &str,
        tables: &mut Vec<String>,
    ) -> Option<Place> {
        table.iter().find_map(|(key, value)| {
            let name: &str = key.get_ref();
            let below = path.strip_prefix(name)?;
            if below.is_empty() {
                return Some(Place {
                    tables: tables.clone(),
                    name: name.to_string(),
                    at: key.span().start,
                });
            }
            let below = below.strip_prefix('.')?;
            tables.push(name.to_string());
            let found = in_value(value.get_ref(), below, tables);
            tables.pop();
            found
        })
    }
    fn in_value(
        value: &toml::de::DeValue<'_>,
        path: &str,
        tables: &mut Vec<String>,
    ) -> Option<Place> {
        // An optional table is one step of its own.
        let path = path.trim_start_matches("?.");
        match value {
            toml::de::DeValue::Table(table) => in_table(table, path, tables),
            toml::de::DeValue::Array(items) => {
                let (index, below) = path.split_once('.')?;
                let item = items.get(index.parse::<usize>().ok()?)?;
                tables.push(index.to_string());
                let found = in_value(item.get_ref(), below, tables);
                tables.pop();
                found
            }
            _ => None,
        }
    }
    let table = toml::de::DeTable::parse(document).ok()?;
    in_table(table.get_ref(), path, &mut Vec::new())
}

/// What [`UnknownSettings`] says, without a name that may be a secret.
fn unknown_settings(document: &str, paths: &[String]) -> String {
    let named: Vec<String> = paths
        .iter()
        .map(|path| match place_of(document, path) {
            Some(place) if place.beside_secrets() => format!(
                "line {}: unknown setting in `{}`",
                position(document, place.at).0,
                place.tables.join(".")
            ),
            Some(_) => format!("unknown field `{path}`"),
            None => "an unknown setting".to_string(),
        })
        .collect();
    format!(
        "{}: not a setting this version of Sentinel knows",
        named.join(", ")
    )
}

/// The unknown names in tables that hold secrets, for every other error.
fn unknown_names_beside_secrets(document: &str) -> Vec<String> {
    let mut paths = Vec::new();
    if let Ok(parsed) = toml::Deserializer::parse(document) {
        // Where it stops with an error, the names before that are known.
        let _ = serde_ignored::deserialize::<_, _, crate::config::Appliance>(parsed, |path| {
            paths.push(path.to_string())
        });
    }
    paths
        .iter()
        .filter_map(|path| place_of(document, path))
        .filter(Place::beside_secrets)
        .map(|place| place.name)
        .collect()
}

/// The 1-based line and column of byte `at`.
fn position(document: &str, at: usize) -> (usize, usize) {
    let before = document.get(..at).unwrap_or(document);
    let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
    (
        before.matches('\n').count() + 1,
        before[line_start..].chars().count() + 1,
    )
}

/// A serde message without the value it rejected: ``invalid type: string
/// "x", expected a boolean`` and ``unknown variant `x`, expected ...``.
fn without_value(message: &str) -> String {
    let quotes_a_value = ["invalid type: ", "invalid value: ", "unknown variant "]
        .iter()
        .any(|prefix| message.starts_with(prefix));
    match (message.find(['"', '`']), message.rfind(", expected")) {
        (Some(value), Some(expected)) if quotes_a_value && value < expected => {
            format!("{}{}", message[..value].trim_end(), &message[expected..])
        }
        _ => message.to_string(),
    }
}

/// Whether the value of a setting called `name` may be a secret. Wider than
/// [`SECRET_FIELDS`], since a refused document may misspell a setting, and it
/// covers the public keys and key files too: a private key may stand there.
fn may_hold_secret(name: &str) -> bool {
    const PARTS: &[&str] = &[
        "secret",
        "pas",
        "psk",
        "token",
        "totp",
        "credential",
        "key",
        "pwd",
    ];
    // Settings about a secret, none of whose values is one.
    const ABOUT: &[&str] = &["-type", "-id", "-authentication", "-protection"];
    let name = name.to_ascii_lowercase().replace('_', "-");
    SECRET_FIELDS.contains(&name.as_str())
        || SECRET_LISTS.contains(&name.as_str())
        || (PARTS.iter().any(|part| name.contains(part))
            && !ABOUT.iter().any(|end| name.ends_with(end)))
}

/// Everything in `document` that must not be repeated, longest first.
fn document_secrets(document: &str) -> Vec<String> {
    fn collect(value: &toml::Value, name: &str, secret: bool, out: &mut Vec<String>) {
        match value {
            toml::Value::Table(table) => {
                for (key, value) in table {
                    collect(value, key, secret || may_hold_secret(key), out);
                }
            }
            // A BGP `community` is a list of route tags, the SNMP one a
            // password.
            toml::Value::Array(items) => {
                for item in items {
                    collect(item, name, secret && name != "community", out);
                }
            }
            toml::Value::String(text) => {
                if secret {
                    out.push(text.clone());
                    out.extend(text.lines().map(str::to_string));
                }
                out.extend(url_credentials(text));
            }
            // An unquoted PIN or password. A numeric `key` is a tunnel's
            // demultiplexer.
            toml::Value::Integer(_) | toml::Value::Float(_) => {
                if secret && !name.ends_with("key") {
                    out.push(value.to_string());
                }
            }
            toml::Value::Boolean(_) | toml::Value::Datetime(_) => {}
        }
    }
    let Ok(table) = document.parse::<toml::Table>() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    collect(&toml::Value::Table(table), "", false, &mut found);
    let mut secrets: Vec<String> = found
        .iter()
        .flat_map(|secret| {
            let json = serde_json::Value::from(secret.as_str()).to_string();
            [
                secret.clone(),
                secret.trim().to_string(),
                // As `{:?}` and as JSON would quote it.
                secret.escape_debug().to_string(),
                json[1..json.len() - 1].to_string(),
            ]
        })
        .filter(|secret| !secret.is_empty())
        .collect();
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
    secrets
}

/// The user information and the query of every address in `text`: where one
/// carries a password or an API key. A scheme is not required, since settings
/// take plain `host/path` addresses and a refused one may be anything. The
/// user information ends at the last `@`, because a password may hold an
/// unencoded `/`, `?` or `#`; it is also taken from the authority alone, for a
/// URL with a later `@`.
fn url_credentials(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let listed = text.split(|c: char| c == ',' || c.is_whitespace());
    for address in std::iter::once(text).chain(listed) {
        let (has_scheme, rest) = match address.split_once("://") {
            Some((_, rest)) => (true, rest),
            None => (false, address),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        for part in [rest, authority] {
            let Some((user, _)) = part.rsplit_once('@') else {
                continue;
            };
            let password = user.split_once(':').map(|(_, password)| password);
            if has_scheme || password.is_some() {
                found.push(user.to_string());
                found.extend(password.map(str::to_string));
            }
        }
        if let Some((_, query)) = rest.split_once('?')
            && (has_scheme || query.contains('='))
        {
            found.push(query.to_string());
            found.extend(
                query
                    .split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .map(|(_, value)| value.to_string()),
            );
        }
    }
    found
}

/// `text` with every one of `secrets` replaced by the redaction marker.
fn scrub(text: &str, secrets: &[String]) -> String {
    secrets.iter().fold(text.to_string(), |text, secret| {
        if secret.len() >= ANYWHERE_MIN_LEN {
            return text.replace(secret.as_str(), REDACTED);
        }
        let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some(at) = rest.find(secret.as_str()) {
            let after = &rest[at + secret.len()..];
            out.push_str(&rest[..at]);
            let inside_a_word = word(out.chars().next_back()) || word(after.chars().next());
            out.push_str(if inside_a_word { secret } else { REDACTED });
            rest = after;
        }
        out + rest
    })
}

/// Characters that print nothing or change the order of what is printed (soft
/// hyphen, zero-width, bidirectional, variation selectors, tags): with one, a
/// message could read as something else than it says.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// `text` on one line of at most [`MAX_REASON`] characters, control and
/// invisible characters escaped: it goes to a terminal.
fn one_line(text: &str) -> String {
    let joined = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut line = String::new();
    for c in joined.chars() {
        if crate::textcheck::is_forbidden(c) || is_invisible(c) {
            line.extend(c.escape_unicode());
        } else {
            line.push(c);
        }
    }
    if line.chars().count() <= MAX_REASON {
        return line;
    }
    let kept: String = line.chars().take(MAX_REASON).collect();
    format!("{kept} ... (shortened)")
}

/// The refusal as the console setup and the login prompt show it.
pub(crate) fn notice(why: &str) -> String {
    let mut lines = vec!["The first-boot configuration found on this box was refused:".to_string()];
    let mut line = String::new();
    for word in why.split_whitespace() {
        if !line.is_empty() && line.chars().count() + word.chars().count() >= NOTICE_WIDTH - 2 {
            lines.push(format!("  {line}"));
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    lines.push(format!("  {line}"));
    lines.push(
        "Nothing of it was applied. A seed is read on the first boot only: correct it".into(),
    );
    lines.push("and boot a fresh disk, or configure this box by hand.".into());
    lines.join("\n") + "\n"
}

// ── the login prompt ────────────────────────────────────────────────────────

/// Before a getty starts: put the notice above its prompt, or take it away.
pub(crate) fn publish_issue(config: &Path, running: &Path, issue: &Path) -> Result<()> {
    let Some(why) = current(config, running) else {
        return match std::fs::remove_file(issue) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(error).with_context(|| format!("removing {}", issue.display()))
            }
            _ => Ok(()),
        };
    };
    // agetty expands backslash escapes in an issue file.
    let text = format!("{}\n", notice(&why).replace('\\', "\\\\"));
    crate::system::install_file(issue, &text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_seed::validate;

    const FACTORY: &[u8] = b"[system]\nhostname = \"sentinel-fw\"\n";
    const WHY: &str = "/dev/sr0:/appliance.toml: line 3, column 1: duplicate key";

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    impl Scratch {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "sentinel-seed-refusal-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }
        fn config(&self) -> PathBuf {
            self.0.join("appliance.toml")
        }
        fn running(&self) -> PathBuf {
            self.0.join("running.toml")
        }
    }

    fn explained(document: &str) -> String {
        explain(document, &validate(document).expect_err(document))
    }

    // ── the record ──────────────────────────────────────────────────────────

    #[test]
    fn a_refusal_is_reported_until_a_configuration_is_committed_or_saved() {
        let dir = Scratch::new("lifetime");
        let (config, running) = (dir.config(), dir.running());
        std::fs::write(&config, FACTORY).unwrap();
        assert_eq!(current(&config, &running), None);
        record(&config, FACTORY, WHY).unwrap();
        assert_eq!(current(&config, &running).as_deref(), Some(WHY));
        // Committed, not saved: gone. Put back (a failed save): true again.
        std::fs::write(&running, "x").unwrap();
        assert_eq!(current(&config, &running), None);
        std::fs::remove_file(&running).unwrap();
        assert_eq!(current(&config, &running).as_deref(), Some(WHY));
        // Saved: gone for good.
        std::fs::write(&config, "[system]\nhostname = \"edge\"\n").unwrap();
        assert_eq!(current(&config, &running), None);
    }

    #[test]
    fn a_forgotten_or_damaged_record_reports_nothing() {
        let dir = Scratch::new("damaged");
        let (config, running) = (dir.config(), dir.running());
        std::fs::write(&config, FACTORY).unwrap();
        record(&config, FACTORY, WHY).unwrap();
        forget(&config);
        assert_eq!(current(&config, &running), None);
        forget(&config);
        for damaged in ["", "{", "[]", "{\"reason\": 1}"] {
            std::fs::write(record_path(&config), damaged).unwrap();
            assert_eq!(current(&config, &running), None, "{damaged:?}");
        }
        assert_eq!(current(&dir.0.join("absent.toml"), &running), None);
    }

    #[test]
    fn the_record_is_readable_by_whoever_runs_show() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("mode");
        record(&dir.config(), FACTORY, WHY).unwrap();
        let mode = std::fs::metadata(record_path(&dir.config()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o644);
    }

    // ── what is said ────────────────────────────────────────────────────────

    #[test]
    fn a_validation_error_is_repeated_in_full() {
        let text = explained(
            "[system]\nhostname = \"fw\"\n[zone.lan]\n[zone.fw]\nlocal = true\n[[interface]]\nname = \"eth0\"\nzone = \"lan\"\n\
             [[rule]]\nname = \"web\"\nfrom = \"lan\"\nproto = \"tcp\"\nport = \"1-60000\"\naction = \"accept\"\n",
        );
        assert!(text.contains("web") && text.contains("1024"), "{text}");
        let text =
            explained("[system]\nhostname = \"fw\"\n[services.unknown-thing]\nenable = true\n");
        assert!(text.contains("unknown-thing"), "{text}");
    }

    #[test]
    fn a_syntax_error_names_the_place_and_never_quotes_the_line() {
        let text = explained("[system]\nhostname = \"fw\"\n\nsecret = \"hunter2hunter2\n");
        assert!(text.contains("line 4"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains(" | "), "{text}");
    }

    #[test]
    fn a_rejected_value_is_not_quoted_but_its_place_is() {
        let text = explained("[services.ssh]\nenable = \"hunter2, expected\"\n");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(
            text.contains("line 2, column 10") && text.contains("expected a boolean"),
            "{text}"
        );
        assert_eq!(
            without_value("unknown variant `hunter2`, expected one of `a`, `b`"),
            "unknown variant, expected one of `a`, `b`"
        );
        assert_eq!(
            without_value("invalid type: integer `12345678`, expected a string"),
            "invalid type: integer, expected a string"
        );
        assert_eq!(
            without_value("missing field `name`"),
            "missing field `name`"
        );
    }

    #[test]
    fn no_value_under_a_secret_looking_setting_survives() {
        let document = r#"
[system.config-sync]
secret = "config sync \"quoted\" secret"
[a]
private-key = "cHJpdmF0ZS1rZXktb2YtdGhlLXR1bm5lbA=="
passwrd = "typo-in-the-name"
pasword_file = "inline-instead-of-a-path"
pin = 4711
webhook = ["https://hooks.example/T000/B000/XXXX"]
ssh-key = ["-----BEGIN KEY-----\nAAAAprivateAAAA\n-----END KEY-----"]
url = "https://user:pa55@feeds.example/list?apikey=0123456789"
community = "r0"
[[b]]
community = ["65000:100"]
auth-type = "md5"
password-authentication = true
key = 7
"#;
        let secrets = document_secrets(document);
        for secret in [
            "config sync \"quoted\" secret",
            "cHJpdmF0ZS1rZXktb2YtdGhlLXR1bm5lbA==",
            "typo-in-the-name",
            "inline-instead-of-a-path",
            "4711",
            "https://hooks.example/T000/B000/XXXX",
            "AAAAprivateAAAA",
            "pa55",
            "0123456789",
            "r0",
        ] {
            for quoted in [secret.to_string(), format!("{secret:?}")] {
                let text = scrub(&format!("setting {quoted} is wrong"), &secrets);
                assert!(!text.contains(secret), "{secret}: {text}");
                assert!(
                    text.contains("setting") && text.contains("is wrong"),
                    "{text}"
                );
            }
        }
        // What is not secret stays readable, and a short secret does not eat
        // the words it happens to be part of.
        for plain in [
            "65000:100",
            "md5",
            "true",
            "key 7",
            "protocol",
            "feeds.example",
        ] {
            assert_eq!(scrub(plain, &secrets), plain);
        }
    }

    #[test]
    fn credentials_in_an_address_are_redacted_with_and_without_a_scheme() {
        for (address, password) in [
            ("admin:pw@10.0.0.2", "pw"),
            ("admin:pw@updates.example/x", "pw"),
            ("https://admin:pw@updates.example/x", "pw"),
            ("https://admin:pa/s?s#w@updates.example/x", "pa/s?s#w"),
            ("admin:pa/s?s#w@updates.example/x", "pa/s?s#w"),
            ("https://admin:pw@updates.example/x?mail=a@b", "pw"),
            ("10.0.0.3, admin:pw@10.0.0.2 other:pw@10.0.0.4", "pw"),
            ("updates.example/x?apikey=pw", "pw"),
            ("https://pw@updates.example/", "pw"),
        ] {
            let document = format!("peer = [{address:?}]\n");
            let secrets = document_secrets(&document);
            for said in std::iter::once(address).chain(address.split([',', ' '])) {
                let text = scrub(&format!("peer {said:?} is not an address"), &secrets);
                assert!(!text.contains(password), "{address}: {text}");
                assert!(text.contains("is not an address"), "{text}");
            }
        }
        for plain in [
            "ops@example.com",
            "2001:db8::1",
            "https://updates.example/x",
        ] {
            assert!(document_secrets(&format!("a = {plain:?}\n")).is_empty());
        }
        let text = explained(
            "[system]\nhostname = \"fw\"\n[system.config-sync]\npeer = [\"admin:pw@10.0.0.2\"]\n",
        );
        assert!(!text.contains("pw") && text.contains("10.0.0.2"), "{text}");
    }

    #[test]
    fn everything_below_a_secret_setting_is_a_secret() {
        let secrets =
            document_secrets("[a.password]\nvalue = \"hunter2\"\n[a.password.b]\nc = [\"x9y8\"]\n");
        assert!(secrets.iter().any(|s| s == "hunter2"), "{secrets:?}");
        assert!(secrets.iter().any(|s| s == "x9y8"), "{secrets:?}");
    }

    #[test]
    fn a_secret_typed_as_a_setting_name_is_not_echoed() {
        const HEAD: &str = "[system]\nhostname = \"fw\"\n";
        for (tail, table) in [
            (
                "[[system.login]]\nusername = \"a\"\nhunter2hunter2 = true\n",
                "system.login.0",
            ),
            (
                "[[system.login]]\nusername = \"a\"\n\"hunter2.hunter2\" = true\n",
                "system.login.0",
            ),
            ("[system.config-sync]\nhunter2 = 1\n", "system.config-sync"),
            (
                "[system.config-sync]\nhunter2.hunter2 = 1\n",
                "system.config-sync",
            ),
            ("[protocols.ospf]\nhunter2 = 1\n", "protocols.ospf"),
        ] {
            let text = explained(&format!("{HEAD}{tail}"));
            assert!(!text.contains("hunter2"), "{text}");
            assert!(
                text.contains("unknown setting") && text.contains(&format!("`{table}`")),
                "{text}"
            );
            assert!(text.contains("line "), "{text}");
        }
        // The name of an unknown setting under such a table stays out of every
        // other error as well.
        let text = explained(&format!(
            "{HEAD}[system.config-sync]\nhunter2hunter2 = \"a\\nb\"\n"
        ));
        assert!(!text.contains("hunter2"), "{text}");
        // Where no secret belongs, the name is what the operator needs.
        let text = explained(&format!("{HEAD}[services.unknown-thing]\nenable = true\n"));
        assert!(text.contains("`services.unknown-thing`"), "{text}");
    }

    #[test]
    fn a_path_is_resolved_by_the_document_not_by_its_dots() {
        let document = "[a]\nx = 1\n[ab]\n\"c.d\" = 1\n[[ab.e]]\n[[ab.e]]\nf = 1\n";
        for (path, tables, name) in [
            ("ab.c.d", "ab", "c.d"),
            ("ab.e.1.f", "ab/e/1", "f"),
            ("a.?.x", "a", "x"),
        ] {
            let place = place_of(document, path).expect(path);
            assert_eq!(
                (place.tables.join("/").as_str(), place.name.as_str()),
                (tables, name)
            );
        }
        assert!(place_of(document, "ab.nothing").is_none());
    }

    /// [`SECRET_TABLES`] against the model: every table the fixtures set a
    /// secret in is listed.
    #[test]
    fn every_table_with_a_secret_is_known() {
        fn tables(value: &toml::Value, at: &str, out: &mut std::collections::BTreeSet<String>) {
            match value {
                toml::Value::Table(table) => {
                    for (key, child) in table {
                        let secret = child.is_str() && SECRET_FIELDS.contains(&key.as_str());
                        if secret || SECRET_LISTS.contains(&key.as_str()) {
                            out.insert(at.to_string());
                        }
                        let below = if at.is_empty() {
                            key.clone()
                        } else {
                            format!("{at}.{key}")
                        };
                        tables(child, &below, out);
                    }
                }
                toml::Value::Array(items) => items.iter().for_each(|item| tables(item, at, out)),
                _ => {}
            }
        }
        let dir = Scratch::new("tables");
        let mut found = std::collections::BTreeSet::new();
        for appliance in [
            crate::redact::every_secret_fixture(&dir.0.join("full.toml")),
            crate::redact::spb_secret_fixture(&dir.0.join("spb.toml")),
        ] {
            let document = appliance.to_toml().unwrap().parse().unwrap();
            tables(&toml::Value::Table(document), "", &mut found);
        }
        let missing: Vec<_> = found
            .iter()
            .filter(|table| !SECRET_TABLES.contains(&table.as_str()))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// Real validation errors about secrets, through the real validation.
    #[test]
    fn no_real_refusal_carries_the_secret_it_is_about() {
        for (document, secret) in [
            (
                "[system]\nhostname = \"fw\"\n[[system.login]]\nusername = \"admin\"\npassword = \"hunter2hunter2\"\n",
                "hunter2",
            ),
            (
                "[system]\nhostname = \"fw\"\n[[system.login]]\nusername = \"admin\"\nhashed-password = \"hunter2hunter2\"\n",
                "hunter2",
            ),
            (
                "[system]\nhostname = \"fw\"\n[[system.login]]\nusername = \"admin\"\nssh-key = [\"hunter2hunter2\"]\n",
                "hunter2",
            ),
            (
                "[system]\nhostname = \"fw\"\n[[system.login]]\nusername = \"admin\"\ntotp = \"hunter2hunter2!\"\n",
                "hunter2",
            ),
            (
                "[system]\nhostname = \"fw\"\n[[system.login]]\nusername = \"admin\"\nhashed-password = 31337\n",
                "31337",
            ),
            (
                "[system]\nhostname = \"fw\"\n[system.config-sync]\nsecret = \"hunter2\\nhunter2\"\npeer = [\"192.0.2.1\"]\n",
                "hunter2",
            ),
            (
                "[system]\nhostname = \"fw\"\n[services.alerts]\nwebhook = [\"hunter2://hunter2\"]\n",
                "hunter2",
            ),
        ] {
            let text = explained(document);
            println!("{text}");
            assert!(!text.contains(secret), "{document}\n{text}");
        }
    }

    /// The document that sets every secret the model has, made invalid.
    #[test]
    fn a_broken_document_with_every_secret_leaks_none() {
        let dir = Scratch::new("every");
        let full = crate::redact::every_secret_fixture(&dir.0.join("full.toml"));
        let text = full.to_toml().unwrap();
        let secrets = crate::redact::every_secret_value(&full);
        assert!(secrets.len() > 10);
        let known = document_secrets(&text);
        for secret in &secrets {
            assert!(known.contains(secret), "{secret} is not recognised");
        }
        for broken in [
            format!("{text}\n[services.unknown-thing]\nenable = true\n"),
            format!("{text}\n[[rule]]\nname = 5\n"),
            text.replacen(" = \"", " = ", 1),
        ] {
            let said = explained(&broken);
            for secret in &secrets {
                assert!(!said.contains(secret.as_str()), "{secret}: {said}");
            }
        }
    }

    /// Every secret the model has, each in turn replaced by values validation
    /// refuses. No part of one may come back, not only the whole of it.
    #[test]
    fn no_part_of_a_malformed_secret_comes_back() {
        const MARK: &str = "Zq7Xw9Kd2Lm5Np8Rt4Vb";
        fn places(value: &toml::Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
            let children: Vec<(String, &toml::Value)> = match value {
                toml::Value::Table(t) => t.iter().map(|(k, v)| (k.clone(), v)).collect(),
                toml::Value::Array(a) => {
                    let numbered = a.iter().enumerate();
                    numbered.map(|(i, v)| (i.to_string(), v)).collect()
                }
                _ => return,
            };
            for (key, child) in children {
                at.push(key.clone());
                let listed = at.len() > 1 && SECRET_LISTS.contains(&at[at.len() - 2].as_str());
                if child.is_str() && (listed || SECRET_FIELDS.contains(&key.as_str())) {
                    out.push(at.clone());
                }
                places(child, at, out);
                at.pop();
            }
        }
        let dir = Scratch::new("malformed");
        let full = crate::redact::every_secret_fixture(&dir.0.join("full.toml"));
        let text = full.to_toml().unwrap();
        let document = toml::Value::Table(text.parse().unwrap());
        let mut found = Vec::new();
        places(&document, &mut Vec::new(), &mut found);
        assert!(found.len() > 10, "{found:?}");
        let mut refused = 0;
        for place in &found {
            for bad in [
                toml::Value::from(MARK),
                toml::Value::from(format!("{MARK} \"{MARK}\\")),
                toml::Value::from(format!("{MARK}\n{MARK}")),
                toml::Value::from(format!("ftp://{MARK}:{MARK}@{MARK}/{MARK}?{MARK}")),
                toml::Value::from(format!("{MARK}:{MARK},{MARK}={MARK}")),
                toml::Value::from(MARK.repeat(80)),
                toml::Value::from(vec![MARK]),
            ] {
                let mut changed = document.clone();
                let slot = place.iter().fold(&mut changed, |v, key| match v {
                    toml::Value::Array(items) => &mut items[key.parse::<usize>().unwrap()],
                    other => &mut other[key.as_str()],
                });
                *slot = bad;
                let changed = toml::to_string(&changed).unwrap();
                let Err(error) = validate(&changed) else {
                    continue;
                };
                refused += 1;
                let said = explain(&changed, &error);
                for at in 0..=MARK.len() - 5 {
                    let part = &MARK[at..at + 5];
                    assert!(!said.contains(part), "{place:?}: {said}");
                }
            }
        }
        assert!(refused > found.len(), "{refused} of {}", found.len());
    }

    #[test]
    fn the_text_is_one_bounded_line_without_control_characters() {
        let line = one_line("a\n  b\t\u{1b}[31mc");
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(line.starts_with("a b "), "{line:?}");
        let long = one_line(&"é".repeat(5000));
        assert!(long.chars().count() <= MAX_REASON + 60, "{}", long.len());
        assert!(long.ends_with("(shortened)"));
    }

    #[test]
    fn characters_that_reorder_or_hide_text_are_escaped_in_names_too() {
        for c in [
            '\u{ad}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{e0041}',
        ] {
            let line = one_line(&format!("a{c}b"));
            assert_eq!(line, format!("a{}b", c.escape_unicode()));
            assert_eq!(one_line(&line), line);
        }
        assert_eq!(one_line("zone dmz-ü \"日本\""), "zone dmz-ü \"日本\"");
        // A login name stands unquoted in this error.
        let text = explained(
            "[system]\nhostname = \"fw\"\n[[system.login]]\nusername = \"ad\\u202Emin\"\nssh-key = [\"x\"]\n",
        );
        assert!(text.contains("ad\\u{202e}min"), "{text}");
    }

    // ── the login prompt ────────────────────────────────────────────────────

    #[test]
    fn the_login_prompt_file_follows_the_refusal() {
        let dir = Scratch::new("issue");
        let (config, running) = (dir.config(), dir.running());
        let issue = dir.0.join("issue.d/50-sentinel-seed.issue");
        std::fs::write(&config, FACTORY).unwrap();
        // A box without a refused seed: no file, no directory.
        publish_issue(&config, &running, &issue).unwrap();
        assert!(!issue.parent().unwrap().exists());
        record(&config, FACTORY, "/dev/sr0:/appliance.toml: a\\nb").unwrap();
        publish_issue(&config, &running, &issue).unwrap();
        let text = std::fs::read_to_string(&issue).unwrap();
        // The login prompt expands backslash escapes in this file.
        assert!(text.contains("a\\\\nb"), "{text}");
        assert!(text.contains("refused"), "{text}");
        std::fs::write(&running, "x").unwrap();
        publish_issue(&config, &running, &issue).unwrap();
        assert!(!issue.exists());
    }

    #[test]
    fn the_notice_wraps_and_keeps_every_word() {
        let why = format!("/dev/sr0:/appliance.toml: {}", "word ".repeat(60).trim());
        let text = notice(&why);
        assert!(text.lines().all(|l| l.chars().count() <= 78), "{text}");
        assert_eq!(text.matches("word").count(), 60);
        assert!(text.contains("/dev/sr0:/appliance.toml:"));
    }
}
