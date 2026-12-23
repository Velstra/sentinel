//! Keeping secrets out of what is read back.
//!
//! The appliance stores its secrets in its own configuration — a PSK, a
//! WireGuard private key, a RADIUS secret, the config-sync credential — and the
//! configuration is read back through more than one door: `GET /config`, the
//! full document the console edits, every `show` that renders it, and a peer's
//! `show` proxied through the stack view. One list of what is secret, used by
//! all of them, is the only way the doors stay in step: a second list is how
//! `/config` came to redact a BGP password while `show configuration commands`
//! printed it, and how both forgot the OSPF key.
//!
//! What a caller may see is a [`Disclosure`], decided from who is asking:
//!
//! - the **machine credential** (no account behind it — a peer firewall, or the
//!   operator holding the 0600 token file) sees everything;
//! - **every account**, read-write or read-only, local or signed in through
//!   RADIUS, TACACS+ or LDAP, sees no secret at all. "May change everything"
//!   is not "may read every key": a read-write account that could read the
//!   document could take every other administrator's TOTP seed and password
//!   hash, and every VPN and routing key, off the box in one request — and a
//!   stolen session token could do the same (audit 2026-11-27, P0-5b).
//!
//! Editing does not need the cleartext. Every door that takes a document back
//! reads the marker as "keep the secret that is there" ([`restore_redacted`]),
//! and admission refuses a marker that survives to a candidate
//! ([`marker_paths`]), so the marker is never stored as a value.

use std::ffi::OsStr;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::config::{Appliance, Permission};

/// Serialised-config field names that carry secret material. Redaction is by
/// name and by type, and it fails closed: any string value under one of these
/// keys is replaced, so a future secret field that uses one of these
/// conventional names is redacted the moment it exists, and a genuinely new
/// secret name is a one-line addition here. The guard test below reads the
/// configuration model's field names and fails on any secret-looking name that
/// is neither listed here nor explicitly argued to be harmless.
///
/// Type matters for `community`: the SNMP read community is a secret *string*,
/// while a BGP `community` is a *list* of route tags that is not secret — so only
/// string-valued occurrences are redacted, which leaves the BGP list alone. The
/// GRE tunnel `key` is a `u32`, so it is likewise never touched (and not listed).
pub const SECRET_FIELDS: &[&str] = &[
    "secret",
    "password",
    "passphrase",
    "psk",
    "preshared-key",
    "private-key",
    "hashed-password",
    "totp",
    "community",
    "ao-key",
    "pin",
    // The routing protocols' shared keys: OSPF and IS-IS authentication, the
    // global BFD key and the per-neighbour BFD key. Anyone holding one can
    // inject routes or tear sessions down — exactly what a read-only view of a
    // router must not hand out.
    "auth-key",
    "bfd-auth-key",
    // The MACsec connectivity association key: the link's whole encryption.
    "macsec-key",
    // The update channel's entitlement (`[[update.channels]] subscription-key`):
    // a bearer token that buys tested images — anyone holding it can consume
    // the subscription, so it never leaves through the read API.
    "subscription-key",
    "enrollment-token",
    // The HA witness key (`[system.ha-witness] key`): it cannot sign in to a
    // member, but whoever holds it can impersonate the witness to both and
    // decide which of them forwards. The only other `key` in the model is the
    // GRE tunnel key, a `u32`, which the string-only rule leaves alone.
    "key",
];

/// Serialised-config field names whose value is a *list* of secret strings:
/// every string element is redacted. An alert `webhook` is its own bearer
/// credential (an incoming-webhook URL carries the token that lets anyone
/// holding it post as the box), so a read-only reader must not see it.
pub const SECRET_LISTS: &[&str] = &["webhook"];

/// Where the machine credential lives in a serialised [`Appliance`]: the
/// config-sync secret (the peer credential the API accepts for config-sync and
/// pairing; since CTRL-01 no longer the local full-access token) and the HA
/// witness secret (the same pairing
/// credential, by the HA setup's own instruction). Paths, not names: a field
/// called `secret` elsewhere — a RADIUS secret — is an ordinary secret.
pub const MACHINE_CREDENTIALS: &[&[&str]] = &[
    &["system", "config-sync", "secret"],
    &["system", "ha-witness", "secret"],
];

/// What a redacted secret reads as — a marker, not an empty string, so a reader
/// can tell "a secret is set but hidden" apart from "unset". Every door uses the
/// same marker, so a document read back through one and written back through
/// another can recognise what it was not shown.
pub const REDACTED: &str = "__redacted__";

/// The environment variable through which the API tells the `show` it runs how
/// much to disclose. It can only ever *add* redaction: unset means the full
/// view (the CLI on the box, where whoever runs it can read the file anyway),
/// and a value this binary does not recognise means the strictest view.
pub const ENV: &str = "SENTINEL_REDACT";

/// How much of the configuration's secret material a reader is shown. Ordered
/// from most to least disclosed, so combining two requests is a `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Disclosure {
    /// Everything, the machine credential included.
    Full,
    /// Every secret except the machine credential.
    NoMachineCredential,
    /// No secret at all.
    NoSecrets,
}

impl Disclosure {
    /// What an authenticated caller may see: `user` is `None` for the machine
    /// credential, which has no account behind it.
    ///
    /// [`Self::NoMachineCredential`] is never the answer: it is still
    /// understood when a peer asks for it in [`ENV`] or the stack proxy's
    /// header, so an older member's request keeps meaning what it meant.
    pub fn for_caller(user: Option<&str>, permission: Permission) -> Self {
        match (user, permission.may_write()) {
            (None, true) => Disclosure::Full,
            _ => Disclosure::NoSecrets,
        }
    }

    /// The value [`ENV`] carries for this level, or `None` for [`Self::Full`],
    /// which is what an unset variable already means.
    pub fn env_value(self) -> Option<&'static str> {
        match self {
            Disclosure::Full => None,
            Disclosure::NoMachineCredential => Some("machine-credential"),
            Disclosure::NoSecrets => Some("secrets"),
        }
    }

    /// Read a level back from [`ENV`]'s value. Fails closed: anything but the
    /// two spellings [`Self::env_value`] writes is the strictest level, so a
    /// typo or a newer caller's word can never widen what is shown.
    pub fn from_env_value(value: Option<&OsStr>) -> Self {
        match value.map(|v| v.to_str()) {
            None => Disclosure::Full,
            Some(Some("machine-credential")) => Disclosure::NoMachineCredential,
            Some(_) => Disclosure::NoSecrets,
        }
    }

    /// The level this process was asked to show at.
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var_os(ENV).as_deref())
    }
}

/// Walk a serialised [`Appliance`] and replace every secret string in place.
/// Recurses through objects and arrays; only string values under a
/// [`SECRET_FIELDS`] key are touched, which is what leaves the BGP `community`
/// list and the numeric GRE `key` alone.
pub fn redact_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if v.is_string() && SECRET_FIELDS.contains(&k.as_str()) {
                    *v = Value::String(REDACTED.to_string());
                } else if let Some(items) = secret_list_mut(k, v) {
                    for item in items.iter_mut().filter(|item| item.is_string()) {
                        *item = Value::String(REDACTED.to_string());
                    }
                } else {
                    redact_secrets(v);
                }
            }
        }
        Value::Array(items) => {
            for v in items.iter_mut() {
                redact_secrets(v);
            }
        }
        _ => {}
    }
}

/// Replace only the machine credential(s) in a serialised [`Appliance`].
pub fn redact_machine_credential(value: &mut Value) {
    for path in MACHINE_CREDENTIALS {
        if let Some(slot) = pointer_mut(value, path).filter(|v| v.is_string()) {
            *slot = Value::String(REDACTED.to_string());
        }
    }
}

/// Redact a serialised [`Appliance`] down to `level`.
pub fn redact_value(value: &mut Value, level: Disclosure) {
    match level {
        Disclosure::Full => {}
        Disclosure::NoMachineCredential => redact_machine_credential(value),
        Disclosure::NoSecrets => redact_secrets(value),
    }
}

/// The same [`Appliance`] with its secrets replaced down to `level`.
///
/// Through JSON and back without validation: a redacted WireGuard key is not a
/// key, so the result would not validate — and it is never meant to. It exists
/// to be *rendered*, by the same renderers the full document goes through, so
/// every view that prints the configuration prints the marker in the same
/// place, rather than each renderer learning which of its lines are secret.
pub fn appliance(a: &Appliance, level: Disclosure) -> Result<Appliance> {
    if level == Disclosure::Full {
        return Ok(a.clone());
    }
    let mut value = serde_json::to_value(a).context("serialising the configuration")?;
    redact_value(&mut value, level);
    serde_json::from_value(value).context("re-reading the redacted configuration")
}

/// The fields that name an element of a list, in order of preference: an
/// interface, tunnel, group or channel by `name`, a login by `username`, a BGP
/// neighbour by `address`, an AAA server by `server`, a WireGuard peer by its
/// `public-key`. A marker inside a list element keeps the secret of the element
/// with the same name — never of whatever now sits at its old position, which
/// after a reorder or a delete is somebody else's secret.
const IDENTITY_FIELDS: &[&str] = &["name", "username", "address", "server", "public-key"];

/// Put back every secret a reader was shown only as [`REDACTED`].
///
/// A reader edits a document with its secrets replaced by the marker; when the
/// document comes back, the marker means "unchanged", never "set the secret to
/// this word". Each marker under a [`SECRET_FIELDS`] key is replaced by the
/// string at the same place in `current`, list elements matched by
/// [`IDENTITY_FIELDS`]. Any other value is a deliberate change and is kept.
///
/// Returns where a marker stands with no secret behind it — the element is
/// new, was renamed, or never had that secret. The caller refuses those: the
/// marker is no secret either, and storing it would make it the password.
pub fn restore_redacted(candidate: &mut Value, current: &Value) -> Vec<String> {
    let mut unmatched = Vec::new();
    restore_at(candidate, Some(current), "", &mut unmatched);
    unmatched
}

fn restore_at(
    candidate: &mut Value,
    current: Option<&Value>,
    path: &str,
    unmatched: &mut Vec<String>,
) {
    match candidate {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                let here = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let original = current.and_then(|c| c.get(key));
                if value.as_str() == Some(REDACTED) && SECRET_FIELDS.contains(&key.as_str()) {
                    match original.filter(|o| o.is_string()) {
                        Some(original) => *value = original.clone(),
                        None => unmatched.push(here),
                    }
                } else if let Some(items) = secret_list_mut(key, value) {
                    restore_list(items, original.and_then(Value::as_array), &here, unmatched);
                } else {
                    restore_at(value, original, &here, unmatched);
                }
            }
        }
        Value::Array(items) => {
            let originals = current.and_then(Value::as_array);
            for (index, item) in items.iter_mut().enumerate() {
                let label = identity(item)
                    .and_then(|(_, v)| v.as_str())
                    .map_or_else(|| format!("#{index}"), str::to_string);
                let original = originals.and_then(|o| counterpart(item, o));
                restore_at(item, original, &format!("{path}[{label}]"), unmatched);
            }
        }
        _ => {}
    }
}

/// The elements of `value` when it is a list of secrets ([`SECRET_LISTS`]).
fn secret_list_mut<'a>(key: &str, value: &'a mut Value) -> Option<&'a mut Vec<Value>> {
    SECRET_LISTS
        .contains(&key)
        .then(|| value.as_array_mut())
        .flatten()
}

/// Put back the secrets of a [`SECRET_LISTS`] list.
///
/// Its elements are bare strings with no name to match by, and the reader saw
/// every one as the same marker, so markers can only ever mean "the stored
/// list, unchanged". A list holding markers is therefore accepted in one shape
/// only: exactly as many markers as there are stored entries, first, then any
/// new literal entries (an unchanged list, or an append). Every other mix is
/// ambiguous: stored `[a, b, c]` sent back as `[marker, marker, d]` may have
/// deleted `b` or replaced `c`, and a moved marker says nothing about which
/// URL moved. Those lists are refused whole, untouched, with one entry in
/// `unmatched`; a list with no marker is a plain replacement.
fn restore_list(
    items: &mut [Value],
    originals: Option<&Vec<Value>>,
    path: &str,
    unmatched: &mut Vec<String>,
) {
    let is_marker = |v: &Value| v.as_str() == Some(REDACTED);
    if !items.iter().any(is_marker) {
        return;
    }
    let kept = originals.map_or(0, Vec::len);
    let unchanged_then_appended = kept > 0
        && items.len() >= kept
        && items[..kept].iter().all(is_marker)
        && !items[kept..].iter().any(is_marker)
        && originals
            .into_iter()
            .flatten()
            .all(|o| o.is_string() && !is_marker(o));
    if !unchanged_then_appended {
        unmatched.push(format!(
            "{path} (redacted URLs can only be kept all together and in order, with new \
             ones appended after them; to remove, replace or reorder one, send every URL)"
        ));
        return;
    }
    for (item, original) in items.iter_mut().zip(originals.into_iter().flatten()) {
        *item = original.clone();
    }
}

/// The field and value that name a list element, if it has one.
fn identity(item: &Value) -> Option<(&'static str, &Value)> {
    IDENTITY_FIELDS.iter().find_map(|key| {
        item.get(*key)
            .filter(|v| v.is_string() && v.as_str() != Some(REDACTED))
            .map(|v| (*key, v))
    })
}

/// The one element of `originals` with the same name as `item`. None when the
/// element has no name, or the name is not unique: guessing would hand one
/// element's secret to another.
fn counterpart<'a>(item: &Value, originals: &'a [Value]) -> Option<&'a Value> {
    let (key, name) = identity(item)?;
    let mut same = originals.iter().filter(|o| o.get(key) == Some(name));
    let found = same.next()?;
    same.next().is_none().then_some(found)
}

/// What to say about a saved configuration that holds the marker as a
/// secret — one an older release stored (1.0.0's `PUT /config`). The box
/// boots on it as it is; admission refuses every change until the secret is
/// set again, and this is how the operator learns which, before they try.
pub fn stored_marker_warning(appliance: &Appliance) -> Option<String> {
    let paths = marker_paths(&serde_json::to_value(appliance).ok()?);
    (!paths.is_empty()).then(|| {
        format!(
            "{} reads as the redaction marker {REDACTED:?}, not a secret: an earlier \
             release stored the placeholder in its place. That secret must be set \
             again — no configuration change is admitted until it is",
            paths.join(", ")
        )
    })
}

/// Where a serialised configuration holds the marker as a secret's value.
///
/// The redaction marker is a reader's placeholder. Every write door restores
/// it before parsing ([`restore_redacted`]); one that survives to admission
/// came through a door that does not, was typed as a value, or was stored by
/// an older release — and admitted, it would be a password everybody knows.
pub fn marker_paths(value: &Value) -> Vec<String> {
    fn walk(value: &Value, path: &str, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (key, v) in map {
                    let here = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    if v.as_str() == Some(REDACTED) && SECRET_FIELDS.contains(&key.as_str()) {
                        out.push(here);
                    } else if let Some(items) = v
                        .as_array()
                        .filter(|_| SECRET_LISTS.contains(&key.as_str()))
                    {
                        for (index, item) in items.iter().enumerate() {
                            if item.as_str() == Some(REDACTED) {
                                out.push(format!("{here}[#{index}]"));
                            }
                        }
                    } else {
                        walk(v, &here, out);
                    }
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    let label = identity(item)
                        .and_then(|(_, v)| v.as_str())
                        .map_or_else(|| format!("#{index}"), str::to_string);
                    walk(item, &format!("{path}[{label}]"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, "", &mut out);
    out
}

/// Every secret string in `a`, longest first — what [`scrub_text`] looks for in
/// text that did not come through a renderer this module controls.
pub fn secret_values(a: &Appliance) -> Vec<String> {
    let mut out = every_secret_value(a);
    // Short values are left alone: a five-digit SIM PIN would otherwise turn
    // every matching number in a counter column into the marker, and a short
    // secret is not what this net is for — it catches the long shared
    // credentials.
    out.retain(|s| s.len() >= SCRUB_MIN_LEN);
    out
}

/// Every secret string in `a`, however short, longest first.
pub(crate) fn every_secret_value(a: &Appliance) -> Vec<String> {
    fn collect(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    match v {
                        Value::String(s) if SECRET_FIELDS.contains(&k.as_str()) => {
                            out.push(s.clone())
                        }
                        Value::Array(items) if SECRET_LISTS.contains(&k.as_str()) => {
                            out.extend(items.iter().filter_map(Value::as_str).map(str::to_string))
                        }
                        _ => collect(v, out),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|v| collect(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Ok(value) = serde_json::to_value(a) {
        collect(&value, &mut out);
    }
    out.retain(|s| !s.is_empty() && s != REDACTED);
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out.dedup();
    out
}

/// The shortest secret [`scrub_text`] will look for.
const SCRUB_MIN_LEN: usize = 8;

/// Replace every occurrence of any of `secrets` in `text` with [`REDACTED`].
///
/// A second net for text this appliance did not render — a peer's `show`
/// output. An HA pair shares most of its secrets, the config-sync credential
/// first among them, so scrubbing a peer's answer of *this* box's secrets
/// catches what a peer too old to honour the redaction request would print.
pub fn scrub_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), REDACTED);
        }
    }
    out
}

fn pointer_mut<'a>(value: &'a mut Value, path: &[&str]) -> Option<&'a mut Value> {
    path.iter().try_fold(value, |v, key| v.get_mut(*key))
}

/// A saved configuration with a distinct, recognisable value in every
/// secret-bearing field the model has — built through the CLI grammar, so it is
/// a configuration an operator could really have, and validated by the save.
#[cfg(test)]
pub(crate) fn every_secret_fixture(path: &std::path::Path) -> Appliance {
    let _ = std::fs::remove_file(path);
    let mut session = crate::session::Session::load(path).expect("empty session");
    for line in EVERY_SECRET {
        let words: Vec<&str> = line.split_whitespace().collect();
        session
            .set(&words)
            .unwrap_or_else(|e| panic!("fixture line {line:?}: {e:#}"));
    }
    session.save(Some(path)).expect("the fixture validates");
    Appliance::load(path).expect("the fixture loads")
}

/// The lines [`every_secret_fixture`] is built from. Every secret value is its
/// own and appears nowhere else in the configuration, so a test can look for
/// each one in output and name the field that leaked.
#[cfg(test)]
const EVERY_SECRET: &[&str] = &[
    "system hostname fixture",
    "interface eth0 zone lan",
    "interface eth0 address 10.0.0.1/24",
    "interface eth1 zone wan",
    "interface eth1 address 198.51.100.2/24",
    "firewall zone lan default-action accept",
    "firewall zone wan default-action drop",
    // Accounts.
    "system group ops permission read-write",
    "system login vera group ops",
    "system group viewers permission read-only",
    "system login viewer group viewers",
    "system login vera hashed-password $6$zqsaltzq$zqHashedPasswordValueThatIsLongEnoughzq",
    "system login vera totp GEZDGNBVGY3TQOJQZQZQGEZDGNBVGY3T",
    "system aaa radius 10.0.0.9 secret zq-radius-secret",
    "system aaa tacacs 10.0.0.10 secret zq-tacacs-secret",
    // The machine credential, twice over.
    "system config-sync peer 10.0.0.2",
    "system config-sync secret d5af4c516f58cbb252c954f76e2bbb2308dd6c689f562830ba1dbc967cb5313d",
    "system ha-witness listen 10.0.0.3:5440",
    "system ha-witness secret zq-witness-credential-0123456789abcdefghij",
    // Fleet and update entitlements.
    "fleet controller-url https://fleet.example",
    "fleet node-id sentinel-test",
    "fleet enrollment-token zq-fleet-enrollment",
    "fleet ca-certificate /etc/fleet/ca.pem",
    "fleet client-certificate /etc/fleet/client.pem",
    "fleet client-key /etc/fleet/client.key",
    "fleet signing-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "update channel t1 url https://updates.example.test/chan",
    "update channel t1 public-key file:/tmp/zq-walker.pem",
    "update channel t1 subscription-key zq-subscription-key",
    // Services.
    "services snmp community zq-snmp-community",
    "services dyndns hostname h.example.com",
    "services dyndns password zq-dyndns-password",
    "services portal zone lan",
    "services portal passphrase zq-portal-passphrase",
    "services alerts mail to ops@example.com",
    "services alerts mail relay 10.0.0.25",
    "services alerts mail user alerts",
    "services alerts mail password zq-mail-password",
    "services alerts webhook https://hooks.example.test/services/zq-webhook-token-one",
    "services alerts webhook https://hooks.example.test/services/zq-webhook-token-two",
    "services pppoe-server user dialin password zq-pppoe-server-password",
    // Routing.
    "protocols ospf auth-key zq-ospf",
    "protocols isis auth-key zq-isis-key",
    "protocols bfd auth-type keyed-sha1",
    "protocols bfd auth-key zq-bfd-key",
    "protocols bgp local-as 65001",
    "protocols bgp router-id 10.0.0.1",
    "protocols bgp neighbor 10.0.0.20 remote-as 65002",
    "protocols bgp neighbor 10.0.0.20 password zq-bgp-md5",
    "protocols bgp neighbor 10.0.0.20 bfd-auth-type keyed-sha1",
    "protocols bgp neighbor 10.0.0.20 bfd-auth-key zq-bgp-bfd",
    "protocols bgp neighbor 10.0.0.21 remote-as 65002",
    "protocols bgp neighbor 10.0.0.21 ao-key zq-bgp-ao-key",
    // Links.
    "interface eth2 type macsec",
    "interface eth2 parent eth1",
    "interface eth1 mac 02:00:00:00:00:11",
    "interface eth2 macsec-key 5ec2e75ec2e75ec2e75ec2e75ec2e7ab",
    "interface eth2 macsec-peer 02:00:00:00:00:22",
    "interface eth3 type wwan",
    "interface eth3 wwan apn internet",
    "interface eth3 address dhcp",
    "interface eth3 wwan username mobile",
    "interface eth3 wwan password zq-wwan-password",
    "interface eth3 wwan pin 97531",
    "interface eth4 type wireless",
    "interface eth4 wireless mode access-point",
    "interface eth4 wireless ssid velstra",
    "interface eth4 wireless wpa passphrase zq-wifi-passphrase",
    "interface eth4 wireless country DE",
    "interface eth6 zone wan",
    "interface ppp0 type pppoe",
    "interface ppp0 parent eth6",
    "interface ppp0 pppoe username isp",
    "interface ppp0 pppoe password zq-pppoe-password",
    // VPNs.
    "vpn ipsec tun1 local 198.51.100.2",
    "vpn ipsec tun1 remote 198.51.100.9",
    "vpn ipsec tun1 psk zq-ipsec-psk",
    "vpn ipsec tun1 local-subnet 10.0.0.0/24",
    "vpn ipsec tun1 remote-subnet 10.9.0.0/24",
    "interface wg0 type wireguard",
    "interface wg0 zone lan",
    "vpn wireguard wg0 private-key zqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqw=",
    "vpn wireguard wg0 peer d0JCPLcS8bXlwuA6xdaHrqLdEeQz9M+xUsHhVJnEbn0= allowed-ips 10.8.0.2/32",
    "vpn wireguard wg0 peer d0JCPLcS8bXlwuA6xdaHrqLdEeQz9M+xUsHhVJnEbn0= preshared-key ZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQw=",
    "pki ca ca1 common-name test-ca",
    "pki certificate crt1 ca ca1",
    "pki certificate crt1 common-name host.example.com",
    "vpn openconnect pool 10.99.0.0/24",
    "vpn openconnect certificate crt1",
    "vpn openconnect user alice password zq-openconnect-password",
];

/// A saved SPB bridge with an authentication key. Not part of
/// [`EVERY_SECRET`]: that fixture has config-sync peers, and a member that
/// syncs its configuration may not run SPB (two bridges, one System ID).
#[cfg(test)]
pub(crate) fn spb_secret_fixture(path: &std::path::Path) -> Appliance {
    let _ = std::fs::remove_file(path);
    let mut session = crate::session::Session::load(path).expect("empty session");
    for line in SPB_SECRET {
        let words: Vec<&str> = line.split_whitespace().collect();
        session
            .set(&words)
            .unwrap_or_else(|e| panic!("fixture line {line:?}: {e:#}"));
    }
    session.save(Some(path)).expect("the fixture validates");
    Appliance::load(path).expect("the fixture loads")
}

/// The SPB authentication key [`spb_secret_fixture`] sets.
#[cfg(test)]
pub(crate) const SPB_AUTH_KEY: &str = "zq-spb-auth-key";

#[cfg(test)]
const SPB_SECRET: &[&str] = &[
    "system hostname bridge",
    "system group ops permission read-write",
    "system login vera group ops",
    "interface eth0 zone mgmt",
    "interface eth1 hw-id 52:54:00:00:01:01",
    "interface eth1 mtu 1522",
    "protocols spb interface eth1",
    "protocols spb bvid 4051 mode spbm",
    "protocols spb auth-type hmac-sha256",
    "protocols spb auth-key zq-spb-auth-key",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Which of `secrets` appear in `text`.
    fn leaked(text: &str, secrets: &[String]) -> Vec<String> {
        secrets
            .iter()
            .filter(|s| text.contains(s.as_str()))
            .cloned()
            .collect()
    }

    #[test]
    fn a_disclosure_from_the_environment_fails_closed() {
        assert_eq!(Disclosure::from_env_value(None), Disclosure::Full);
        for level in [Disclosure::NoMachineCredential, Disclosure::NoSecrets] {
            let v = level.env_value().map(OsStr::new);
            assert_eq!(Disclosure::from_env_value(v), level);
        }
        for odd in ["", "none", "full", "Secrets", "machine-credential "] {
            assert_eq!(
                Disclosure::from_env_value(Some(OsStr::new(odd))),
                Disclosure::NoSecrets,
                "{odd:?} widened what is shown"
            );
        }
    }

    #[test]
    fn who_is_asking_decides_what_is_disclosed() {
        use Permission::*;
        assert_eq!(Disclosure::for_caller(None, ReadWrite), Disclosure::Full);
        // P0-5b: a read-write account is shown no secret either.
        assert_eq!(
            Disclosure::for_caller(Some("vera"), ReadWrite),
            Disclosure::NoSecrets
        );
        assert_eq!(
            Disclosure::for_caller(Some("viewer"), ReadOnly),
            Disclosure::NoSecrets
        );
    }

    /// The fixture really does reach every secret field the model has: every
    /// name in [`SECRET_FIELDS`] that the configuration uses appears in it with
    /// a value. A new secret field fails here until the fixture sets it, which
    /// is what keeps the redaction tests below honest.
    #[test]
    fn the_fixture_sets_every_secret_field_the_model_has() {
        let dir = std::env::temp_dir().join(format!("sentinel-redact-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = every_secret_fixture(&dir.join("fixture.toml"));
        let value = serde_json::to_value(&a).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        fn names(value: &Value, seen: &mut std::collections::BTreeSet<String>) {
            match value {
                Value::Object(map) => {
                    for (k, v) in map {
                        if v.is_string() && SECRET_FIELDS.contains(&k.as_str()) {
                            seen.insert(k.clone());
                        }
                        names(v, seen);
                    }
                }
                Value::Array(items) => items.iter().for_each(|v| names(v, seen)),
                _ => {}
            }
        }
        names(&value, &mut seen);
        // The witness `key` and the legacy witness `secret` are mutually
        // exclusive (`ha::validate`), and the fixture keeps the `secret`
        // because it is a machine credential; the key has its own test,
        // `a_witness_key_is_a_secret_but_not_a_machine_credential`.
        for field in model_secret_fields().into_iter().filter(|f| f != "key") {
            assert!(
                seen.contains(&field),
                "the fixture sets no {field:?}; add it so its redaction is tested"
            );
        }
        // Every value is its own, so a leak names exactly one field.
        let secrets = every_secret_value(&a);
        let distinct: std::collections::BTreeSet<_> = secrets.iter().collect();
        assert_eq!(distinct.len(), secrets.len(), "{secrets:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Every view `show` renders the configuration through, at the read-only
    /// level, carries none of the fixture's secrets — and at the read-write
    /// account level carries all of them except the machine credential.
    #[test]
    fn every_rendered_view_withholds_what_the_caller_may_not_see() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-redact-views-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = every_secret_fixture(&dir.join("fixture.toml"));
        let secrets = every_secret_value(&a);
        assert!(secrets.len() >= 25, "{secrets:?}");
        let views = |a: &Appliance| {
            let mut all = String::new();
            all.push_str(&crate::session::render_appliance(a));
            for line in crate::session::flatten_config(&crate::session::render_appliance(a)) {
                all.push_str(&line);
                all.push('\n');
            }
            all.push_str(&crate::session::render_appliance_for_reading(a));
            all.push_str(&a.summary());
            all
        };
        // The unredacted views do print them — otherwise this proves nothing.
        let full = views(&appliance(&a, Disclosure::Full).unwrap());
        let unprinted: Vec<_> = secrets
            .iter()
            .filter(|s| !full.contains(s.as_str()))
            .collect();
        assert!(
            unprinted.is_empty(),
            "the full view should print every secret: {unprinted:?}"
        );

        let read_only = views(&appliance(&a, Disclosure::NoSecrets).unwrap());
        assert_eq!(leaked(&read_only, &secrets), Vec::<String>::new());
        assert!(read_only.contains(REDACTED));

        let account = views(&appliance(&a, Disclosure::NoMachineCredential).unwrap());
        let shown = leaked(&account, &secrets);
        for credential in [
            "d5af4c516f58cbb252c954f76e2bbb2308dd6c689f562830ba1dbc967cb5313d",
            "zq-witness-credential-0123456789abcdefghij",
        ] {
            assert!(!shown.iter().any(|s| s == credential), "{credential} shown");
        }
        assert!(shown.iter().any(|s| s == "zq-ipsec-psk"), "{shown:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The SPB key, which [`EVERY_SECRET`] cannot hold, the same way: printed
    /// where secrets are, withheld where they are not. It is a protocol key
    /// like the IS-IS one, not a machine credential.
    #[test]
    fn an_spb_authentication_key_is_withheld_from_every_view() {
        let dir = std::env::temp_dir().join(format!("sentinel-redact-spb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = spb_secret_fixture(&dir.join("spb.toml"));
        assert_eq!(every_secret_value(&a), [SPB_AUTH_KEY]);
        let views = |level| {
            let shown = appliance(&a, level).unwrap();
            let text = crate::session::render_appliance(&shown);
            let lines = crate::session::flatten_config(&text).join("\n");
            format!(
                "{text}{lines}{}{}",
                crate::session::render_appliance_for_reading(&shown),
                serde_json::to_string(&shown).unwrap()
            )
        };
        assert!(views(Disclosure::Full).contains(SPB_AUTH_KEY));
        assert!(views(Disclosure::NoMachineCredential).contains(SPB_AUTH_KEY));
        let text = views(Disclosure::NoSecrets);
        assert!(!text.contains(SPB_AUTH_KEY), "{text}");
        assert!(text.contains(REDACTED), "{text}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_redacted_secret_written_back_means_unchanged() {
        let current = serde_json::json!({"system":{"config-sync":{"secret":"real"}}});
        let mut same = serde_json::json!({"system":{"config-sync":{"secret":REDACTED}}});
        assert!(restore_redacted(&mut same, &current).is_empty());
        assert_eq!(same["system"]["config-sync"]["secret"], "real");
        let mut changed = serde_json::json!({"system":{"config-sync":{"secret":"new"}}});
        assert!(restore_redacted(&mut changed, &current).is_empty());
        assert_eq!(changed["system"]["config-sync"]["secret"], "new");
        // A marker with nothing behind it is reported, and left for the
        // caller to refuse — not quietly dropped, not stored.
        let mut invented = serde_json::json!({"system":{"ha-witness":{"secret":REDACTED}}});
        assert_eq!(
            restore_redacted(&mut invented, &current),
            vec!["system.ha-witness.secret".to_string()]
        );
        assert_eq!(
            marker_paths(&invented),
            vec!["system.ha-witness.secret".to_string()]
        );
        // A non-secret field carrying the word is a value, not a marker.
        let mut plain = serde_json::json!({"system":{"hostname":REDACTED}});
        assert!(restore_redacted(&mut plain, &current).is_empty());
        assert!(marker_paths(&plain).is_empty());
    }

    /// List elements are matched by name, so a reorder or a delete never hands
    /// one element's secret to its neighbour, and an element without a unique
    /// name gets none.
    #[test]
    fn a_marker_in_a_list_keeps_its_own_elements_secret() {
        let current = serde_json::json!({"system":{"aaa":{"radius":[
            {"server":"10.0.0.1","secret":"one"},
            {"server":"10.0.0.2","secret":"two"},
        ]}}});
        let mut moved = serde_json::json!({"system":{"aaa":{"radius":[
            {"server":"10.0.0.2","secret":REDACTED},
        ]}}});
        assert!(restore_redacted(&mut moved, &current).is_empty());
        assert_eq!(moved["system"]["aaa"]["radius"][0]["secret"], "two");
        let mut renamed = serde_json::json!({"system":{"aaa":{"radius":[
            {"server":"10.0.0.3","secret":REDACTED},
            {"secret":REDACTED},
        ]}}});
        assert_eq!(
            restore_redacted(&mut renamed, &current),
            vec![
                "system.aaa.radius[10.0.0.3].secret".to_string(),
                "system.aaa.radius[#1].secret".to_string(),
            ]
        );
        let twice = serde_json::json!({"x":[{"name":"a","psk":"1"},{"name":"a","psk":"2"}]});
        let mut ambiguous = serde_json::json!({"x":[{"name":"a","psk":REDACTED}]});
        assert_eq!(
            restore_redacted(&mut ambiguous, &twice),
            vec!["x[a].psk".to_string()]
        );
    }

    /// An alert webhook is its own bearer credential: whoever reads the URL
    /// can post as the box. Every URL is redacted, and markers written back
    /// keep the stored list only whole and in order, new URLs appended.
    #[test]
    fn alert_webhook_urls_are_secrets_kept_only_whole_and_in_order() {
        let one = "https://hooks.example.test/services/zq-webhook-token-one";
        let two = "https://hooks.example.test/services/zq-webhook-token-two";
        let current = serde_json::json!({"services":{"alerts":{"webhook":[one, two]}}});
        let mut shown = current.clone();
        redact_secrets(&mut shown);
        assert_eq!(
            shown["services"]["alerts"]["webhook"],
            serde_json::json!([REDACTED, REDACTED])
        );
        assert_eq!(
            marker_paths(&shown),
            vec![
                "services.alerts.webhook[#0]".to_string(),
                "services.alerts.webhook[#1]".to_string(),
            ]
        );

        let mut same = shown.clone();
        assert!(restore_redacted(&mut same, &current).is_empty());
        assert_eq!(same, current);
        let added = "https://hooks.example.test/services/new";
        let mut appended =
            serde_json::json!({"services":{"alerts":{"webhook":[REDACTED, REDACTED, added]}}});
        assert!(restore_redacted(&mut appended, &current).is_empty());
        assert_eq!(
            appended["services"]["alerts"]["webhook"],
            serde_json::json!([one, two, added])
        );
        // An all-literal list is a plain replacement and needs no stored URL.
        let mut literal = serde_json::json!({"services":{"alerts":{"webhook":[added]}}});
        assert!(restore_redacted(&mut literal, &current).is_empty());
        assert_eq!(
            literal["services"]["alerts"]["webhook"],
            serde_json::json!([added])
        );

        // Anything else that mixes markers in is ambiguous, and refused whole:
        // markers say nothing about which URL a client deleted or moved.
        let three = "https://hooks.example.test/services/zq-webhook-token-three";
        let stored = serde_json::json!({"services":{"alerts":{"webhook":[one, two, three]}}});
        let refused = |list: serde_json::Value, current: &Value| {
            let mut candidate = serde_json::json!({"services":{"alerts":{"webhook":list}}});
            let before = candidate.clone();
            let unmatched = restore_redacted(&mut candidate, current);
            assert_eq!(unmatched.len(), 1, "{unmatched:?}");
            assert!(
                unmatched[0].starts_with("services.alerts.webhook ")
                    && unmatched[0].contains("send every URL"),
                "{unmatched:?}"
            );
            assert_eq!(candidate, before, "nothing restored into a refused list");
        };
        // Stored [a, b, c], sent [R, R, d]: b deleted and c replaced, or c
        // deleted and d appended? Positional restore would keep a and b.
        refused(serde_json::json!([REDACTED, REDACTED, added]), &stored);
        refused(serde_json::json!([REDACTED, added]), &current);
        refused(serde_json::json!([added, REDACTED, REDACTED]), &current);
        refused(serde_json::json!([REDACTED, added, REDACTED]), &current);
        refused(serde_json::json!([REDACTED]), &current);
        refused(
            serde_json::json!([REDACTED, REDACTED, added, REDACTED]),
            &current,
        );
        refused(serde_json::json!([REDACTED]), &serde_json::json!({}));

        let dir =
            std::env::temp_dir().join(format!("sentinel-redact-webhook-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = every_secret_fixture(&dir.join("fixture.toml"));
        let secrets = every_secret_value(&a);
        assert!(secrets.iter().any(|s| s == one) && secrets.iter().any(|s| s == two));
        let redacted = appliance(&a, Disclosure::NoSecrets).unwrap();
        assert_eq!(redacted.services.alerts.webhook, vec![REDACTED, REDACTED]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn scrubbing_replaces_long_secrets_and_leaves_short_ones() {
        let secrets = vec!["shared-credential-xyz".to_string()];
        assert_eq!(
            scrub_text("token shared-credential-xyz end", &secrets),
            format!("token {REDACTED} end")
        );
        let a = Appliance::from_toml(
            "[system]\nhostname=\"x\"\n[system.config-sync]\npeer=[\"10.0.0.2\"]\nsecret=\"shared-credential-xyz\"\n",
        )
        .unwrap();
        assert_eq!(secret_values(&a), secrets);
    }

    /// Field names in the configuration model that look like secrets but are
    /// not, each with the reason. Everything else that looks like a secret must
    /// be in [`SECRET_FIELDS`].
    const NOT_SECRET: &[(&str, &str)] = &[
        ("public-key", "a public key is published by definition"),
        ("ssh-key", "an authorized SSH *public* key"),
        ("signing-key", "the fleet controller's Ed25519 *public* key"),
        (
            "client-key",
            "a file path; the key itself stays in the file",
        ),
        ("tls-key", "a file path; the key itself stays in the file"),
        ("key-type", "the algorithm name (ec/rsa)"),
        ("auth-key-id", "a numeric key identifier, not the key"),
        ("ao-key-id", "a numeric key identifier, not the key"),
        ("bfd-auth-key-id", "a numeric key identifier, not the key"),
        ("tunnel-key", "the GRE key's Rust name; serialised as `key`"),
        ("vti-key", "the VTI mark: a u32 demultiplexer, not a secret"),
        (
            "password-authentication",
            "a switch: whether SSH accepts passwords",
        ),
        ("large-community", "BGP route tags"),
        ("ext-community", "BGP route tags"),
        ("set-community", "BGP route tags"),
        ("add-community", "BGP route tags"),
        ("set-large-community", "BGP route tags"),
        ("add-large-community", "BGP route tags"),
        ("set-ext-community", "BGP route tags"),
        ("add-ext-community", "BGP route tags"),
        ("auth-type", "the algorithm name, not the key"),
        ("bfd-auth-type", "the algorithm name, not the key"),
        ("auth-replay-protection", "a switch"),
        ("keyboard", "a keymap name"),
    ];

    fn looks_secret(name: &str) -> bool {
        const WORDS: &[&str] = &[
            "key",
            "secret",
            "password",
            "passphrase",
            "psk",
            "token",
            "totp",
            "community",
            "pin",
            "auth",
            "credential",
        ];
        name.split('-').any(|part| WORDS.contains(&part)) || name.starts_with("key")
    }

    /// The serialised name of every field in the configuration model, read off
    /// the model's source: an explicit `rename = "…"` where there is one, the
    /// kebab-case spelling of the field otherwise. An over-approximation (it
    /// also lists fields of types that are never serialised), which is the safe
    /// direction for a guard.
    fn model_field_names() -> std::collections::BTreeSet<String> {
        let source = include_str!("config.rs");
        let mut names = std::collections::BTreeSet::new();
        for line in source.lines() {
            let line = line.trim();
            if let Some(rest) = line.split("rename = \"").nth(1)
                && let Some(name) = rest.split('"').next()
            {
                names.insert(name.to_string());
            }
            if let Some(field) = line
                .strip_prefix("pub ")
                .and_then(|r| r.split_once(':'))
                .map(|(f, _)| f.trim())
                .filter(|f| {
                    f.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                })
                .filter(|f| !f.is_empty())
            {
                names.insert(field.replace('_', "-"));
            }
        }
        names
    }

    /// The model's secret-looking field names that are not argued away in
    /// [`NOT_SECRET`] — what the fixture must populate.
    fn model_secret_fields() -> Vec<String> {
        model_field_names()
            .into_iter()
            .filter(|n| looks_secret(n))
            .filter(|n| !NOT_SECRET.iter().any(|(k, _)| k == n))
            .collect()
    }

    /// The guard that would have caught `auth-key`, `bfd-auth-key` and
    /// `macsec-key` going out through `/config` in clear: every field the model
    /// has whose name says "secret" is either redacted or on [`NOT_SECRET`]
    /// with a reason.
    #[test]
    fn every_secret_looking_field_is_redacted_or_argued_harmless() {
        let names = model_field_names();
        assert!(names.contains("hashed-password") && names.contains("macsec-key"));
        let unguarded: Vec<String> = model_secret_fields()
            .into_iter()
            .filter(|n| !SECRET_FIELDS.contains(&n.as_str()))
            .collect();
        assert!(
            unguarded.is_empty(),
            "secret-looking config fields neither redacted nor allow-listed: {unguarded:?}"
        );
        // And the allow-list carries nothing stale that hides a real secret.
        for (name, _) in NOT_SECRET {
            assert!(
                !SECRET_FIELDS.contains(name),
                "{name} is both redacted and allow-listed"
            );
        }
    }

    #[test]
    fn a_witness_key_is_a_secret_but_not_a_machine_credential() {
        let key = "f00dfeed".repeat(8);
        let mut value = serde_json::json!({
            "system": {"ha-witness": {"key": key, "cluster": "c-0123456789"}},
            "tunnel": [{"key": 7}],
        });
        let mut account = value.clone();
        redact_value(&mut account, Disclosure::NoMachineCredential);
        assert_eq!(account["system"]["ha-witness"]["key"], key.as_str());
        redact_value(&mut value, Disclosure::NoSecrets);
        assert_eq!(value["system"]["ha-witness"]["key"], REDACTED);
        // The numeric GRE key shares the name and is no secret.
        assert_eq!(value["tunnel"][0]["key"], 7);
    }
}
