//! VPN sessions as they come and go, and the order in which the firewall
//! learns about them.
//!
//! A user group used to be resolved only when a configuration was applied, so
//! somebody connecting was not admitted until the next commit, and somebody
//! disconnecting kept their grant — on an address the pool would hand to the
//! next person. ocserv now reports every session through its connect and
//! disconnect scripts (`sentinel identity-event`), and a timer re-asks occtl
//! (`sentinel identity-reconcile`) to catch anything a script missed.
//!
//! **Why a reused address can never carry the previous holder's grant.**
//! ocserv frees a session's address the moment the session ends; the
//! disconnect script is started *without* being waited for, so it can run
//! after the address has gone to somebody else. Revocation can therefore not
//! rest on the disconnect. It rests on the connect: ocserv hands a session its
//! tunnel only after the connect script has exited 0, and refuses the session
//! when it does not. The connect script records "this address is now this
//! user's" — which replaces whoever held it before, member of a group or not —
//! and puts that in force *before* exiting 0. So every address a client can
//! use has, at that moment, exactly the grants of the user using it. If the
//! data plane cannot be updated, the script fails and the session is refused:
//! admitting somebody on top of a stale grant is the one outcome this must
//! never produce. The disconnect then only withdraws grants from an address
//! that nobody holds, and a missed one is caught by the next reconciliation.
//!
//! The table of who holds which address lives in `/run` and is written under
//! the configuration lock, so events, reconciliations and commits take turns.
//! Reconciliation replaces the table with what occtl says — asked under the
//! same lock, so an answer can never be older than an event that already ran —
//! and, when occtl cannot be asked, empties it: a user group then matches
//! nobody until it answers, and a stale grant is never kept.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::{Connected, host_prefix};

/// Who holds which VPN address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTable {
    /// Single-host prefix → the user whose session holds it.
    holders: BTreeMap<String, String>,
}

impl SessionTable {
    /// The table occtl's answer describes. An address listed under two users
    /// at once is not anybody's: it is left out rather than granted to both.
    pub fn from_connected(live: &Connected) -> Self {
        let mut holders = BTreeMap::new();
        let mut contested = BTreeSet::new();
        for (user, addrs) in live {
            for addr in addrs {
                if let Some(other) = holders.insert(addr.clone(), user.clone())
                    && other != *user
                {
                    contested.insert(addr.clone());
                }
            }
        }
        holders.retain(|addr, _| !contested.contains(addr));
        Self { holders }
    }

    /// The table as user groups read it: user → addresses.
    pub fn connected(&self) -> Connected {
        let mut out = Connected::new();
        for (addr, user) in &self.holders {
            out.entry(user.clone()).or_default().insert(addr.clone());
        }
        out
    }

    /// `user` now holds `addrs`. Whoever held one of them before no longer
    /// does — this is the revocation a reused address depends on.
    pub fn with_connect(&self, user: &str, addrs: &BTreeSet<String>) -> Self {
        let mut holders = self.holders.clone();
        for addr in addrs {
            holders.insert(addr.clone(), user.to_string());
        }
        Self { holders }
    }

    /// `user`'s session on `addrs` ended. An address somebody else holds by
    /// now is theirs and stays: a late disconnect must not take it from them.
    pub fn with_disconnect(&self, user: &str, addrs: &BTreeSet<String>) -> Self {
        let mut holders = self.holders.clone();
        holders.retain(|addr, holder| !(holder == user && addrs.contains(addr)));
        Self { holders }
    }

    /// The table with `addrs` held by nobody.
    pub fn without(&self, addrs: &BTreeSet<String>) -> Self {
        let mut holders = self.holders.clone();
        holders.retain(|addr, _| !addrs.contains(addr));
        Self { holders }
    }
}

/// Which of ocserv's scripts ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Connect,
    Disconnect,
}

/// One session starting or ending, as ocserv's script environment tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub reason: Reason,
    pub user: String,
    /// Single-host prefixes; empty for a session that was given no address.
    pub addrs: BTreeSet<String>,
}

impl Event {
    /// Read the variables ocserv sets for `connect-script` and
    /// `disconnect-script`: `REASON`, `USERNAME`, `IP_REMOTE` and
    /// `IPV6_REMOTE`. Anything unexpected is an error, which on a connect
    /// refuses the session.
    pub fn from_env(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let reason = match var("REASON").as_deref() {
            Some("connect") => Reason::Connect,
            Some("disconnect") => Reason::Disconnect,
            other => bail!("REASON is {other:?}, not connect or disconnect"),
        };
        let user = var("USERNAME").unwrap_or_default();
        ensure!(
            is_user_name(&user),
            "USERNAME {user:?} is not a VPN user name"
        );
        let mut addrs = BTreeSet::new();
        for key in ["IP_REMOTE", "IPV6_REMOTE"] {
            let Some(value) = var(key).filter(|v| !v.is_empty()) else {
                continue;
            };
            // A plain address and nothing else: the script reports one host.
            ensure!(
                value.parse::<std::net::IpAddr>().is_ok(),
                "{key} {value:?} is not an address"
            );
            addrs.extend(host_prefix(&value));
        }
        Ok(Self {
            reason,
            user,
            addrs,
        })
    }

    /// One line for the journal.
    pub fn describe(&self) -> String {
        let what = match self.reason {
            Reason::Connect => "connected",
            Reason::Disconnect => "disconnected",
        };
        let addrs = self.addrs.iter().cloned().collect::<Vec<_>>().join(", ");
        format!("vpn user {} {what} ({addrs})", self.user)
    }
}

/// The character set `[[vpn.openconnect.user]]` names are validated to.
fn is_user_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// What puts a session table in force: on the appliance, the running intent
/// recompiled and the data plane reloaded.
pub trait Datapath {
    /// Put user groups as `live` resolves them in force. `force` reloads even
    /// when the compiled policy is unchanged, for when an earlier reload may
    /// not have happened.
    fn publish(&mut self, live: &Connected, force: bool) -> Result<()>;
}

/// The session table on disk, with whether it is known to be in force.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    holders: BTreeMap<String, String>,
    /// Written before a reload and cleared after it: set means the data plane
    /// may still run something older than this table.
    #[serde(default)]
    unpublished: bool,
}

/// Where the session table is kept.
pub struct Store {
    path: PathBuf,
}

impl Store {
    /// On the appliance: tmpfs, so a boot starts from nobody, which is true.
    pub fn runtime() -> Self {
        Self::at(Path::new("/run/sentinel/identity/sessions.json"))
    }

    pub fn at(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }

    /// The table and whether it may not be in force. No file is an empty
    /// table in force. A file that cannot be read is an empty table *not* in
    /// force, so the next publish reloads whatever it held away.
    fn load(&self) -> (SessionTable, bool) {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return (SessionTable::default(), false);
            }
            Err(e) => {
                eprintln!(
                    "warning: reading {}: {e}; starting from no VPN sessions",
                    self.path.display()
                );
                return (SessionTable::default(), true);
            }
        };
        match serde_json::from_str::<Stored>(&text) {
            Ok(stored) => (
                SessionTable {
                    holders: stored.holders,
                },
                stored.unpublished,
            ),
            Err(e) => {
                eprintln!(
                    "warning: {} is unreadable ({e}); starting from no VPN sessions",
                    self.path.display()
                );
                (SessionTable::default(), true)
            }
        }
    }

    /// Replace the table atomically: a crash leaves the old one or the new.
    fn save(&self, table: &SessionTable, unpublished: bool) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = self
            .path
            .parent()
            .context("the session table has no directory")?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        let body = serde_json::to_string(&Stored {
            holders: table.holders.clone(),
            unpublished,
        })?;
        let tmp = self.path.with_extension("json.tmp");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("installing {}", self.path.display()))
    }
}

/// Apply one session event and put it in force. The caller holds the
/// configuration lock.
///
/// An error on a connect means the session must be refused; the address is
/// then left to nobody rather than to whoever had it before.
pub fn on_event(event: &Event, store: &Store, datapath: &mut impl Datapath) -> Result<()> {
    let (before, unpublished) = store.load();
    let after = match event.reason {
        Reason::Connect => before.with_connect(&event.user, &event.addrs),
        Reason::Disconnect => before.with_disconnect(&event.user, &event.addrs),
    };
    // Recorded first, marked not yet in force: if this process dies before
    // the reload, the next event or reconciliation reloads.
    store.save(&after, true)?;
    match datapath.publish(&after.connected(), unpublished) {
        Ok(()) => store.save(&after, false),
        Err(error) => {
            if event.reason == Reason::Connect {
                let refused = after.without(&event.addrs);
                if let Err(e) = store.save(&refused, true) {
                    eprintln!("warning: recording the refused session: {e:#}");
                }
                return Err(error.context(format!(
                    "refusing {}'s VPN session: the firewall could not take it",
                    event.user
                )));
            }
            Err(error.context(format!(
                "{}'s VPN session ended, but the firewall still has to be told; \
                 the next reconciliation retries",
                event.user
            )))
        }
    }
}

/// Replace the table with what the VPN reports, or with nobody when it could
/// not be asked, and put that in force. The caller holds the configuration
/// lock and asked occtl under it.
pub fn reconcile(
    observed: Result<Connected>,
    store: &Store,
    datapath: &mut impl Datapath,
) -> Result<()> {
    let (_, unpublished) = store.load();
    let table = match observed {
        Ok(live) => SessionTable::from_connected(&live),
        Err(e) => {
            eprintln!(
                "warning: the VPN could not be asked who is connected ({e:#}); \
                 user groups match nobody until it answers"
            );
            SessionTable::default()
        }
    };
    store.save(&table, true)?;
    datapath.publish(&table.connected(), unpublished)?;
    store.save(&table, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Appliance;

    /// A data plane that records what it was told and can be made to fail.
    #[derive(Default)]
    struct Recorder {
        published: Vec<(Connected, bool)>,
        fail: bool,
    }

    impl Datapath for Recorder {
        fn publish(&mut self, live: &Connected, force: bool) -> Result<()> {
            if self.fail {
                bail!("the data plane refused the reload");
            }
            self.published.push((live.clone(), force));
            Ok(())
        }
    }

    impl Recorder {
        /// What the `admins` user group (members: alice) resolves to in the
        /// last policy put in force.
        fn admins(&self) -> Vec<String> {
            let (live, _) = self.published.last().expect("something was published");
            let appliance = Appliance::from_toml(
                "[system]\nhostname = \"fw\"\n[firewall.group.user]\nadmins = [\"alice\"]\n",
            )
            .expect("parses");
            super::super::resolve(&appliance, live)
                .firewall
                .group
                .address
                .get("admins")
                .cloned()
                .unwrap_or_default()
        }
    }

    /// A store in a fresh directory of its own, removed with the scratch.
    fn store() -> (Store, crate::update::Scratch) {
        let scratch = crate::update::Scratch::new().expect("scratch");
        (Store::at(&scratch.join("identity/sessions.json")), scratch)
    }

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_string())
        }
    }

    fn event(reason: Reason, user: &str, addr: &str) -> Event {
        Event {
            reason,
            user: user.into(),
            addrs: host_prefix(addr).into_iter().collect(),
        }
    }

    fn live(pairs: &[(&str, &str)]) -> Connected {
        let mut out = Connected::new();
        for (user, addr) in pairs {
            out.entry((*user).to_string())
                .or_default()
                .extend(host_prefix(addr));
        }
        out
    }

    #[test]
    fn the_script_environment_becomes_an_event() {
        let connect = Event::from_env(env(&[
            ("REASON", "connect"),
            ("USERNAME", "alice"),
            ("IP_REMOTE", "10.99.0.2"),
            ("IPV6_REMOTE", "fd00::2"),
            ("IP_REAL", "198.51.100.9"),
        ]))
        .expect("parses");
        assert_eq!(connect.reason, Reason::Connect);
        assert_eq!(connect.user, "alice");
        assert_eq!(
            connect.addrs.iter().collect::<Vec<_>>(),
            ["10.99.0.2/32", "fd00::2/128"]
        );
        // A session given no address is an event about nobody's address.
        let bare =
            Event::from_env(env(&[("REASON", "disconnect"), ("USERNAME", "bob")])).expect("parses");
        assert_eq!(bare.reason, Reason::Disconnect);
        assert!(bare.addrs.is_empty());
    }

    /// Whatever the script was not meant to see is refused — on a connect that
    /// refuses the session, which is the safe way to be wrong.
    #[test]
    fn an_unexpected_script_environment_is_refused() {
        for vars in [
            &[("USERNAME", "alice"), ("IP_REMOTE", "10.99.0.2")][..],
            &[("REASON", "host-update"), ("USERNAME", "alice")],
            &[("REASON", "connect"), ("IP_REMOTE", "10.99.0.2")],
            &[("REASON", "connect"), ("USERNAME", "al ice")],
            &[
                ("REASON", "connect"),
                ("USERNAME", "alice"),
                ("IP_REMOTE", "10.99.0.0/24"),
            ],
            &[
                ("REASON", "connect"),
                ("USERNAME", "alice"),
                ("IPV6_REMOTE", "vpn0"),
            ],
        ] {
            assert!(Event::from_env(env(vars)).is_err(), "{vars:?}");
        }
    }

    #[test]
    fn a_member_connecting_is_admitted_and_disconnecting_is_revoked() {
        let (store, _scratch) = store();
        let mut dp = Recorder::default();
        on_event(
            &event(Reason::Connect, "alice", "10.99.0.2"),
            &store,
            &mut dp,
        )
        .unwrap();
        assert_eq!(dp.admins(), ["10.99.0.2/32"]);
        on_event(
            &event(Reason::Disconnect, "alice", "10.99.0.2"),
            &store,
            &mut dp,
        )
        .unwrap();
        assert!(dp.admins().is_empty(), "the grant outlived the session");
    }

    /// The case the ordering exists for: ocserv frees Alice's address and
    /// gives it to Bob before Alice's disconnect script has run (it is not
    /// waited for). Bob's connect alone must take Alice's grant away, and
    /// Alice's late disconnect must not take Bob's address from him.
    #[test]
    fn a_reused_address_loses_the_previous_holders_grant_on_connect() {
        let (store, _scratch) = store();
        let mut dp = Recorder::default();
        on_event(
            &event(Reason::Connect, "alice", "10.99.0.2"),
            &store,
            &mut dp,
        )
        .unwrap();
        assert_eq!(dp.admins(), ["10.99.0.2/32"]);

        on_event(&event(Reason::Connect, "bob", "10.99.0.2"), &store, &mut dp).unwrap();
        assert!(dp.admins().is_empty(), "Bob inherited Alice's grant");

        on_event(
            &event(Reason::Disconnect, "alice", "10.99.0.2"),
            &store,
            &mut dp,
        )
        .unwrap();
        let (live, _) = dp.published.last().unwrap();
        assert_eq!(live, &self::live(&[("bob", "10.99.0.2")]));
    }

    /// A connect the data plane cannot take is refused, and the address is
    /// left to nobody — not to its previous holder, and not to the refused one.
    #[test]
    fn a_connect_that_cannot_be_put_in_force_is_refused() {
        let (store, _scratch) = store();
        let mut dp = Recorder::default();
        on_event(
            &event(Reason::Connect, "alice", "10.99.0.2"),
            &store,
            &mut dp,
        )
        .unwrap();
        dp.fail = true;
        let refused = on_event(
            &event(Reason::Connect, "carol", "10.99.0.2"),
            &store,
            &mut dp,
        );
        assert!(refused.is_err(), "a connect admitted with a stale policy");
        let (table, unpublished) = store.load();
        assert_eq!(table, SessionTable::default());
        assert!(unpublished, "the next publish must reload");

        // …and the next one reloads even though nothing compiles differently.
        dp.fail = false;
        reconcile(Ok(Connected::new()), &store, &mut dp).unwrap();
        assert!(dp.published.last().unwrap().1, "the reload was not forced");
        assert!(!store.load().1);
    }

    /// Reconciliation replaces the table: a disconnect nobody reported is
    /// dropped, and a session nobody reported is picked up.
    #[test]
    fn reconciliation_removes_stale_sessions_and_adds_missed_ones() {
        let (store, _scratch) = store();
        let mut dp = Recorder::default();
        on_event(
            &event(Reason::Connect, "alice", "10.99.0.2"),
            &store,
            &mut dp,
        )
        .unwrap();
        reconcile(Ok(live(&[("bob", "10.99.0.3")])), &store, &mut dp).unwrap();
        assert!(dp.admins().is_empty(), "a missed disconnect kept its grant");
        reconcile(Ok(live(&[("alice", "10.99.0.4")])), &store, &mut dp).unwrap();
        assert_eq!(dp.admins(), ["10.99.0.4/32"]);
    }

    /// occtl not answering is not "keep what we had": every grant goes.
    #[test]
    fn reconciliation_fails_closed_when_the_vpn_cannot_be_asked() {
        let (store, _scratch) = store();
        let mut dp = Recorder::default();
        on_event(
            &event(Reason::Connect, "alice", "10.99.0.2"),
            &store,
            &mut dp,
        )
        .unwrap();
        reconcile(
            Err(anyhow::anyhow!("occtl did not answer")),
            &store,
            &mut dp,
        )
        .unwrap();
        assert!(
            dp.admins().is_empty(),
            "a stale grant survived an occtl failure"
        );
        assert_eq!(store.load().0, SessionTable::default());
    }

    /// A table that cannot be read is nobody, and not known to be in force.
    #[test]
    fn an_unreadable_table_is_empty_and_forces_a_reload() {
        let (store, scratch) = store();
        std::fs::create_dir_all(scratch.join("identity")).unwrap();
        std::fs::write(scratch.join("identity/sessions.json"), "{not json").unwrap();
        let (table, unpublished) = store.load();
        assert_eq!(table, SessionTable::default());
        assert!(unpublished);
    }

    /// Two users on one address is not a state ocserv produces, and not one to
    /// guess about: the address grants nothing.
    #[test]
    fn an_address_claimed_twice_belongs_to_nobody() {
        let table = SessionTable::from_connected(&live(&[
            ("alice", "10.99.0.2"),
            ("bob", "10.99.0.2"),
            ("bob", "10.99.0.3"),
        ]));
        assert_eq!(table.connected(), live(&[("bob", "10.99.0.3")]));
    }
}
