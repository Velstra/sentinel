//! Durable commit-confirm for management writes. The recovery timer is a
//! separate systemd service: killing/restarting the HTTP server cannot cancel
//! it. An unconfirmed revision is also recovered before boot reconciliation.
use std::{
    cell::Cell,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    config::Appliance,
    repl::{self, Apply},
    session, system,
};

thread_local! { static INTERNAL: Cell<bool> = const { Cell::new(false) }; }

fn internal<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            INTERNAL.with(|v| v.set(self.0));
        }
    }
    let _reset = Reset(INTERNAL.with(|v| v.replace(true)));
    f()
}

fn journal(path: &Path) -> PathBuf {
    path.with_file_name(format!(
        ".{}.pending.json",
        path.file_name().unwrap_or_default().to_string_lossy()
    ))
}

#[derive(Serialize, Deserialize)]
struct Pending {
    version: u32,
    id: String,
    boot: String,
    deadline_ms: u64,
    saved: String,
    running: String,
    candidate_revision: String,
    candidate: String,
    timeout_seconds: u32,
    ready: bool,
    /// Restores of the previous network that have failed so far. Defaulted so
    /// a journal written before the bound existed still reads.
    #[serde(default)]
    recovery_attempts: u32,
    /// CLOCK_BOOTTIME before which the timer must not try again. The journal
    /// is boot-bound, so a monotonic deadline is never compared across boots.
    #[serde(default)]
    retry_at_ms: u64,
    /// Recovery gave up. The saved bytes are restored, but the live network
    /// is whatever the last failed apply left; only an administrator can
    /// decide that is acceptable, so writes stay blocked until one does.
    #[serde(default)]
    recovery_failed: bool,
    /// What the operator should know before confirming: static routes that are not in use.
    #[serde(default)]
    warnings: Vec<String>,
}

/// How many times the timer reconciles the previous network before it stops.
/// Every attempt rewrites interfaces, routes and the data plane, so an apply
/// that cannot succeed must not be repeated forever: that churn was itself an
/// outage, and it hid the original failure under a once-a-second restart.
const MAX_RECOVERY_ATTEMPTS: u32 = 5;
/// The first retry waits this long and every later one doubles it, so a
/// transient failure (a link still settling) is retried promptly while a
/// persistent one is given up within about half a minute.
const RECOVERY_BACKOFF_MS: u64 = 2_000;

fn recovery_backoff_ms(attempts: u32) -> u64 {
    RECOVERY_BACKOFF_MS << attempts.saturating_sub(1).min(4)
}

/// What an administrator is told once recovery has given up. The way out is
/// named because nothing else will end the state short of a reboot.
const RECOVERY_FAILED_HINT: &str = "automatic recovery of the configuration transaction failed; the saved \
     configuration is restored but the live network may not match it. Inspect the \
     appliance, then run `sentinel config recover --accept-current` (or POST \
     /api/v1/config/recovery/accept) to end the transaction, or reboot to apply the \
     saved configuration";

/// A restore attempt failed and the watcher will try again after a backoff. Its
/// own type so the recovery unit can report it without failing: only giving up
/// is an incident worth an `OnFailure=` alert, not every attempt on the way.
#[derive(Debug)]
pub struct RecoveryRetrying {
    attempt: u32,
    delay_ms: u64,
}
impl std::fmt::Display for RecoveryRetrying {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "configuration recovery attempt {} of {MAX_RECOVERY_ATTEMPTS} failed; retrying in {}s",
            self.attempt,
            self.delay_ms.div_ceil(1000)
        )
    }
}
/// Whether `error` is a failed attempt that will be retried rather than the
/// terminal failure.
pub fn will_retry(error: &anyhow::Error) -> bool {
    error.downcast_ref::<RecoveryRetrying>().is_some()
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum OutcomeKind {
    Confirmed,
    Reverted,
    ApplyFailed,
    /// Recovery gave up after its bounded retries; the journal is retained.
    RecoveryFailed,
    /// An administrator ended a failed recovery and accepted the live state.
    RecoveryAbandoned,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    id: String,
    revision: String,
    outcome: OutcomeKind,
    at: u64,
}
fn outcome_path(path: &Path) -> PathBuf {
    path.with_file_name(format!(
        ".{}.result.json",
        path.file_name().unwrap_or_default().to_string_lossy()
    ))
}
fn last_outcome(path: &Path) -> Option<Outcome> {
    system::read_owned_file(&outcome_path(path))
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str(&text).ok())
}
fn record_outcome(path: &Path, pending: &Pending, outcome: OutcomeKind) {
    let receipt = Outcome {
        id: pending.id.clone(),
        revision: pending.candidate_revision.clone(),
        outcome,
        at: crate::aaa::unix_now(),
    };
    // Receipt failure must never undo a completed confirmation or recovery.
    if let Err(error) = serde_json::to_string(&receipt)
        .map_err(anyhow::Error::from)
        .and_then(|text| system::install_ha_secret(&outcome_path(path), &text))
    {
        eprintln!("warning: recording configuration outcome: {error:#}");
    }
}

fn boot() -> Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into())
}
fn now_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_BOOTTIME counts suspend and cannot be moved by NTP or an operator.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) },
        0
    );
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
}

/// True only when the journal path does not exist; any other answer (an
/// entry of any type, an unreadable directory) is left to the locked read.
fn no_journal(path: &Path) -> Result<bool> {
    match journal(path).symlink_metadata() {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error).context("looking for a pending configuration transaction"),
    }
}

fn read(path: &Path) -> Result<Option<Pending>> {
    let Some(text) = system::read_owned_regular(&journal(path), 64 * 1024 * 1024)? else {
        return Ok(None);
    };
    let pending: Pending =
        serde_json::from_str(&text).context("reading pending configuration transaction")?;
    ensure!(
        pending.version == 1,
        "unsupported pending configuration journal"
    );
    ensure!(
        valid_boot_id(&pending.boot),
        "invalid pending configuration boot identity"
    );
    Ok(Some(pending))
}

fn valid_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn write(path: &Path, pending: &Pending) -> Result<()> {
    system::install_ha_secret(&journal(path), &serde_json::to_string(pending)?)
}
fn clear(path: &Path) -> Result<()> {
    system::remove_file(&journal(path))?;
    std::fs::File::open(
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

/// Every CLI/API writer cooperates; a save must never replace the rollback
/// target, nor may a concurrent commit silently invalidate its confirmation.
pub fn ensure_writable(path: &Path) -> Result<()> {
    if !INTERNAL.with(Cell::get)
        && let Some(pending) = read(path)?
    {
        ensure!(!pending.recovery_failed, "{RECOVERY_FAILED_HINT}");
        anyhow::bail!(
            "configuration confirmation pending; confirm or revert it before another write"
        );
    }
    Ok(())
}

/// Automatic refreshes defer a recognized transaction but must surface a
/// corrupt/unreadable journal, rather than report a healthy successful apply.
pub(crate) fn has_pending(path: &Path) -> Result<bool> {
    Ok(read(path)?.is_some())
}

fn require_prior_boot(pending: &Pending) -> Result<()> {
    ensure!(
        pending.boot != boot()?,
        "same-boot configuration confirmation pending; boot recovery is only permitted after a genuine reboot"
    );
    Ok(())
}

/// Admission before boot initialization changes any state. The actual recovery
/// repeats this check under the same locks; callers cannot turn a live trial
/// into a boot recovery by restarting its boot-seed unit.
pub(crate) fn ensure_boot_recovery(path: &Path) -> Result<()> {
    let _lock = system::apply_lock()?;
    let _file = system::lock_config_at(&path.with_extension("transaction.lock"))?;
    if let Some(pending) = read(path)? {
        require_prior_boot(&pending)?;
    }
    Ok(())
}

fn public(p: &Pending) -> Value {
    json!({"id":p.id,"revision":p.candidate_revision,"ready":p.ready,
        "reverting":p.deadline_ms==0,"timeout_seconds":p.timeout_seconds,"remaining_seconds":p.deadline_ms.saturating_sub(now_ms()).div_ceil(1000),
        "recovery_attempts":p.recovery_attempts,"recovery_failed":p.recovery_failed,
        "warnings":p.warnings})
}

pub fn status(path: &Path) -> Result<Value> {
    // Journal replacement is atomic. Reading it must not wait for an apply's
    // lock: the replacement API needs to report progress while the worker owns
    // network reconciliation.
    Ok(json!({"pending":read(path)?.as_ref().map(public),"last_result":last_outcome(path)}))
}

/// Snapshot and journal BEFORE applying. Recovery is armed before any network
/// mutation, and the final confirmation window starts after reconciliation.
pub fn begin(path: &Path, candidate: &Appliance, act: &Apply, seconds: u32) -> Result<Value> {
    // --no-apply may still persist a provisional configuration. Only truly
    // off-box editing (no appliance runtime) may bypass the PID1 admission.
    let commit_confirm = || {
        crate::confirm::ensure_idle_for_write(act.enabled)?;
        Ok(false)
    };
    begin_with(
        path,
        candidate,
        act,
        seconds,
        commit_confirm,
        |next, previous| {
            if act.enabled {
                repl::apply_live(next, act, previous)?;
            }
            Ok(())
        },
    )
}

/// The configuration a journal calls running. Until the first commit after a
/// boot it is the saved file, which is read as the boot read it: a value this
/// version refuses must not block the change that fixes it.
fn in_force(path: &Path, running: &str, saved: &str) -> Result<Appliance> {
    if running == saved {
        Appliance::own(path, running)
    } else {
        Appliance::from_toml(running)
    }
}

fn begin_with(
    path: &Path,
    candidate: &Appliance,
    act: &Apply,
    seconds: u32,
    commit_confirm_pending: impl FnOnce() -> Result<bool>,
    apply: impl FnOnce(&Appliance, Option<&Appliance>) -> Result<()>,
) -> Result<Value> {
    ensure!(
        (1..=3600).contains(&seconds),
        "confirmation timeout must be 1–3600 seconds"
    );
    candidate.validate()?;
    let _lock = system::apply_lock()?;
    let _file = system::lock_config_at(&path.with_extension("transaction.lock"))?;
    ensure_writable(path)?;
    // Checked under the apply lock that `commit-confirm` holds until its timer
    // is armed: the two must never be pending at once, or the CLI timer's
    // rollback and a CLI `confirm` would act on this transaction.
    ensure!(
        !commit_confirm_pending()?,
        "a CLI commit-confirm is pending; `confirm` it or let it roll back before \
         applying a management change"
    );
    let saved = system::read_owned_file(path)?.context("safe apply requires a saved baseline")?;
    // Read as boot reads it (CTRL-08): the revert restores this file, which boots.
    Appliance::saved_lenient(path, &saved).context("validating the rollback baseline")?;
    let running = if act.enabled {
        session::Session::read_running_at(Path::new(session::Session::RUNNING))?
            .unwrap_or_else(|| saved.clone())
    } else {
        saved.clone()
    };
    let previous = in_force(path, &running, &saved)?;
    crate::admission::check(Some(&previous), candidate)?;
    if act.enabled {
        // The journal written below is what starts the independent recovery
        // service; without its watcher an unconfirmed revision would never
        // be reverted.
        let out = std::process::Command::new(system::bin("systemctl"))
            .args(["is-active", "sentinel-apply-recovery.path"])
            .output()?;
        ensure!(
            out.status.success(),
            "independent configuration recovery watcher is not active; refusing unsafe apply"
        );
    }
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|e| anyhow::anyhow!("transaction identity: {e}"))?;
    let mut pending = Pending {
        version: 1,
        id: nonce.iter().map(|b| format!("{b:02x}")).collect(),
        boot: boot()?,
        deadline_ms: now_ms()
            + if act.enabled {
                180_000
            } else {
                u64::from(seconds) * 1000
            },
        saved,
        running,
        candidate_revision: crate::ha::revision(candidate)?,
        candidate: candidate.to_toml()?,
        timeout_seconds: seconds,
        ready: false,
        recovery_attempts: 0,
        retry_at_ms: 0,
        recovery_failed: false,
        warnings: Vec::new(),
    };
    write(path, &pending)?;
    if act.enabled {
        // The API can restart itself (port/TLS changes) without terminating the
        // operation. Only the independent unit may mark the revision ready.
        if let Err(error) = launch_worker(path, &pending.id) {
            // No live reconciliation: the worker has not acknowledged launch.
            // Any ambiguously started child waits for apply.lock and must
            // re-read this journal's identity before its first side effect.
            recover(path, &Apply::off(), true, false)?;
            return Err(error);
        }
        return Ok(
            json!({"accepted":true,"applied":false,"saved":false,"pending":public(&pending)}),
        );
    }
    complete_with(path, &mut pending, candidate, act, |next| {
        apply(next, Some(&previous))
    })?;
    Ok(json!({"applied":false,"saved":true,"pending":public(&pending)}))
}

/// How often a worker starts the firewall agent at most: twice for the change,
/// for its rules and then for its links. If it fails after that, twice to undo
/// it, and twice again if that has to be repeated from the saved configuration.
const AGENT_STARTS: u32 = 2 + 2 + 2;
/// What a worker needs for everything else: networkd, the services, routing.
const WORKER_REST: std::time::Duration = std::time::Duration::from_secs(180);
/// How long a worker may take before systemd ends it. The way back is part of
/// it: ended in the middle of that, the box is on neither configuration until
/// the recovery service has restored the old one. The agent may hang with the
/// change, but not with the old configuration too, for then nothing can be
/// restored: 6 x 90 + (15 + 90) + 180 = 825 s.
const WORKER_LIMIT: std::time::Duration = crate::agent_start::LIMIT
    .saturating_mul(AGENT_STARTS)
    .saturating_add(crate::agent_start::HUNG)
    .saturating_add(WORKER_REST);

fn launch_worker(path: &Path, id: &str) -> Result<()> {
    let mut args = vec![
        format!("--unit=sentinel-provisional-{}", &id[..16]),
        "--collect".into(),
        "--property=Type=exec".into(),
        format!("--property=RuntimeMaxSec={}s", WORKER_LIMIT.as_secs()),
        "--property=KillMode=control-group".into(),
    ];
    if let Some(path) = std::env::var_os("PATH") {
        args.push(format!("--setenv=PATH={}", path.to_string_lossy()));
    }
    for (key, value) in
        std::env::vars().filter(|(key, _)| key.starts_with("SENTINEL_") && key.ends_with("_BIN"))
    {
        args.push(format!("--setenv={key}={value}"));
    }
    args.extend([
        system::bin("sentinel-self"),
        "apply-pending".into(),
        "--config".into(),
        path.to_str().context("non-UTF-8 config path")?.into(),
        "--id".into(),
        id.into(),
    ]);
    let refs: Vec<_> = args.iter().map(String::as_str).collect();
    let output = system::escalated_output("systemd-run", &refs)?;
    ensure!(
        output.status.success(),
        "starting independent configuration worker: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn complete_with(
    path: &Path,
    pending: &mut Pending,
    candidate: &Appliance,
    act: &Apply,
    apply: impl FnOnce(&Appliance) -> Result<()>,
) -> Result<()> {
    internal(|| {
        // Services restarted by reconciliation must read the proposed desired
        // document, including its new TLS settings. The journal protects the
        // exact saved bytes throughout this provisional publication.
        session::persist_appliance(candidate, path, false)?;
        apply(candidate).context("applying the provisional configuration")?;
        if act.enabled {
            system::install_config_file(
                Path::new(session::Session::RUNNING),
                &candidate.to_toml()?,
            )?;
            pending.warnings = crate::pending_routes::report(candidate);
        }
        pending.deadline_ms = now_ms() + u64::from(pending.timeout_seconds) * 1000;
        pending.ready = true;
        write(path, pending)
    })
}

pub fn apply_pending(path: &Path, id: &str, act: &Apply) -> Result<()> {
    let _lock = system::apply_lock()?;
    let _file = system::lock_config_at(&path.with_extension("transaction.lock"))?;
    let mut pending = read(path)?.context("provisional configuration no longer pending")?;
    ensure!(
        pending.id == id
            && !pending.ready
            && pending.boot == boot()?
            && now_ms() < pending.deadline_ms,
        "stale or expired provisional worker"
    );
    let candidate = Appliance::from_toml(&pending.candidate)?;
    ensure!(
        crate::ha::revision(&candidate)? == pending.candidate_revision,
        "provisional journal revision mismatch"
    );
    let previous = in_force(path, &pending.running, &pending.saved)?;
    // Re-check the protected journal before publishing its candidate, including
    // journals written by an earlier executable. Admission failure uses the
    // same owned recovery path as a failed reconciliation, never a new write.
    let applied = crate::admission::check(Some(&previous), &candidate).and_then(|()| {
        complete_with(path, &mut pending, &candidate, act, |next| {
            repl::apply_live(next, act, Some(&previous))
        })
    });
    if let Err(error) = applied {
        pending.deadline_ms = 0;
        let _ = write(path, &pending);
        record_outcome(path, &pending, OutcomeKind::ApplyFailed);
        return match recover(path, act, true, false) {
            Ok(_) => Err(error)
                .context("provisional apply failed; previous working configuration restored"),
            Err(recovery) => Err(error).context(format!(
                "provisional apply failed and recovery requires retry: {recovery:#}"
            )),
        };
    }
    Ok(())
}

pub fn confirm(path: &Path, id: &str, act: &Apply) -> Result<Value> {
    let _lock = system::apply_lock()?;
    let _file = system::lock_config_at(&path.with_extension("transaction.lock"))?;
    let pending = match read(path)? {
        Some(pending) => pending,
        None => {
            if let Some(receipt) = last_outcome(path)
                .filter(|receipt| receipt.id == id && receipt.outcome == OutcomeKind::Confirmed)
            {
                ensure!(
                    crate::ha::revision(&Appliance::load(path)?)? == receipt.revision,
                    "the confirmed revision has been superseded"
                );
                return Ok(json!({"confirmed":true,"revision":receipt.revision}));
            }
            anyhow::bail!("no configuration confirmation is pending");
        }
    };
    ensure!(pending.id == id, "stale configuration confirmation");
    ensure!(
        pending.ready && pending.boot == boot()? && now_ms() < pending.deadline_ms,
        "configuration confirmation expired or apply has not completed"
    );
    let candidate = Appliance::load(path)?;
    ensure!(
        crate::ha::revision(&candidate)? == pending.candidate_revision,
        "configuration changed outside the pending transaction"
    );
    let previous = Appliance::own(path, &pending.saved)?;
    // Queue the durable HA outbox before removing recovery protection. The
    // worker shares apply.lock, so it cannot publish until this commit returns.
    if act.enabled {
        crate::configsync::enqueue(&candidate, Some(&previous))?;
    }
    clear(path)?;
    record_outcome(path, &pending, OutcomeKind::Confirmed);
    let keep = candidate
        .system
        .commit_revisions
        .map(|n| n as usize)
        .unwrap_or(crate::archive::ARCHIVE_KEEP);
    if let Err(error) = crate::archive::archive_config(path, &candidate.to_toml()?, keep) {
        eprintln!("warning: archiving confirmed revision: {error:#}");
    }
    Ok(json!({"confirmed":true,"revision":pending.candidate_revision}))
}

pub fn revert(path: &Path, id: &str, act: &Apply) -> Result<bool> {
    let _lock = system::apply_lock()?;
    let _file = system::lock_config_at(&path.with_extension("transaction.lock"))?;
    let mut pending = match read(path)? {
        Some(pending) => pending,
        None => {
            ensure!(
                last_outcome(path).is_some_and(
                    |receipt| receipt.id == id && receipt.outcome != OutcomeKind::Confirmed
                ),
                "stale configuration transaction"
            );
            return Ok(true);
        }
    };
    ensure!(pending.id == id, "stale configuration transaction");
    // A revert IS a recovery; asking again after it gave up would only restart
    // the churn the bound exists to stop.
    ensure!(!pending.recovery_failed, "{RECOVERY_FAILED_HINT}");
    if act.enabled {
        // A reverse port/TLS change can terminate this API too. Persist the
        // request, then let the independent recovery unit finish it.
        pending.deadline_ms = 0;
        pending.ready = false;
        write(path, &pending)?;
        return Ok(false);
    }
    recover(path, act, true, false)
}

/// On boot, restore the canonical saved document before any service renders
/// it. During normal operation reconcile the exact previous running snapshot.
pub fn recover(path: &Path, act: &Apply, force: bool, booting: bool) -> Result<bool> {
    recover_with(path, act, force, booting, |next| {
        if act.enabled {
            // A restore: a held link the data plane cannot raise stays dark
            // and is reported, rather than failing every bounded attempt and
            // leaving all writes blocked behind `recovery_failed`.
            repl::restore_live(next, act)?;
        }
        Ok(())
    })
}
fn recover_with(
    path: &Path,
    act: &Apply,
    force: bool,
    booting: bool,
    apply: impl FnOnce(&Appliance) -> Result<()>,
) -> Result<bool> {
    // The watcher looks every second while a journal exists. Without one
    // there is nothing to recover, and holding the configuration locks for a
    // look made nonblocking writers (an update job's final checkpoint, the
    // API's update admission) fail as busy. A writer creates the journal under
    // the same locks, and writing it starts the watcher again.
    // Boot and explicit requests keep taking the locks: the boot run is what
    // creates the transaction lock as root for later sessions to share.
    if !force && !booting && no_journal(path)? {
        return Ok(false);
    }
    let _lock = system::apply_lock()?;
    let _file = system::lock_config_at(&path.with_extension("transaction.lock"))?;
    let Some(mut pending) = read(path)? else {
        return Ok(false);
    };
    // Only a genuine later boot may render a prior-boot baseline without live
    // reconciliation. A public boot-seed invocation during the original boot
    // must not erase its active API transaction or leave RUNNING divergent.
    if booting {
        require_prior_boot(&pending)?;
    } else {
        if pending.recovery_failed {
            // The timer has nothing left to do; an explicit request is told why.
            ensure!(!force, "{RECOVERY_FAILED_HINT}");
            return Ok(false);
        }
        // Both deadlines are CLOCK_BOOTTIME of the boot that wrote them, so
        // they mean nothing in a later boot: comparing a prior boot's backoff
        // against this boot's uptime deferred recovery by up to the old
        // uptime (CTRL-22).
        let this_boot = pending.boot == boot()?;
        if !force && this_boot && (now_ms() < pending.deadline_ms || now_ms() < pending.retry_at_ms)
        {
            return Ok(false);
        }
    }
    let restored = internal(|| {
        // The exact saved bytes come back BEFORE the live apply is attempted,
        // so even a restore that keeps failing leaves the document a reboot
        // renders being the confirmed one.
        system::install_config_file(path, &pending.saved)?;
        if !booting {
            let previous = in_force(path, &pending.running, &pending.saved)?;
            apply(&previous).context("restoring the previous working network configuration")?;
            if act.enabled {
                // RUNNING is read strictly: from a saved file only the boot
                // took, it gets what the box runs of it.
                let running = match Appliance::from_toml(&pending.running) {
                    Ok(_) => pending.running.clone(),
                    Err(_) => previous.to_toml()?,
                };
                system::install_config_file(Path::new(session::Session::RUNNING), &running)?;
            }
        }
        clear(path)
    });
    if let Err(error) = restored {
        return Err(if booting {
            error
        } else {
            failed_attempt(path, &mut pending, error)
        });
    }
    if !last_outcome(path).is_some_and(|receipt| {
        receipt.id == pending.id && receipt.outcome == OutcomeKind::ApplyFailed
    }) {
        record_outcome(path, &pending, OutcomeKind::Reverted);
    }
    Ok(true)
}

/// How often the recovery watcher looks at an open transaction.
const WATCH_TICK: std::time::Duration = std::time::Duration::from_secs(1);

/// `sentinel apply-recovery --watch`: the recovery service's body. systemd
/// starts it when the transaction journal changes (a path unit) and once at
/// boot. It looks once a second while a transaction waits for confirmation or
/// for a retry, and exits when none does — so an idle box runs nothing, where
/// a one-second timer used to start a unit 86,400 times a day.
///
/// Nothing but giving up ends a watch over a waiting transaction: a failed
/// attempt that will be retried, a busy lock or a journal that cannot be read
/// for a moment are logged and looked at again a second later, as the timer
/// did. Giving up is reported once, by the run that gave up ([`gave_up`]); the
/// unit exits with its own status for it, which is the `OnFailure=` alert.
pub fn watch(path: &Path, act: &Apply) -> Result<()> {
    watch_with(
        || recover(path, act, false, false),
        || journal_state(path),
        || std::thread::sleep(WATCH_TICK),
    )
}

/// What the transaction journal asks of the recovery watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Journal {
    /// No transaction is open.
    None,
    /// A transaction waits for its deadline or for a retry.
    Awaiting,
    /// Recovery gave up; the journal is kept for an administrator.
    GaveUp,
}

/// The one error a watch ends with: this run's restore gave up.
#[derive(Debug)]
struct RecoveryGaveUp;
/// The recovery service's exit status for giving up: the unit's
/// `RestartPreventExitStatus=`, so this one failure stays failed and alerts
/// while any other (a panic, a signal) is restarted.
pub const GAVE_UP_EXIT: i32 = 3;
impl std::fmt::Display for RecoveryGaveUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("configuration recovery gave up")
    }
}

/// Whether a watch ended because recovery gave up (the alert), not for any
/// reason a restart would cure.
pub fn gave_up(error: &anyhow::Error) -> bool {
    error.downcast_ref::<RecoveryGaveUp>().is_some()
}

fn watch_with(
    mut attempt: impl FnMut() -> Result<bool>,
    mut state: impl FnMut() -> Result<Journal>,
    mut tick: impl FnMut(),
) -> Result<()> {
    // The same failure every second is one line, not 86,400.
    let mut last_warning = String::new();
    let mut warn = |error: &anyhow::Error| {
        let text = format!("{error:#}");
        if text != last_warning {
            eprintln!("warning: {text}");
            last_warning = text;
        }
    };
    loop {
        let outcome = attempt();
        match state() {
            Ok(Journal::None) => return Ok(()),
            Ok(Journal::GaveUp) => {
                // Gave up in this run: report it. Found that way: it was
                // reported by the run that gave up, and waits for an
                // administrator, not for another look.
                return match outcome {
                    Err(error) => Err(error.context(RecoveryGaveUp)),
                    Ok(_) => Ok(()),
                };
            }
            Ok(Journal::Awaiting) => {
                if let Err(error) = &outcome {
                    warn(error);
                }
            }
            // Unknown is treated as waiting: a spare look costs nothing,
            // a missed revert costs the network.
            Err(error) => warn(&error),
        }
        tick();
    }
}

/// `sentinel apply-recovery --rearm`, the recovery service's ExecStopPost.
/// A watcher can end while a transaction still waits — a journal written in
/// the instant between its last look and its exit raises a path event while
/// the unit still counts as active, and that start is a no-op; or it was sent
/// a SIGTERM. The path unit will not fire again for that journal, so this
/// starts the watcher again. A journal that is gone or given up on starts
/// nothing, so this cannot loop.
pub fn rearm(path: &Path) -> Result<()> {
    rearm_with(journal_state(path), || {
        let out = std::process::Command::new(system::bin("systemctl"))
            .args(["--no-block", "start", "sentinel-apply-recovery.service"])
            .output()
            .context("restarting the recovery watcher")?;
        ensure!(
            out.status.success(),
            "restarting the recovery watcher: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(())
    })
}

fn rearm_with(state: Result<Journal>, start: impl FnOnce() -> Result<()>) -> Result<()> {
    match state {
        Ok(Journal::None | Journal::GaveUp) => Ok(()),
        Ok(Journal::Awaiting) => start(),
        Err(error) => {
            eprintln!("warning: {error:#}; starting the recovery watcher to look again");
            start()
        }
    }
}

/// Where the transaction journal stands, for the watcher.
pub fn journal_state(path: &Path) -> Result<Journal> {
    if no_journal(path)? {
        return Ok(Journal::None);
    }
    Ok(match read(path)? {
        None => Journal::None,
        Some(pending) if pending.recovery_failed => Journal::GaveUp,
        Some(_) => Journal::Awaiting,
    })
}

/// Count a failed restore: schedule the next attempt, or give up for good once
/// the bound is reached. The journal is kept either way; it is the only thing
/// that still knows the previous network, and it is what a reboot recovers.
fn failed_attempt(path: &Path, pending: &mut Pending, error: anyhow::Error) -> anyhow::Error {
    pending.recovery_attempts += 1;
    let attempt = pending.recovery_attempts;
    if attempt >= MAX_RECOVERY_ATTEMPTS {
        pending.recovery_failed = true;
        if let Err(write_error) = write(path, pending) {
            return error.context(format!(
                "configuration recovery failed and could not be recorded: {write_error:#}"
            ));
        }
        record_outcome(path, pending, OutcomeKind::RecoveryFailed);
        return error.context(format!(
            "giving up after {attempt} attempts: {RECOVERY_FAILED_HINT}"
        ));
    }
    let delay_ms = recovery_backoff_ms(attempt);
    pending.retry_at_ms = now_ms() + delay_ms;
    if let Err(write_error) = write(path, pending) {
        // Unrecorded, the next tick simply tries again sooner; that is the old
        // behaviour, not a lost transaction.
        eprintln!("warning: recording the recovery backoff: {write_error:#}");
    }
    error.context(RecoveryRetrying { attempt, delay_ms })
}

/// End a transaction whose recovery gave up, accepting the live network as it
/// is. Refused while recovery is still being attempted: abandoning a restore
/// that may yet succeed would trade a known configuration for an unknown one.
/// The saved document stays the one the transaction started from — the
/// candidate was never confirmed — so re-applying the saved configuration
/// (`confirm-rollback`) reconciles towards it. `id`, when given, binds the
/// request to the transaction the caller looked at.
pub fn accept_current(path: &Path, id: Option<&str>) -> Result<Value> {
    let _lock = system::apply_lock()?;
    let _file = system::lock_config_at(&path.with_extension("transaction.lock"))?;
    let pending = read(path)?.context("no configuration transaction is pending")?;
    ensure!(
        id.is_none_or(|id| id == pending.id),
        "stale configuration transaction"
    );
    ensure!(
        pending.recovery_failed,
        "recovery of the pending configuration transaction is still in progress \
         ({} of {MAX_RECOVERY_ATTEMPTS} attempts failed); it can only be abandoned once it has given up",
        pending.recovery_attempts
    );
    internal(|| {
        system::install_config_file(path, &pending.saved)?;
        clear(path)
    })?;
    record_outcome(path, &pending, OutcomeKind::RecoveryAbandoned);
    Ok(json!({"abandoned":true,"id":pending.id}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fixture() -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "sentinel-safe-{}-{:x}",
            std::process::id(),
            u64::from_ne_bytes(nonce)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("appliance.toml");
        std::fs::write(
            &path,
            "# working baseline\n[system]\nhostname = \"working\"\n",
        )
        .unwrap();
        path
    }
    fn next() -> Appliance {
        Appliance::from_toml("[system]\nhostname=\"provisional\"\n").unwrap()
    }
    fn legacy_destination_zone_policy() -> Appliance {
        Appliance::from_toml(
            "[system]\nhostname='working'\n[[interface]]\nname='wan0'\nzone='wan'\naddress='198.18.110.11/24'\n[[rule]]\nname='telnet'\nfrom='wan'\nto='wan'\nproto='tcp'\nport=23\naction='reject'\n",
        ).unwrap()
    }
    /// The outer limit has to leave room for all that the worker waits for, the
    /// way back included.
    #[test]
    fn a_worker_outlives_every_wait_of_a_commit_and_of_its_way_back() {
        use crate::agent_start::{HUNG, LIMIT};
        let (forward, back, again) = (2 * LIMIT, HUNG + 2 * LIMIT, 2 * LIMIT);
        let rest = std::time::Duration::from_secs(180);
        assert!(WORKER_LIMIT >= forward + back + again + rest);
        assert_eq!(WORKER_LIMIT.as_secs(), 825);
    }
    #[test]
    fn destination_zone_admission_precedes_journal_persistence_and_reconciliation() {
        let path = fixture();
        let original = std::fs::read(&path).unwrap();
        let error = begin_with(
            &path,
            &legacy_destination_zone_policy(),
            &Apply::off(),
            60,
            || Ok(false),
            |_, _| panic!("refused policy reached reconciliation"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("telnet"), "{error:#}");
        assert!(read(&path).unwrap().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn destination_zone_legacy_unrelated_edit_and_owned_recovery_remain_available() {
        let path = fixture();
        let mut candidate = legacy_destination_zone_policy();
        std::fs::write(&path, candidate.to_toml().unwrap()).unwrap();
        let original = std::fs::read(&path).unwrap();
        candidate.system.hostname = "provisional".into();
        begin(&path, &candidate, &Apply::off(), 60).unwrap();
        assert_eq!(
            Appliance::load(&path).unwrap().system.hostname,
            "provisional"
        );
        assert!(recover(&path, &Apply::off(), true, false).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    /// A key an earlier version saved and this one refuses in a change: the box
    /// has booted with it, and the change that fixes it can be reverted and
    /// confirmed like any other.
    #[test]
    fn a_saved_bfd_key_that_cannot_be_used_stops_neither_its_fix_nor_the_revert() {
        let path = fixture();
        let original = "[system]\nhostname='working'\n[protocols.bfd]\nauth-type='keyed-sha1'\n";
        std::fs::write(&path, original).unwrap();
        let act = Apply::off();
        let mut change = Appliance::load(&path).unwrap();
        change.system.hostname = "provisional".into();
        let refused = begin(&path, &change, &act, 60).unwrap_err();
        assert!(
            format!("{refused:#}").contains("auth-key is not"),
            "{refused:#}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        change.protocols.bfd.as_mut().unwrap().auth_key = Some("k".into());
        begin(&path, &change, &act, 60).unwrap();
        let mut restored = false;
        recover_with(&path, &act, true, false, |a| {
            restored = a.system.hostname == "working";
            Ok(())
        })
        .unwrap();
        assert!(restored);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        let begun = begin(&path, &change, &act, 60).unwrap();
        confirm(&path, begun["pending"]["id"].as_str().unwrap(), &act).unwrap();
        assert_eq!(
            Appliance::load(&path).unwrap().system.hostname,
            "provisional"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn destination_zone_worker_rechecks_old_journal_before_publishing_candidate() {
        let path = fixture();
        let original = std::fs::read(&path).unwrap();
        begin(&path, &next(), &Apply::off(), 60).unwrap();
        let mut pending = read(&path).unwrap().unwrap();
        let refused = legacy_destination_zone_policy();
        pending.candidate = refused.to_toml().unwrap();
        pending.candidate_revision = crate::ha::revision(&refused).unwrap();
        pending.ready = false;
        write(&path, &pending).unwrap();
        let error = apply_pending(&path, &pending.id, &Apply::off()).unwrap_err();
        assert!(format!("{error:#}").contains("telnet"), "{error:#}");
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(read(&path).unwrap().is_none());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn unconfirmed_revision_restores_exact_saved_bytes_and_runtime() {
        let path = fixture();
        let original = std::fs::read(&path).unwrap();
        begin(&path, &next(), &Apply::off(), 60).unwrap();
        assert!(ensure_writable(&path).is_err());
        assert!(session::persist_appliance(&next(), &path, false).is_err());
        assert_eq!(
            std::fs::metadata(journal(&path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!recover(&path, &Apply::off(), false, false).unwrap());
        let mut p = read(&path).unwrap().unwrap();
        p.deadline_ms = 0;
        write(&path, &p).unwrap();
        let mut restored = false;
        assert!(
            recover_with(&path, &Apply::off(), false, false, |a| {
                assert_eq!(a.system.hostname, "working");
                restored = true;
                Ok(())
            })
            .unwrap()
        );
        assert!(restored);
        assert_eq!(status(&path).unwrap()["last_result"]["outcome"], "reverted");
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(ensure_writable(&path).is_ok());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn confirmation_is_bound_to_the_revision_and_deadline() {
        let path = fixture();
        let r = begin(&path, &next(), &Apply::off(), 60).unwrap();
        assert!(confirm(&path, "stale", &Apply::off()).is_err());
        assert!(begin(&path, &next(), &Apply::off(), 60).is_err());
        let id = r["pending"]["id"].as_str().unwrap();
        confirm(&path, id, &Apply::off()).unwrap();
        assert_eq!(
            status(&path).unwrap()["last_result"]["outcome"],
            "confirmed"
        );
        confirm(&path, id, &Apply::off()).unwrap();
        assert!(!recover(&path, &Apply::off(), true, false).unwrap());
        assert_eq!(
            Appliance::load(&path).unwrap().system.hostname,
            "provisional"
        );
        let r = begin(&path, &next(), &Apply::off(), 60).unwrap();
        let mut p = read(&path).unwrap().unwrap();
        p.deadline_ms = 0;
        write(&path, &p).unwrap();
        assert!(confirm(&path, r["pending"]["id"].as_str().unwrap(), &Apply::off()).is_err());
        recover(&path, &Apply::off(), true, false).unwrap();
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn failed_apply_and_failed_recovery_retain_durable_protection() {
        let path = fixture();
        assert!(
            begin_with(
                &path,
                &next(),
                &Apply::off(),
                60,
                || Ok(false),
                |_, _| anyhow::bail!("failed network apply")
            )
            .is_err()
        );
        assert!(read(&path).unwrap().is_some());
        assert!(
            recover_with(&path, &Apply::off(), true, false, |_| anyhow::bail!(
                "retry me"
            ))
            .is_err()
        );
        assert!(read(&path).unwrap().is_some());
        recover(&path, &Apply::off(), true, false).unwrap();
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "working");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn a_management_transaction_is_refused_while_commit_confirm_is_pending() {
        let path = fixture();
        let refused = begin_with(
            &path,
            &next(),
            &Apply::off(),
            60,
            || Ok(true),
            |_, _| panic!("nothing may be applied over a pending commit-confirm"),
        )
        .unwrap_err();
        assert!(refused.to_string().contains("commit-confirm"), "{refused}");
        assert!(read(&path).unwrap().is_none(), "no journal may be written");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn a_failed_cli_protection_query_cannot_authorize_a_management_write() {
        let path = fixture();
        let original = std::fs::read(&path).unwrap();
        let refused = begin_with(
            &path,
            &next(),
            &Apply::off(),
            60,
            || anyhow::bail!("cannot inspect commit-confirm unit state"),
            |_, _| panic!("failed admission must precede every network mutation"),
        )
        .unwrap_err();
        assert!(refused.to_string().contains("cannot inspect"));
        assert!(read(&path).unwrap().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn idle_recovery_tick_takes_no_configuration_lock() {
        // The timer fires every second. With no transaction journal it has
        // nothing to do, and holding the configuration locks for that tick
        // made every nonblocking writer that met it (an update job's final
        // checkpoint, the API's update admission) fail as "busy".
        use std::os::unix::io::AsRawFd;
        let path = fixture();
        let held = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("transaction.lock"))
            .unwrap();
        assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
        let (done, finished) = std::sync::mpsc::channel();
        let tick = path.clone();
        std::thread::spawn(move || {
            let result = recover_with(&tick, &Apply::off(), false, false, |_| {
                panic!("nothing to recover")
            });
            let _ = done.send(result.map_err(|error| format!("{error:#}")));
        });
        let result = finished
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("an idle recovery tick waited for a held configuration lock");
        assert_eq!(result, Ok(false));
        drop(held);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    /// The watcher keeps looking while a transaction waits and stops once it
    /// is settled: a real journal, a deadline that passes after a few ticks.
    #[test]
    fn the_watch_runs_until_the_open_transaction_is_recovered() {
        let path = fixture();
        begin(&path, &next(), &Apply::off(), 60).unwrap();
        let mut restores = 0;
        let mut ticks = 0;
        let mut attempt = || {
            recover_with(&path, &Apply::off(), false, false, |_| {
                restores += 1;
                Ok(())
            })
        };
        let result = watch_with(
            &mut attempt,
            || journal_state(&path),
            || {
                ticks += 1;
                if ticks == 3 {
                    // The confirmation window closes now.
                    let mut p = read(&path).unwrap().unwrap();
                    p.deadline_ms = 0;
                    write(&path, &p).unwrap();
                }
                assert!(ticks < 10, "the watch never noticed the deadline");
            },
        );
        result.unwrap();
        assert_eq!(
            ticks, 3,
            "it looked before the deadline and stopped after it"
        );
        assert_eq!(restores, 1);
        assert!(
            read(&path).unwrap().is_none(),
            "the transaction was recovered"
        );
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "working");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// Nothing open: one look, no tick. A failed attempt that will be retried
    /// keeps the watch going; a give-up this run caused ends it, as the one
    /// error the unit reports (its exit status is the alert).
    #[test]
    fn the_watch_outlives_retries_and_reports_giving_up() {
        let mut ticks = 0;
        watch_with(|| Ok(false), || Ok(Journal::None), || ticks += 1).unwrap();
        assert_eq!(ticks, 0, "an idle box must not tick");

        let attempts = std::cell::Cell::new(0);
        let mut ticks = 0;
        let outcome = watch_with(
            || {
                attempts.set(attempts.get() + 1);
                match attempts.get() {
                    1 => Err(anyhow::anyhow!("restore failed").context(RecoveryRetrying {
                        attempt: 1,
                        delay_ms: 1,
                    })),
                    _ => Err(anyhow::anyhow!("restore failed again")),
                }
            },
            || {
                Ok(if attempts.get() < 2 {
                    Journal::Awaiting
                } else {
                    Journal::GaveUp
                })
            },
            || ticks += 1,
        );
        assert_eq!(
            attempts.get(),
            2,
            "a retried attempt is not the end of the watch"
        );
        assert_eq!(ticks, 1);
        assert!(gave_up(&outcome.unwrap_err()));
    }

    /// The old one-second timer simply ran again after any failure. A lock
    /// that is busy, a journal that cannot be read for a moment, a failed
    /// apply that was not counted: none of them may end the only thing that
    /// will ever revert an unconfirmed change.
    #[test]
    fn a_transient_failure_does_not_end_the_watch() {
        let mut attempts = 0;
        let mut looks = 0;
        let mut ticks = 0;
        let outcome = watch_with(
            || {
                attempts += 1;
                match attempts {
                    1 => Err(anyhow::anyhow!("configuration lock is busy")),
                    _ => Ok(true),
                }
            },
            || {
                looks += 1;
                match looks {
                    1 => Ok(Journal::Awaiting),
                    2 => Err(anyhow::anyhow!("reading pending configuration transaction")),
                    _ => Ok(Journal::None),
                }
            },
            || ticks += 1,
        );
        outcome.expect("only giving up ends the watch with an error");
        assert_eq!(
            (attempts, ticks),
            (3, 2),
            "it kept looking through both failures"
        );
    }

    /// A journal recovery already gave up on (before this run) is the
    /// administrator's: this run neither retries it nor raises the alert
    /// again.
    #[test]
    fn a_journal_given_up_before_is_not_reported_again() {
        let mut ticks = 0;
        watch_with(|| Ok(false), || Ok(Journal::GaveUp), || ticks += 1)
            .expect("not this run's give-up");
        assert_eq!(ticks, 0);
    }

    /// The service's ExecStopPost: a watcher that ends while a transaction
    /// still waits (a journal written just as it exited, a stray SIGTERM) is
    /// started again; nothing is started for an idle or given-up journal.
    #[test]
    fn a_watcher_that_ends_with_a_transaction_waiting_is_started_again() {
        for (journal, wanted) in [
            (Journal::Awaiting, true),
            (Journal::None, false),
            (Journal::GaveUp, false),
        ] {
            let mut started = false;
            rearm_with(Ok(journal), || {
                started = true;
                Ok(())
            })
            .unwrap();
            assert_eq!(started, wanted, "{journal:?}");
        }
        // Unknown counts as waiting: a spare look costs one start.
        let mut started = false;
        rearm_with(Err(anyhow::anyhow!("unreadable")), || {
            started = true;
            Ok(())
        })
        .unwrap();
        assert!(started);
    }

    /// A recovery that gave up keeps its journal for the administrator, and
    /// the watcher has nothing left to look at in it.
    #[test]
    fn a_journal_recovery_gave_up_on_is_not_awaited() {
        let path = fixture();
        assert_eq!(journal_state(&path).unwrap(), Journal::None);
        begin(&path, &next(), &Apply::off(), 60).unwrap();
        assert_eq!(journal_state(&path).unwrap(), Journal::Awaiting);
        exhaust_recovery(&path);
        assert!(read(&path).unwrap().is_some(), "the journal is retained");
        assert_eq!(journal_state(&path).unwrap(), Journal::GaveUp);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn failed_recovery_backs_off_instead_of_reapplying_every_tick() {
        // The timer fires every second. A restore that cannot succeed must not
        // reconcile the whole network on every one of those ticks.
        let path = fixture();
        begin(&path, &next(), &Apply::off(), 60).unwrap();
        let mut p = read(&path).unwrap().unwrap();
        p.deadline_ms = 0;
        write(&path, &p).unwrap();
        let mut calls = 0;
        for _ in 0..3 {
            let _ = recover_with(&path, &Apply::off(), false, false, |_| {
                calls += 1;
                anyhow::bail!("restore failed")
            });
        }
        assert_eq!(calls, 1, "a failed restore was retried without backing off");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    /// Drive the timer past every backoff with an applier that always fails.
    fn exhaust_recovery(path: &Path) -> usize {
        let mut calls = 0;
        loop {
            let mut p = read(path).unwrap().unwrap();
            if p.recovery_failed {
                return calls;
            }
            p.deadline_ms = 0;
            p.retry_at_ms = 0;
            write(path, &p).unwrap();
            let error = recover_with(path, &Apply::off(), false, false, |_| {
                calls += 1;
                anyhow::bail!("restore failed")
            })
            .unwrap_err();
            assert_eq!(
                will_retry(&error),
                calls < MAX_RECOVERY_ATTEMPTS as usize,
                "only the last attempt is terminal: {error:#}"
            );
        }
    }
    #[test]
    fn exhausted_recovery_stops_reports_and_keeps_the_saved_bytes() {
        let path = fixture();
        let original = std::fs::read(&path).unwrap();
        begin(&path, &next(), &Apply::off(), 60).unwrap();
        assert_eq!(exhaust_recovery(&path), MAX_RECOVERY_ATTEMPTS as usize);
        // Terminal: no further attempt, not even when the backoff has elapsed.
        let mut p = read(&path).unwrap().unwrap();
        p.retry_at_ms = 0;
        write(&path, &p).unwrap();
        assert!(
            !recover_with(&path, &Apply::off(), false, false, |_| panic!(
                "recovery gave up; the timer must not reconcile again"
            ))
            .unwrap()
        );
        let status = status(&path).unwrap();
        assert_eq!(status["pending"]["recovery_failed"], true);
        assert_eq!(status["last_result"]["outcome"], "recovery-failed");
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let refused = ensure_writable(&path).unwrap_err().to_string();
        assert!(refused.contains("--accept-current"), "{refused}");
        // An explicit revert or forced recovery explains instead of churning.
        let id = p.id.clone();
        assert!(revert(&path, &id, &Apply::off()).is_err());
        assert!(recover_with(&path, &Apply::off(), true, false, |_| panic!("no churn")).is_err());
        // …and a reboot still renders the saved bytes and ends the journal.
        let mut prior_boot = read(&path).unwrap().unwrap();
        prior_boot.boot = "00000000-0000-0000-0000-000000000000".into();
        write(&path, &prior_boot).unwrap();
        assert!(
            recover_with(&path, &Apply::off(), false, true, |_| panic!(
                "boot never applies live"
            ))
            .unwrap()
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(ensure_writable(&path).is_ok());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn accept_current_is_refused_until_recovery_has_given_up() {
        let path = fixture();
        let original = std::fs::read(&path).unwrap();
        assert!(accept_current(&path, None).is_err(), "nothing is pending");
        begin(&path, &next(), &Apply::off(), 60).unwrap();
        let refused = accept_current(&path, None).unwrap_err().to_string();
        assert!(refused.contains("still in progress"), "{refused}");
        assert!(read(&path).unwrap().is_some());
        exhaust_recovery(&path);
        assert!(accept_current(&path, Some("stale")).is_err());
        let id = read(&path).unwrap().unwrap().id;
        let accepted = accept_current(&path, Some(&id)).unwrap();
        assert_eq!(accepted["abandoned"], true);
        assert!(read(&path).unwrap().is_none());
        assert!(ensure_writable(&path).is_ok());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(
            status(&path).unwrap()["last_result"]["outcome"],
            "recovery-abandoned"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn reboot_never_boots_an_unconfirmed_revision() {
        let path = fixture();
        begin(&path, &next(), &Apply::off(), 3600).unwrap();
        let mut prior_boot = read(&path).unwrap().unwrap();
        prior_boot.boot = "00000000-0000-0000-0000-000000000000".into();
        write(&path, &prior_boot).unwrap();
        assert!(
            recover_with(&path, &Apply::off(), false, true, |_| panic!(
                "boot must render after recovery, never apply live here"
            ))
            .unwrap()
        );
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "working");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_backoff_recorded_in_an_earlier_boot_does_not_defer_recovery() {
        // CTRL-22: retry_at_ms is CLOCK_BOOTTIME of the boot that wrote it. A
        // journal left by an earlier boot (sentinel-boot failed before its own
        // recovery ran) must be recovered at once, not after the old uptime.
        let path = fixture();
        begin(&path, &next(), &Apply::off(), 60).unwrap();
        let mut prior_boot = read(&path).unwrap().unwrap();
        prior_boot.boot = "00000000-0000-0000-0000-000000000000".into();
        prior_boot.deadline_ms = u64::MAX;
        prior_boot.retry_at_ms = u64::MAX;
        write(&path, &prior_boot).unwrap();
        let mut calls = 0;
        let recovered = recover_with(&path, &Apply::off(), false, false, |_| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert!(recovered, "a prior-boot backoff deferred recovery");
        assert_eq!(calls, 1);
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "working");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn same_boot_recovery_cannot_erase_or_rewrite_an_active_transaction() {
        let path = fixture();
        assert!(!has_pending(&path).unwrap());
        ensure_boot_recovery(&path).unwrap();
        begin(&path, &next(), &Apply::off(), 3600).unwrap();
        let before = std::fs::read(&path).unwrap();
        let pending = std::fs::read(journal(&path)).unwrap();
        assert!(has_pending(&path).unwrap());
        assert!(
            ensure_boot_recovery(&path)
                .unwrap_err()
                .to_string()
                .contains("same-boot")
        );
        assert!(
            recover_with(&path, &Apply::off(), true, true, |_| panic!(
                "must not apply"
            ))
            .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(std::fs::read(journal(&path)).unwrap(), pending);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn launch_cleanup_fences_an_ambiguously_started_worker_before_mutation() {
        let path = fixture();
        let original = std::fs::read(&path).unwrap();
        let transaction = begin(&path, &next(), &Apply::off(), 3600).unwrap();
        let id = transaction["pending"]["id"].as_str().unwrap();
        assert!(recover(&path, &Apply::off(), true, false).unwrap());
        assert!(
            apply_pending(&path, id, &Apply::off())
                .unwrap_err()
                .to_string()
                .contains("no longer pending")
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(!has_pending(&path).unwrap());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn boot_and_automatic_refresh_refuse_malformed_or_nonregular_journals() {
        use std::os::unix::fs::symlink;
        let path = fixture();
        for content in ["not json", "{}"] {
            std::fs::write(journal(&path), content).unwrap();
            assert!(has_pending(&path).is_err());
            assert!(ensure_boot_recovery(&path).is_err());
        }
        std::fs::remove_file(journal(&path)).unwrap();
        begin(&path, &next(), &Apply::off(), 3600).unwrap();
        let mut pending = read(&path).unwrap().unwrap();
        pending.boot = "not-a-boot-id".into();
        write(&path, &pending).unwrap();
        assert!(has_pending(&path).is_err());
        assert!(ensure_boot_recovery(&path).is_err());
        std::fs::remove_file(journal(&path)).unwrap();
        symlink("missing-journal", journal(&path)).unwrap();
        assert!(has_pending(&path).is_err());
        assert!(ensure_boot_recovery(&path).is_err());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
